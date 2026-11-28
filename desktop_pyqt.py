import json
import os
import platform
import queue
import sys
import threading
import traceback
from datetime import datetime

from PyQt6.QtCore import QUrl, QObject, pyqtSlot, pyqtSignal, Qt, QTimer
from PyQt6.QtWebChannel import QWebChannel
from PyQt6.QtWebEngineCore import QWebEnginePage
from PyQt6.QtWebEngineWidgets import QWebEngineView
from PyQt6.QtWidgets import QApplication, QMainWindow

from core.memory_scan import full_memory_forensics, process_list
from core.scanner import (
    check_suspicious_dlls,
    delete_tool,
    filecheck_scan,
    find_recently_deleted_dlls,
    find_system_dlls,
    get_tool_catalog,
    get_tool_status,
    install_tool,
    is_elevated,
    parse_bam_registry,
    run_checkmods_python,
    run_tool,
)


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
_LOG_PATH = os.path.join(os.path.expanduser('~'), 'Documents', 'voidcheck_debug.log')


def _log(msg):
    try:
        with open(_LOG_PATH, 'a', encoding='utf-8') as f:
            f.write(f'{datetime.now().isoformat()} {msg}\n')
    except Exception:
        pass


# ---------------------------------------------------------------------------
# UI paths
# ---------------------------------------------------------------------------
_UI_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ui')
_INDEX = os.path.join(_UI_DIR, 'index.html')


# ---------------------------------------------------------------------------
# Bridge: Python <-> JavaScript
# ---------------------------------------------------------------------------
class Bridge(QObject):
    resultReady = pyqtSignal(str, str)
    progressUpdated = pyqtSignal(int, str)

    def __init__(self, parent=None):
        super().__init__(parent)
        _log('Bridge.__init__')

        self.page = None
        self._pending = []

        self.resultReady.connect(self._deliver, Qt.ConnectionType.QueuedConnection)

        self._prog_queue = queue.Queue()
        self._progress = {'percent': 0, 'message': ''}

        self._prog_timer = QTimer(self)
        self._prog_timer.timeout.connect(self._flush_progress)
        self._prog_timer.start(200)

        self._req_poll_timer = QTimer(self)
        self._req_poll_timer.timeout.connect(self._poll_request)
        self._req_poll_timer.start(50)
        self._processing_request = False

    # -- Delivery --

    def _deliver(self, req_id, result_json):
        _log(f'_deliver req_id={req_id} len={len(result_json) if result_json else 0}')
        page = getattr(self, 'page', None)
        if page:
            try:
                js = f'window.__onBridgeResult({json.dumps(req_id)}, {json.dumps(result_json)})'
                page.runJavaScript(js)
                _log('_deliver runJavaScript OK')
            except Exception as e:
                _log(f'_deliver runJavaScript ERROR: {e}')
        else:
            _log(f'_deliver NO PAGE, queueing req_id={req_id}')
            self._pending.append((req_id, result_json))

    def _flush_pending(self):
        if not self._pending:
            return
        page = getattr(self, 'page', None)
        if not page:
            return
        items = self._pending[:]
        self._pending.clear()
        for req_id, result_json in items:
            try:
                js = f'window.__onBridgeResult({json.dumps(req_id)}, {json.dumps(result_json)})'
                page.runJavaScript(js)
            except Exception as e:
                _log(f'_flush_pending ERROR req_id={req_id}: {e}')

    # -- Progress --

    def _flush_progress(self):
        changed = False
        while not self._prog_queue.empty():
            try:
                pct, msg = self._prog_queue.get_nowait()
                self._progress = {'percent': pct, 'message': msg}
                changed = True
            except queue.Empty:
                break

        if changed:
            page = getattr(self, 'page', None)
            if page:
                try:
                    js = (
                        'window.__onBridgeEvent && '
                        f'window.__onBridgeEvent("progress", {json.dumps(self._progress)})'
                    )
                    page.runJavaScript(js)
                except Exception:
                    pass

    def _make_progress_cb(self):
        def cb(percent, message):
            self._prog_queue.put((int(percent), str(message)))
        return cb

    # -- Request polling --

    def _poll_request(self):
        page = getattr(self, 'page', None)
        if not page or self._processing_request:
            return
        self._processing_request = True
        page.runJavaScript(
            'window.__pyReq && (function(){var r=window.__pyReq;'
            'window.__pyReq=null;return r;})() || ""',
            self._handle_polled_request,
        )

    def _handle_polled_request(self, raw):
        self._processing_request = False
        if not raw:
            return

        try:
            data = json.loads(raw)
            req_id = data.get('req_id', '')
            json_args = json.dumps(data.get('args', {}))
        except Exception as e:
            _log(f'_handle_polled_request parse error: {e}')
            return

        _log(f'_handle_polled_request req_id={req_id} json_args_len={len(json_args) if json_args else 0}')

        if not json_args or not json_args.strip():
            _log('_handle_polled_request: empty json_args, ignoring')
            return

        def worker():
            cb = self._make_progress_cb()
            try:
                result = self._call_internal(json_args, progress_cb=cb)
                _log(f'_handle_polled_request result_len={len(result) if result else 0}')
                self.resultReady.emit(req_id, result)
            except Exception as e:
                _log(f'_handle_polled_request WORKER ERROR: {e}\n{traceback.format_exc()}')
                self.resultReady.emit(req_id, json.dumps({'error': str(e)}))

        t = threading.Thread(target=worker, daemon=True)
        t.start()

    # -- Bridge methods --

    @pyqtSlot(str, result=str)
    def callAsync(self, combined_json):
        try:
            data = json.loads(combined_json)
            req_id = data['req_id']
            json_args = json.dumps(data['args'])
        except Exception as e:
            _log(f'callAsync parse error: {e}, raw={combined_json!r}')
            return json.dumps({'error': str(e)})

        _log(f'callAsync req_id={req_id} json_args_len={len(json_args) if json_args else 0}')

        if not json_args or not json_args.strip():
            _log('callAsync: empty json_args, ignoring')
            return json.dumps({'error': 'empty args'})

        def worker():
            cb = self._make_progress_cb()
            try:
                result = self._call_internal(json_args, progress_cb=cb)
                _log(f'callAsync result_len={len(result) if result else 0}')
                self.resultReady.emit(req_id, result)
            except Exception as e:
                _log(f'callAsync WORKER ERROR: {e}\n{traceback.format_exc()}')
                self.resultReady.emit(req_id, json.dumps({'error': str(e)}))

        t = threading.Thread(target=worker, daemon=True)
        t.start()
        return json.dumps({'status': 'started'})

    @pyqtSlot(str)
    def jsLog(self, msg):
        _log(f'JS: {msg}')

    @pyqtSlot(str, result=str)
    def call(self, json_args):
        try:
            return self._call_internal(json_args)
        except Exception as e:
            return json.dumps({'error': str(e)})

    # -- Method dispatch --

    def _call_internal(self, json_args, progress_cb=None):
        args = json.loads(json_args)
        method = args.get('method', '')
        params = args.get('params', {})

        handler = self._METHODS.get(method)
        if handler:
            return handler(self, params, progress_cb)
        return json.dumps({'error': f'Unknown method: {method}'})

    # -- Method implementations --

    def _handle_system_info(self, params, progress_cb):
        return json.dumps({
            'os': platform.system(),
            'platform': platform.platform(),
            'architecture': platform.architecture()[0],
            'python': platform.python_version(),
            'processor': platform.processor(),
            'elevated': is_elevated(),
        })

    def _handle_scan_dlls(self, params, progress_cb):
        if progress_cb:
            progress_cb(0, 'scanning directories for DLLs...')
        dlls = find_system_dlls(progress_cb=progress_cb)[:5000]

        if progress_cb:
            progress_cb(60, 'checking DLLs...')
        suspicious = check_suspicious_dlls(dlls)
        deleted = find_recently_deleted_dlls()

        if progress_cb:
            progress_cb(100, 'done')

        return json.dumps({
            'dlls_count': len(dlls),
            'suspicious_count': len(suspicious),
            'suspicious': suspicious[:100],
            'deleted_count': len(deleted),
            'deleted': deleted[:50],
        })

    def _handle_filecheck(self, params, progress_cb):
        dirs = params.get('dirs', ['Downloads', 'Desktop', 'Documents'])
        if progress_cb:
            progress_cb(0, 'scanning file magic bytes...')
        result = filecheck_scan(dirs, progress_cb=progress_cb)
        return json.dumps(result)

    def _handle_bam(self, params, progress_cb):
        if progress_cb:
            progress_cb(0, 'parsing BAM registry...')
        entries, error = parse_bam_registry(progress_cb=progress_cb)
        return json.dumps({'entries': entries or [], 'error': error})

    def _handle_checkmods(self, params, progress_cb):
        if progress_cb:
            progress_cb(0, 'running checkmods (Python)...')
        extra = params.get('extraDirs', [])
        result = run_checkmods_python(
            full_scan=params.get('fullScan', False),
            extra_dirs=extra,
            progress_cb=progress_cb,
        )
        return json.dumps(result)

    def _handle_tool_catalog(self, params, progress_cb):
        return json.dumps(get_tool_catalog())

    def _handle_tool_status(self, params, progress_cb):
        return json.dumps(get_tool_status())

    def _handle_tool_install(self, params, progress_cb):
        if progress_cb:
            progress_cb(0, f'installing {params.get("id", "")}...')
        result = install_tool(params.get('id', ''), progress_cb=progress_cb)
        return json.dumps(result)

    def _handle_tool_run(self, params, progress_cb):
        return json.dumps(run_tool(params.get('id', '')))

    def _handle_tool_delete(self, params, progress_cb):
        return json.dumps(delete_tool(params.get('id', '')))

    def _handle_memory_forensics(self, params, progress_cb):
        result = full_memory_forensics(
            scan_minecraft_only=params.get('scan_minecraft_only', True),
            progress_cb=progress_cb,
        )
        return json.dumps(result, default=str)

    def _handle_process_list(self, params, progress_cb):
        return json.dumps(process_list())

    def _handle_export_report(self, params, progress_cb):
        report_data = params.get('data', {})
        try:
            reports_dir = os.path.join(
                os.path.expanduser('~'), 'Documents', 'VoidCheck_Reports'
            )
            os.makedirs(reports_dir, exist_ok=True)
            filepath = os.path.join(
                reports_dir,
                f'voidcheck_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json',
            )
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(report_data, f, indent=2, default=str, ensure_ascii=False)
            return json.dumps({'status': 'ok', 'path': filepath})
        except Exception as e:
            return json.dumps({'error': str(e)})

    def _handle_get_progress(self, params, progress_cb):
        p = self._progress
        return json.dumps({'percent': p['percent'], 'message': p['message']})

    def _handle_close_app(self, params, progress_cb):
        QApplication.quit()
        return json.dumps({'status': 'ok'})

    _METHODS = {
        'system_info': _handle_system_info,
        'scan_dlls': _handle_scan_dlls,
        'filecheck': _handle_filecheck,
        'bam': _handle_bam,
        'checkmods': _handle_checkmods,
        'tool_catalog': _handle_tool_catalog,
        'tool_status': _handle_tool_status,
        'tool_install': _handle_tool_install,
        'tool_run': _handle_tool_run,
        'tool_delete': _handle_tool_delete,
        'memory_forensics': _handle_memory_forensics,
        'process_list': _handle_process_list,
        'export_report': _handle_export_report,
        'get_progress': _handle_get_progress,
        'close_app': _handle_close_app,
    }


# ---------------------------------------------------------------------------
# Qt WebEngine setup
# ---------------------------------------------------------------------------
class DebugPage(QWebEnginePage):
    def javaScriptConsoleMessage(self, level, message, line, source):
        _log(f'JS_CONSOLE [{level}] {message} (line {line} in {source})')


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle('VoidCheck')
        self.setMinimumSize(1100, 720)
        self.resize(1280, 800)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setWindowFlags(
            Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowSystemMenuHint
        )

        self.web = QWebEngineView()
        self.web.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)

        self.debug_page = DebugPage(self.web)
        self.web.setPage(self.debug_page)
        self.debug_page.setBackgroundColor(Qt.GlobalColor.transparent)
        self.setCentralWidget(self.web)

        self.bridge = Bridge(self)
        self.channel = QWebChannel(self.debug_page)
        self.channel.registerObject('pyBridge', self.bridge)
        self.debug_page.setWebChannel(self.channel)
        self.debug_page.loadFinished.connect(self._on_load)

        _log(f'_INDEX={_INDEX} exists={os.path.exists(_INDEX)}')
        self.web.setUrl(QUrl.fromLocalFile(_INDEX))

    def _on_load(self, ok):
        _log(f'_on_load ok={ok} url={self.web.url().toString()}')
        if ok:
            self.bridge.page = self.debug_page
            self.bridge._flush_pending()
            _log(f'_on_load page set: {self.bridge.page is not None}')

            def _check_bridge(result):
                _log(f'JS pyBridge: {result}')

            self.debug_page.runJavaScript(
                "JSON.stringify({"
                "pyBridgeType: typeof window.pyBridge, "
                "pyBridgeKeys: Object.keys(window.pyBridge || {}), "
                "qt: typeof qt, "
                "transport: typeof (qt || {}).webChannelTransport"
                "})",
                _check_bridge,
            )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def main():
    os.environ['QTWEBENGINE_REMOTE_DEBUGGING'] = '9222'
    app = QApplication(sys.argv)
    app.setStyle('Fusion')
    win = MainWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == '__main__':
    main()
