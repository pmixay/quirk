import ctypes
import hashlib
import json
import os
import re
import shlex
import shutil
import struct
import subprocess
import urllib.request
import zipfile
from datetime import datetime
from ctypes import wintypes

try:
    import winreg
except ImportError:
    winreg = None


# ---------------------------------------------------------------------------
# Windows API constants
# ---------------------------------------------------------------------------
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_PROCESS_QUERY_INFORMATION = 0x0400
_PROCESS_VM_READ = 0x0010
_MEM_COMMIT = 0x1000
_PAGE_GUARD = 0x100
_PAGE_NOACCESS = 0x01
_READABLE_PROT = (0x02, 0x04, 0x20, 0x40, 0x80)

_JAVA_EXE_NAMES = ('java.exe', 'javaw.exe', 'javaw', 'java')

_MAX_SCAN_BYTES_PER_PROC = 512 * 1024 * 1024  # 512 MB
_MAX_REGION_BYTES = 32 * 1024 * 1024  # 32 MB
_MAX_USER_ADDRESS = 0x7FFFFFFF0000

_MINECRAFT_CMDLINE_MARKERS = (
    'minecraft', 'net.fabricmc', 'knotclient', 'knotserver',
    'org.quiltmc', 'cpw.mods', 'fmlloader', 'forge',
    'launchwrapper', 'optifine', '--assetindex', '--assetsdir',
    '--gamedir', '--uuid', '--accesstoken', '--versiontype', 'lwjgl',
)


# ---------------------------------------------------------------------------
# Win32 structures
# ---------------------------------------------------------------------------
class _MEMORY_BASIC_INFORMATION64(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_ulonglong),
        ("AllocationBase", ctypes.c_ulonglong),
        ("AllocationProtect", wintypes.DWORD),
        ("__alignment1", wintypes.DWORD),
        ("RegionSize", ctypes.c_ulonglong),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("__alignment2", wintypes.DWORD),
    ]


class _PROCESS_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("ExitStatus", wintypes.LONG),
        ("PebBaseAddress", ctypes.c_void_p),
        ("AffinityMask", ctypes.c_void_p),
        ("BasePriority", wintypes.LONG),
        ("UniqueProcessId", ctypes.c_void_p),
        ("InheritedFromUniqueProcessId", ctypes.c_void_p),
    ]


# ---------------------------------------------------------------------------
# Process discovery helpers
# ---------------------------------------------------------------------------
def _enum_process_ids():
    kernel32 = ctypes.windll.kernel32
    size = 1024

    while True:
        arr = (wintypes.DWORD * size)()
        needed = wintypes.DWORD()

        if not kernel32.K32EnumProcesses(
            ctypes.byref(arr), ctypes.sizeof(arr), ctypes.byref(needed)
        ):
            return []

        count = needed.value // ctypes.sizeof(wintypes.DWORD)
        if count < size or size > 65536:
            return [arr[i] for i in range(count)]

        size *= 2


def _get_process_name(pid):
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        handle = kernel32.OpenProcess(_PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return ''

    try:
        buf = ctypes.create_unicode_buffer(2048)
        size = wintypes.DWORD(2048)
        if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return os.path.basename(buf.value or '')

        buf2 = ctypes.create_unicode_buffer(260)
        if kernel32.K32GetModuleBaseNameW(handle, None, buf2, 260):
            return buf2.value or ''

        return ''
    except Exception:
        return ''
    finally:
        kernel32.CloseHandle(handle)


def _looks_like_minecraft(cmdline):
    low = (cmdline or '').lower()
    return any(marker in low for marker in _MINECRAFT_CMDLINE_MARKERS)


def _get_process_cwd(pid):
    kernel32 = ctypes.windll.kernel32
    ntdll = ctypes.windll.ntdll
    handle = kernel32.OpenProcess(
        _PROCESS_QUERY_INFORMATION | _PROCESS_VM_READ, False, pid
    )
    if not handle:
        return ''

    try:
        pbi = _PROCESS_BASIC_INFORMATION()
        status = ntdll.NtQueryInformationProcess(
            handle, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), None
        )
        if status != 0 or not pbi.PebBaseAddress:
            return ''

        def read_memory(addr, size):
            buf = ctypes.create_string_buffer(size)
            got = ctypes.c_size_t(0)
            ok = kernel32.ReadProcessMemory(
                handle, ctypes.c_void_p(addr), buf, size, ctypes.byref(got)
            )
            if not ok or got.value != size:
                return None
            return buf.raw

        # Read PEB -> ProcessParameters
        params_ptr = read_memory(int(pbi.PebBaseAddress) + 0x20, 8)
        if not params_ptr:
            return ''
        params = struct.unpack('<Q', params_ptr)[0]
        if not params:
            return ''

        # Read UNICODE_STRING for current directory
        us = read_memory(params + 0x38, 16)
        if not us:
            return ''
        length, _maxlen, _pad, buffer_ptr = struct.unpack('<HHIQ', us)
        if not length or not buffer_ptr or length > 32767:
            return ''

        raw = read_memory(buffer_ptr, length)
        if not raw:
            return ''

        return raw.decode('utf-16-le', 'replace').rstrip('\\')
    except Exception:
        return ''
    finally:
        kernel32.CloseHandle(handle)


def _extract_arg(cmdline, argname):
    if not cmdline:
        return None
    parts = shlex.split(cmdline, posix=False)
    for i, p in enumerate(parts):
        clean = p.strip('"').strip("'")
        if clean == argname and i + 1 < len(parts):
            return parts[i + 1].strip('"').strip("'")
    return None


def _get_process_cmdline(pid):
    try:
        cmd = [
            'powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass',
            '-Command',
            f'Get-CimInstance Win32_Process -Filter "ProcessId = {pid}" '
            '| Select-Object -ExpandProperty CommandLine',
        ]
        r = subprocess.run(
            cmd, capture_output=True, text=True, timeout=10,
            check=False, creationflags=subprocess.CREATE_NO_WINDOW,
        )
        for line in (r.stdout or '').splitlines():
            s = line.strip()
            if s:
                return s
        return ''
    except Exception:
        try:
            cmd = [
                'wmic', 'process', 'where', f'ProcessId={pid}',
                'get', 'CommandLine', '/value',
            ]
            r = subprocess.run(
                cmd, capture_output=True, text=True, timeout=10,
                check=False, creationflags=subprocess.CREATE_NO_WINDOW,
            )
            for line in (r.stdout or '').splitlines():
                s = line.strip()
                if s.startswith('CommandLine='):
                    return s.split('=', 1)[1].strip()
            return ''
        except Exception:
            return ''


def get_minecraft_game_dirs():
    dirs = []
    seen = set()

    def add(path):
        if not path:
            return
        try:
            full = os.path.abspath(path)
        except (OSError, ValueError):
            return
        key = full.lower()
        if key in seen or not os.path.isdir(full):
            return
        seen.add(key)
        dirs.append(full)

    for pid in _enum_process_ids():
        if pid <= 4:
            continue
        name = _get_process_name(pid)
        if not name or name.lower() not in _JAVA_EXE_NAMES:
            continue
        cmdline = _get_process_cmdline(pid)
        if not _looks_like_minecraft(cmdline):
            continue
        cwd = _get_process_cwd(pid)
        game_dir = _extract_arg(cmdline, '--gameDir')
        if game_dir:
            if os.path.isabs(game_dir):
                add(game_dir)
            elif cwd:
                add(os.path.join(cwd, game_dir))
        elif cwd:
            add(cwd)

    return dirs


# ---------------------------------------------------------------------------
# DLL allowlist (known safe DLLs)
# ---------------------------------------------------------------------------
_LEGIT_DLL_NAMES = frozenset({
    # Java / Minecraft runtime
    'jemalloc.dll', 'management_ext.dll', 'lwjgl_tinyfd.dll',
    'vcruntime140.dll', 'lwjgl_glfw.dll', 'mlib_image.dll',
    'msvcr100d.dll', 'instrument.dll', 'lwjgl_openal.dll',
    'steam_api.dll', 'lwjgl64.dll', 'texttospeech.dll',
    'jimage.dll', 'openal32.dll', 'tlauncher.dll',
    'msvcp140_codecvt_ids.dll', 'syslookup.dll',
    'management_agent.dll', 'jdwp.dll', 'j2pcsc.dll',
    'glfw.dll', 'jawt_md.dll', 'sapi.dll',
    'vcruntime140_threads.dll', 'jvm.dll', 'j2gss.dll',
    'vcruntime140_1.dll', 'net.dll', 'lwjgl_opengl.dll',
    'jinput-raw_64.dll', 'msvcp140.dll', 'msvcp140_2.dll',
    'splashscreen.dll', 'lwjgl.dll', 'sunmscapi.dll',
    'msvcr71.dll', 'openal.dll', 'msvcr90.dll',
    'sspi_bridge.dll', 'opengl32.dll', 'jli.dll', 'nio.dll',
    'jfr.dll', 'msvcp120.dll', 'jinput-wintab.dll',
    'jinput-raw.dll', 'awt.dll', 'lcms.dll', 'glfw3.dll',
    'management.dll', 'extnet.dll', 'libssl.dll', 'msvcp100.dll',
    'msvcp140_atomic_wait.dll', 'jawt.dll', 'lwjgl_jemalloc.dll',
    'attach.dll', 'msvcp140_1.dll', 'java_crw_demo.dll',
    'jaccesswalker.dll', 'sunec.dll', 'dt_socket.dll',
    'jclipboard.dll', 'j2pkcs11.dll', 'fontmanager.dll',
    'lwjgl_stb.dll', 'jsoundds.dll', 'libcrypto.dll',
    'jabswitch.dll', 'jaccessinspector.dll', 'jsvml.dll',
    'kcms.dll', 'dt_shmem.dll', 'msvcp120_clr0400.dll',
    'prefs.dll', 'msvcr120.dll', 'msvcp110.dll', 'java.dll',
    'saproc.dll', 'msvcr100.dll', 'ucrtbase.dll', 'tluncher.dll',
    'jaas.dll', 'verify.dll', 'javaaccessbridge.dll', 'jsound.dll',
    'jsig.dll', 'concrt140.dll', 'msvcr80.dll', 'freetype.dll',
    'jinput-dx8_64.dll', 'w2k_lsa_auth.dll', 'rmi.dll', 'zip.dll',
    'msvcr110.dll', 'javajpeg.dll', 'jinput-dx8.dll', 'unpack.dll',
    'openal64.dll',
    # Windows / DirectX / GPU
    'd3d9.dll', 'd3d11.dll', 'd3d12.dll', 'dxgi.dll', 'ddraw.dll',
    'dsound.dll', 'dinput8.dll', 'xinput1_4.dll',
    'kernel32.dll', 'user32.dll', 'gdi32.dll', 'advapi32.dll',
    'ntdll.dll', 'shell32.dll', 'ole32.dll', 'oleaut32.dll',
    'comctl32.dll', 'ws2_32.dll', 'winmm.dll', 'imm32.dll',
    'crypt32.dll', 'wldap32.dll', 'secur32.dll', 'netapi32.dll',
    'rasapi32.dll', 'iphlpapi.dll', 'mpr.dll', 'version.dll',
    'shlwapi.dll', 'winspool.drv', 'usp10.dll', 'comdlg32.dll',
    'setupapi.dll', 'msvcrt.dll', 'msasn1.dll', 'bcrypt.dll',
    'ncrypt.dll', 'cryptsp.dll', 'clr.dll', 'mscoree.dll',
    'mscorwks.dll', 'mscorlib.dll', 'clrjit.dll',
    # GPU drivers
    'cudart.dll', 'cublas.dll', 'cufft.dll', 'curand.dll',
    'cusolver.dll', 'cusparse.dll', 'nvcuda.dll', 'nvml.dll',
    'nvoglv32.dll', 'nvoglv64.dll', 'atiu32.dll', 'atiumd64.dll',
    'atixfx.dll', 'amd64_x64.dll', 'intel_opencl_icd64.dll',
    'nvopencl.dll',
    # Legitimate hooking / debugging libs
    'easyhook32.dll', 'easyhook64.dll', 'minhook.x86.dll',
    'minhook.x64.dll', 'detours.dll', 'mhook.dll',
    'frida-core.dll', 'frida-gadget.dll', 'frida-agent.dll',
    'dbghelp.dll', 'dbgcore.dll', 'psapi.dll', 'imagehlp.dll',
})

_LEGIT_DLL_PREFIXES = (
    'api-ms-win-', 'ext-ms-win-', 'vcruntime', 'msvcp', 'ucrtbase',
    'lwjgl', 'jinput-', 'tlauncher-', 'tluncher-',
    'd3d', 'dxgi', 'xinput', 'opengl', 'openal',
    'kernel32', 'user32', 'gdi32', 'advapi', 'ntdll', 'shell32',
    'ole32', 'oleaut', 'comctl', 'ws2_', 'winmm', 'imm32',
    'crypt', 'netapi', 'rasapi', 'iphlp', 'shlwapi', 'usp10',
    'comdlg', 'setup', 'version', 'msvc', 'ncrypt', 'bcrypt',
    'cudart', 'cublas', 'cufft', 'nv', 'ati', 'intel',
    'dbghelp', 'dbgcore', 'psapi', 'imagehlp',
)

_LEGIT_DLL_PATH_HINTS = (
    'java-runtime-', 'jre', 'jdk', 'runtime\\java', 'runtime/java',
    'bin\\server', 'bin/server', 'bin\\client', 'bin/client',
    '\\natives\\', '/natives/', '\\versions\\', '/versions/',
    '\\libraries\\', '/libraries/', 'tlauncher', 'tluncher',
    '.minecraft\\runtime', '.minecraft/runtime',
    '.minecraft\\cache', '.minecraft/cache',
    '.minecraft\\libraries', '.minecraft/libraries',
    '.minecraft\\versions', '.minecraft/versions',
    '.minecraft\\assets', '.minecraft/assets',
    'windows\\system32', 'windows\\syswow64',
    'program files', 'program files (x86)',
    'nvidia', 'amd', 'intel', 'radeon',
)


def _is_legit_runtime_dll(dll_path):
    name = os.path.basename(dll_path).lower()

    if name in _LEGIT_DLL_NAMES:
        return True
    if any(name.startswith(p) for p in _LEGIT_DLL_PREFIXES):
        return True
    if any(hint in dll_path.lower() for hint in _LEGIT_DLL_PATH_HINTS):
        return True

    return False


# ---------------------------------------------------------------------------
# Cheat DLL detection
# ---------------------------------------------------------------------------
_CHEAT_DLL_NAMES = frozenset({
    'vape.dll', 'vapeclient.dll', 'vape-lite.dll',
    'liquidbounce.dll', 'liquidbounceold.dll',
    'wurst.dll', 'wurstclient.dll',
    'meteor.dll', 'meteorclient.dll',
    'impact.dll', 'impactclient.dll',
    'future.dll', 'futureclient.dll',
    'rise.dll', 'riseclient.dll',
    'aristois.dll',
    'novoline.dll', 'novoclient.dll',
    'tenacity.dll', 'tenacityclient.dll',
    'astolfo.dll', 'astolfoclient.dll',
    'flux.dll', 'fluxclient.dll',
    'inertia.dll', 'inertiaclient.dll',
    'entropy.dll', 'entropyclient.dll',
    'sapphire.dll', 'sapphireclient.dll',
    'doomsday.dll',
    'moon.dll', 'moonclient.dll',
    'lune.dll', 'luneclient.dll',
    'sigma.dll', 'sigmaclient.dll',
    'akrien.dll', 'akrienclient.dll',
    'artibal2.dll', 'artibal.dll',
})

_CHEAT_DLL_SIGNATURES = (
    b'vapeclient', b'vape lite', b'blc.client',
    b'liquidbounce', b'liquidbounceold',
    b'wurst', b'meteorclient', b'impact client', b'aristois',
    b'future client', b'rise client', b'novoline', b'tenacity',
    b'astolfo', b'flux client', b'inertia client',
    b'entropy client', b'sapphire client', b'doomsday',
    b'moon client', b'lune', b'sigma', b'akrien', b'artibal2',
    b'killaura', b'aimassist', b'triggerbot', b'reachhack',
    b'autoclicker', b'clickgui', b'nofall', b'fastbreak',
)


def _check_dll_for_cheat_signatures(dll_path):
    try:
        with open(dll_path, 'rb') as f:
            header = f.read(2)
            if header != b'MZ':
                return None, None
            f.seek(0)
            data = f.read(512 * 1024)

        for sig in _CHEAT_DLL_SIGNATURES:
            if sig in data:
                return True, sig.decode('latin-1', 'replace')

        name = os.path.basename(dll_path).lower()
        if name in _CHEAT_DLL_NAMES:
            return True, name

    except (OSError, PermissionError):
        pass

    return None, None


# ---------------------------------------------------------------------------
# Public API: DLL scanning
# ---------------------------------------------------------------------------
def find_system_dlls(progress_cb=None):
    dlls = []
    scan_dirs = [
        os.environ.get('SystemRoot', 'C:\\Windows'),
        os.environ.get('ProgramFiles', 'C:\\Program Files'),
        os.environ.get('ProgramFiles(x86)', 'C:\\Program Files (x86)'),
    ]

    for di, d in enumerate(scan_dirs):
        if not os.path.isdir(d):
            continue
        if progress_cb:
            base_pct = int((di / len(scan_dirs)) * 50)
            progress_cb(base_pct, f'scanning {os.path.basename(d)}...')

        walked = 0
        try:
            for root, dirs, files in os.walk(d):
                walked += 1
                if progress_cb and walked % 50 == 0:
                    base_pct = int((di / len(scan_dirs)) * 50)
                    sub_pct = min(50, int((walked % 200) / 200 * 50))
                    progress_cb(
                        base_pct + sub_pct,
                        f'scanning {os.path.basename(d)} ({len(dlls)} DLLs)...',
                    )
                for f in files:
                    if f.lower().endswith('.dll'):
                        dlls.append(os.path.join(root, f))
        except (OSError, PermissionError):
            pass

    return dlls


def check_suspicious_dlls(dlls):
    suspicious = []
    for dll in dlls:
        if _is_legit_runtime_dll(dll):
            continue

        hit, sig = _check_dll_for_cheat_signatures(dll)
        if hit:
            suspicious.append({
                'path': dll,
                'name': os.path.basename(dll),
                'reason': f'cheat signature: {sig}',
                'risk': 'high',
            })
        else:
            suspicious.append({
                'path': dll,
                'name': os.path.basename(dll),
                'reason': 'unknown DLL not in allowlist',
                'risk': 'medium',
            })

    return suspicious


def find_recently_deleted_dlls():
    return []


def is_elevated():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


# ---------------------------------------------------------------------------
# BAM registry parser
# ---------------------------------------------------------------------------
_WINDOWS_EPOCH_OFFSET = 11644473600


def parse_bam_registry(progress_cb=None):
    entries = []
    error = None

    if progress_cb:
        progress_cb(10, 'opening BAM registry key...')

    try:
        key_path = r'System\CurrentControlSet\Services\bam\State\UserSettings'
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
            sids = winreg.QueryInfoKey(key)[0]
            if progress_cb:
                progress_cb(30, f'parsing {sids} SID entries...')

            for i in range(sids):
                try:
                    with winreg.OpenKey(key, winreg.EnumKey(key, i)) as subkey:
                        sid = winreg.EnumKey(key, i)
                        for j in range(winreg.QueryInfoKey(subkey)[1]):
                            try:
                                name, value, _ = winreg.EnumValue(subkey, j)
                                ts = value if isinstance(value, int) else 0
                                entries.append({
                                    'path': name,
                                    'timestamp': _format_filetime(ts) if ts else '',
                                    'sid': sid,
                                })
                            except (OSError, ValueError):
                                pass
                except OSError:
                    pass

            if progress_cb:
                progress_cb(100, 'done')

    except Exception as e:
        error = str(e)
        if progress_cb:
            progress_cb(100, 'done')

    return entries, error


def _format_filetime(ts):
    epoch = ts / 10000000 - _WINDOWS_EPOCH_OFFSET
    return datetime.fromtimestamp(epoch).isoformat()


# ---------------------------------------------------------------------------
# PowerShell checkmods (legacy)
# ---------------------------------------------------------------------------
def run_checkmods(full_scan=False, progress_cb=None):
    if progress_cb:
        progress_cb(0, 'running PowerShell checkmods...')

    script_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        'checkmods_standalone.ps1',
    )
    if not os.path.isfile(script_path):
        if progress_cb:
            progress_cb(100, 'done')
        return {'error': 'checkmods_standalone.ps1 not found'}

    import tempfile
    fd, json_out = tempfile.mkstemp(suffix='.json', prefix='checkmods_')
    os.close(fd)

    if progress_cb:
        progress_cb(30, 'scanning mods folder...')

    try:
        cmd = [
            'powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass',
            '-File', script_path,
        ]
        if full_scan:
            cmd.append('-FullScan')
        cmd.extend(['-Json', json_out])

        extra = []
        try:
            extra = get_minecraft_game_dirs()
        except Exception:
            pass
        if extra:
            cmd.append('-ExtraDirs')
            cmd.extend(extra)

        if progress_cb:
            progress_cb(60, 'checking mod hashes...')

        r = subprocess.run(
            cmd, capture_output=True, text=True, timeout=300,
            check=False, encoding='utf-8', errors='replace',
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
        )

        if os.path.isfile(json_out) and os.path.getsize(json_out) > 0:
            with open(json_out, 'r', encoding='utf-8-sig') as f:
                result = json.load(f)
            if progress_cb:
                progress_cb(100, 'done')
            return result
        else:
            if progress_cb:
                progress_cb(100, 'done')
            return {
                'error': 'no output',
                'stdout': (r.stdout or '')[-500:],
                'stderr': (r.stderr or '')[-500:],
            }

    except subprocess.TimeoutExpired:
        if progress_cb:
            progress_cb(100, 'done')
        return {'error': 'checkmods timed out after 300s'}
    except Exception as e:
        if progress_cb:
            progress_cb(100, 'done')
        return {'error': str(e)}
    finally:
        try:
            os.remove(json_out)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Tool catalog
# ---------------------------------------------------------------------------
_TOOL_BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'tools')

_TOOL_CATALOG = {
    'tabs': {
        'tab_0': {
            'name': 'tab_0',
            'label': 'Forensic Tools',
            'tools': [
                {'id': 'everything', 'name': 'Everything-1.5.0',
                 'filename': 'Everything-1.5.0.1404a.x64.zip',
                 'url': 'https://www.voidtools.com/Everything-1.5.0.1404a.x64.zip',
                 'desc': 'File search engine — instant NTFS indexing'},
                {'id': 'shellbag', 'name': 'ShellBag Analyzer',
                 'filename': 'shellbag_analyzer_cleaner.exe',
                 'url': 'https://github.com/monikon22/wd981jjd91i/releases/download/wwwwww/shellbag_analyzer_cleaner.exe',
                 'desc': 'ShellBag parser — MRU folder analysis'},
                {'id': 'recentfilesview', 'name': 'RecentFilesView',
                 'filename': 'recentfilesview.zip',
                 'url': 'https://www.nirsoft.net/utils/recentfilesview.zip',
                 'desc': 'Recent file activity viewer'},
                {'id': 'systeminformer', 'name': 'SystemInformer',
                 'filename': 'systeminformer-3.2.25011-setup.exe',
                 'url': 'https://github.com/winsiderss/systeminformer/releases/download/v3.2.25011.2103/systeminformer-3.2.25011-release-setup.exe',
                 'desc': 'Advanced process monitor'},
                {'id': 'lastactivityview', 'name': 'LastActivityView',
                 'filename': 'lastactivityview.zip',
                 'url': 'https://www.nirsoft.net/utils/lastactivityview.zip',
                 'desc': 'User activity timeline viewer'},
                {'id': 'executedprogramslist', 'name': 'ExecutedProgramsList',
                 'filename': 'executedprogramslist.zip',
                 'url': 'https://www.nirsoft.net/utils/executedprogramslist.zip',
                 'desc': 'Executed programs history'},
                {'id': 'regscanner', 'name': 'RegScanner',
                 'filename': 'regscanner.zip',
                 'url': 'https://www.nirsoft.net/utils/regscanner.zip',
                 'desc': 'Registry scanner'},
                {'id': 'browserdownloadsview', 'name': 'BrowserDownloadsView',
                 'filename': 'browserdownloadsview.zip',
                 'url': 'https://www.nirsoft.net/utils/browserdownloadsview.zip',
                 'desc': 'Browser downloads history'},
            ],
        },
        'tab_1': {
            'name': 'tab_1',
            'label': 'Minecraft',
            'tools': [
                {'id': 'mcversionchecker', 'name': 'MinecraftVersionChecker',
                 'filename': 'MinecraftVersionChecker.exe',
                 'url': 'https://github.com/HolyWorldWEB/VersionChecker/releases/download/v1.0.0/MinecraftVersionChecker.exe',
                 'desc': 'Minecraft version/mod audit'},
            ],
        },
        'tab_2': {
            'name': 'tab_2',
            'label': 'Analysis',
            'tools': [
                {'id': 'detectiteasy', 'name': 'Detect-It-Easy',
                 'filename': 'die_win64_portable_3.10_x64.zip',
                 'url': 'https://github.com/horsicq/Detect-It-Easy/releases/download/Beta/die_win64_portable_3.10_x64.zip',
                 'desc': 'PE/file type detector'},
                {'id': 'recafcli', 'name': 'Recaf-CLI',
                 'filename': 'recaf-cli-0.8.8.jar',
                 'url': 'https://github.com/Col-E/Recaf-Launcher/releases/download/0.8.8/recaf-cli-0.8.8.jar',
                 'desc': 'Java bytecode decompiler'},
                {'id': 'volatilitywb', 'name': 'VolatilityWorkbench',
                 'filename': 'VolatilityWorkbench.zip',
                 'url': 'https://www.osforensics.com/downloads/VolatilityWorkbench.zip',
                 'desc': 'Memory forensics GUI'},
            ],
        },
        'tab_3': {
            'name': 'tab_3',
            'label': 'System',
            'tools': [
                {'id': 'usbdrivelog', 'name': 'USBDriveLog',
                 'filename': 'usbdrivelog.zip',
                 'url': 'https://www.nirsoft.net/utils/usbdrivelog.zip',
                 'desc': 'USB drive connection log'},
                {'id': 'usbdeview', 'name': 'USBDeview',
                 'filename': 'usbdeview-x64.zip',
                 'url': 'https://usbdeview.com/wp-content/uploads/2025/02/usbdeview-x64.zip',
                 'desc': 'USB device viewer'},
                {'id': 'journaltrace', 'name': 'JournalTrace',
                 'filename': 'JournalTrace.exe',
                 'url': 'https://github.com/spokwn/JournalTrace/releases/download/1.2/JournalTrace.exe',
                 'desc': 'NTFS USN journal parser'},
                {'id': 'bamparser2', 'name': 'BAMParser',
                 'filename': 'BAMParser.exe',
                 'url': 'https://github.com/spokwn/BAM-parser/releases/download/v1.2.8/BAMParser.exe',
                 'desc': 'BAM registry parser'},
                {'id': 'registryexplorer', 'name': 'RegistryExplorer',
                 'filename': 'RegistryExplorer.zip',
                 'url': 'https://github.com/monikon22/wd981jjd91i/releases/download/wwwwww/RegistryExplorer.zip',
                 'desc': 'Registry hive explorer'},
                {'id': 'jumplistexplorer', 'name': 'JumpListExplorer',
                 'filename': 'JumpListExplorer.zip',
                 'url': 'https://github.com/monikon22/wd981jjd91i/releases/download/wwwwww/JumpListExplorer.zip',
                 'desc': 'Windows Jump List parser'},
                {'id': 'simpleunlocker', 'name': 'SimpleUnlocker',
                 'filename': 'simpleunlocker_release.zip',
                 'url': 'https://github.com/monikon22/wd981jjd91i/releases/download/wwwwww/simpleunlocker_release.zip',
                 'desc': 'File/registry unlock utility'},
                {'id': 'winprefetchview', 'name': 'WinPrefetchView',
                 'filename': 'winprefetchview.zip',
                 'url': 'https://www.nirsoft.net/utils/winprefetchview.zip',
                 'desc': 'Prefetch file viewer'},
                {'id': 'recuva', 'name': 'Recuva',
                 'filename': 'rcsetup154.exe',
                 'url': 'https://download.ccleaner.com/rcsetup154.exe',
                 'desc': 'File recovery utility'},
                {'id': 'pathsparser', 'name': 'PathsParser',
                 'filename': 'PathsParser.exe',
                 'url': 'https://github.com/spokwn/PathsParser/releases/download/v1.1/PathsParser.exe',
                 'desc': 'Windows paths history parser'},
                {'id': 'browsinghistoryview', 'name': 'BrowsingHistoryView',
                 'filename': 'browsinghistoryview.zip',
                 'url': 'https://www.nirsoft.net/utils/browsinghistoryview.zip',
                 'desc': 'Browser history viewer'},
                {'id': 'alternatestreamview', 'name': 'AlternateStreamView',
                 'filename': 'alternatestreamview-x64.zip',
                 'url': 'https://www.nirsoft.net/utils/alternatestreamview-x64.zip',
                 'desc': 'NTFS alternate data stream viewer'},
                {'id': 'windeflogview', 'name': 'WinDefLogView',
                 'filename': 'windeflogview.zip',
                 'url': 'https://www.nirsoft.net/utils/windeflogview.zip',
                 'desc': 'Windows Defender log viewer'},
                {'id': 'kernellivedump', 'name': 'KernelLiveDumpTool',
                 'filename': 'KernelLiveDumpTool.exe',
                 'url': 'https://github.com/spokwn/KernelLiveDumpTool/releases/download/v1.1/KernelLiveDumpTool.exe',
                 'desc': 'Live kernel memory dump'},
                {'id': 'processhacker', 'name': 'ProcessHacker',
                 'filename': 'processhacker-2.39-setup.exe',
                 'url': 'https://github.com/processhacker/processhacker/releases/download/v2.39/processhacker-2.39-setup.exe',
                 'desc': 'Process/network monitor'},
            ],
        },
    }
}


def get_tool_catalog():
    return _TOOL_CATALOG


def _find_tool_entry(tool_id):
    for tab in _TOOL_CATALOG['tabs'].values():
        for t in tab['tools']:
            if t['id'] == tool_id:
                return t
    return None


def get_tool_status():
    status = {}
    os.makedirs(_TOOL_BASE, exist_ok=True)
    for tab in _TOOL_CATALOG['tabs'].values():
        for t in tab['tools']:
            tool_dir = os.path.join(_TOOL_BASE, t['id'])
            installed = os.path.isdir(tool_dir) and any(
                os.path.isfile(os.path.join(tool_dir, f))
                for f in os.listdir(tool_dir)
            )
            status[t['id']] = {'installed': installed}
    return status


def install_tool(tool_id, progress_cb=None):
    entry = _find_tool_entry(tool_id)
    if not entry:
        return {'error': f'Unknown tool: {tool_id}'}

    tool_dir = os.path.join(_TOOL_BASE, tool_id)
    if os.path.isdir(tool_dir) and any(
        os.path.isfile(os.path.join(tool_dir, f))
        for f in os.listdir(tool_dir)
    ):
        if progress_cb:
            progress_cb(100, 'already installed')
        return {'status': 'ok', 'tool': tool_id, 'note': 'already installed'}

    os.makedirs(tool_dir, exist_ok=True)
    dl_path = os.path.join(tool_dir, entry['filename'])

    try:
        if progress_cb:
            progress_cb(10, f'downloading {entry["name"]}...')
        urllib.request.urlretrieve(entry['url'], dl_path)

        if entry['filename'].endswith('.zip'):
            if progress_cb:
                progress_cb(80, 'extracting...')
            with zipfile.ZipFile(dl_path, 'r') as zf:
                for member in zf.infolist():
                    target = os.path.realpath(os.path.join(tool_dir, member.filename))
                    if not target.startswith(os.path.realpath(tool_dir)):
                        continue
                    zf.extract(member, tool_dir)
            os.remove(dl_path)

        if progress_cb:
            progress_cb(100, 'done')
        return {'status': 'ok', 'tool': tool_id}

    except Exception as e:
        return {'error': str(e)}


def run_tool(tool_id):
    entry = _find_tool_entry(tool_id)
    if not entry:
        return {'error': f'Unknown tool: {tool_id}'}

    tool_dir = os.path.join(_TOOL_BASE, tool_id)
    exe_path = None

    for f in os.listdir(tool_dir):
        full = os.path.join(tool_dir, f)
        if os.path.isfile(full) and (
            f.lower().endswith(('.exe', '.jar'))
            or full.endswith(entry['filename'])
        ):
            exe_path = full
            break

    if not exe_path:
        return {'error': 'no executable found'}

    try:
        if exe_path.endswith('.jar'):
            subprocess.Popen(['javaw', '-jar', exe_path])
        else:
            subprocess.Popen([exe_path])
        return {'status': 'ok'}
    except Exception as e:
        return {'error': str(e)}


def delete_tool(tool_id):
    tool_dir = os.path.join(_TOOL_BASE, tool_id)
    if not os.path.isdir(tool_dir):
        return {'error': f'Tool not installed: {tool_id}'}
    try:
        shutil.rmtree(tool_dir)
        return {'status': 'ok'}
    except Exception as e:
        return {'error': str(e)}


# ---------------------------------------------------------------------------
# FileCheck (magic byte verification)
# ---------------------------------------------------------------------------
_FILE_MAGIC_MAP = [
    (b'MZ', ('.exe', '.dll', '.scr')),
    (b'\x7fELF', ('.elf',)),
    (b'\xca\xfe\xba\xbe', ('.class',)),
    (b'\x89PNG', ('.png',)),
    (b'\xff\xd8\xff', ('.jpg', '.jpeg')),
    (b'%PDF', ('.pdf',)),
    (b'PK\x03\x04', ('.zip', '.jar')),
]

_FILE_SCAN_EXTS = frozenset({
    '.dll', '.pdf', '.png', '.jar', '.exe', '.class', '.jpg',
})

_KNOWN_MAGIC_PREFIXES = (b'MZ', b'\x7f', b'\x89', b'\xff', b'%', b'PK')


def filecheck_scan(dirs, progress_cb=None):
    if isinstance(dirs, str):
        dirs = [dirs]

    total = 0
    suspicious = []

    if progress_cb:
        progress_cb(5, f'scanning {len(dirs)} directories...')

    for didx, d in enumerate(dirs):
        if not os.path.isdir(d):
            d = os.path.join(
                os.environ.get('USERPROFILE', 'C:\\'), d
            ) if not os.path.isabs(d) else d
            if not os.path.isdir(d):
                continue

        if progress_cb:
            pct = 5 + int(((didx + 0.5) / len(dirs)) * 90)
            progress_cb(pct, f'scanning {os.path.basename(d)}...')

        try:
            for root, _, files in os.walk(d):
                for f in files:
                    ext = os.path.splitext(f)[1].lower()
                    if ext not in _FILE_SCAN_EXTS:
                        continue

                    fp = os.path.join(root, f)
                    try:
                        with open(fp, 'rb') as fh:
                            magic = fh.read(8)
                    except (OSError, PermissionError):
                        continue

                    total += 1
                    detected = False

                    for sig, valid_exts in _FILE_MAGIC_MAP:
                        if magic.startswith(sig):
                            if ext not in valid_exts:
                                suspicious.append({
                                    'path': fp,
                                    'extension': ext,
                                    'real_type': valid_exts[0],
                                    'size': os.path.getsize(fp),
                                })
                            detected = True
                            break

                    if not detected and magic[:2] not in _KNOWN_MAGIC_PREFIXES:
                        suspicious.append({
                            'path': fp,
                            'extension': ext,
                            'real_type': 'unknown',
                            'size': os.path.getsize(fp),
                        })

        except (OSError, PermissionError):
            pass

    if progress_cb:
        progress_cb(100, 'done')

    return {
        'total_scanned': total,
        'total_suspicious': len(suspicious),
        'suspicious': suspicious,
    }


# ---------------------------------------------------------------------------
# Memory scan signatures (for _scan_process_memory)
# ---------------------------------------------------------------------------
_CHEAT_BYTES_STRONG = (
    b'liquidbounce', b'liquidbounceold', b'novoline', b'nightx',
    b'vapeclient', b'vape lite', b'blc.client', b'whiterussian',
    b'raven b+', b'zeroday', b'neverhook', b'amfibian', b'loocyaer',
    b'dqrkis', b'univore', b'slinky', b'tenacity', b'wurst',
    b'meteorclient', b'impact client', b'aristois', b'inertia client',
    b'future client', b'rise client', b'moon client', b'akrien',
    b'entropy client', b'sapphire client', b'astolfo', b'flux client',
    b'killaura', b'aimassist', b'triggerbot', b'reachhack',
    b'autoclicker', b'clickgui', b'nofall', b'fastbreak',
)

_CHEAT_BYTES_WEAK = (
    b'sigma', b'slappy', b'sosa', b'yeat', b'redtea', b'takedown',
    b'skeet', b'rifty', b'mirage', b'equinox', b'blizzard', b'klean',
    b'dumik', b'remix', b'odin',
)

_DLL_API_GROUPS = {
    'process_mem': [
        'OpenProcess', 'VirtualAllocEx', 'WriteProcessMemory',
        'CreateRemoteThread', 'ReadProcessMemory',
    ],
    'hook': ['SetWindowsHookEx', 'CallNextHookEx', 'UnhookWindowsHookEx'],
    'inject': ['LoadLibraryA', 'GetProcAddress', 'LdrLoadDll', 'LdrUnloadDll'],
    'input': [
        'GetAsyncKeyState', 'GetKeyState', 'keybd_event',
        'mouse_event', 'SendInput',
    ],
    'debug': [
        'DebugActiveProcess', 'DebugSetProcessKillOnExit',
        'WaitForDebugEvent',
    ],
}


def _build_memory_literals(strong_bytes, weak_bytes):
    literals = {}
    for sig in strong_bytes:
        literals[sig] = 'strong'
    for sig in weak_bytes:
        literals[sig] = 'weak'
    return literals


CHEAT_SIGNATURES = _build_memory_literals(_CHEAT_BYTES_STRONG, _CHEAT_BYTES_WEAK)
CHEAT_PATTERNS = list(CHEAT_SIGNATURES.items())


def _is_word_boundary(data, offset):
    if offset <= 0 or offset >= len(data):
        return True
    return data[offset] <= 0x20 or data[offset] >= 0x7F


def _scan_process_memory(pid, literals):
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.OpenProcess(
        _PROCESS_QUERY_INFORMATION | _PROCESS_VM_READ, False, pid
    )
    if not handle:
        return []

    findings = []
    addr = 0

    try:
        while True:
            mbi = _MEMORY_BASIC_INFORMATION64()
            ret = kernel32.VirtualQueryEx(
                handle, ctypes.c_void_p(addr),
                ctypes.byref(mbi), ctypes.sizeof(mbi),
            )
            if not ret:
                break

            is_readable = (
                mbi.State & _MEM_COMMIT
                and mbi.Protect & ~_PAGE_GUARD
                and mbi.Protect != _PAGE_NOACCESS
                and mbi.Protect in _READABLE_PROT
                and mbi.RegionSize <= _MAX_REGION_BYTES
            )

            if is_readable:
                buf = ctypes.create_string_buffer(mbi.RegionSize)
                got = ctypes.c_size_t(0)
                ok = kernel32.ReadProcessMemory(
                    handle, ctypes.c_void_p(mbi.BaseAddress),
                    buf, mbi.RegionSize, ctypes.byref(got),
                )
                if ok and got.value > 0:
                    data = buf.raw[:got.value]
                    _scan_data_for_signatures(
                        data, mbi.BaseAddress, literals, findings,
                    )

            addr = mbi.BaseAddress + mbi.RegionSize
            if addr >= _MAX_USER_ADDRESS:
                break
    finally:
        kernel32.CloseHandle(handle)

    return findings


def _scan_data_for_signatures(data, base_addr, literals, findings):
    for sig, category in literals.items():
        offset = 0
        while True:
            pos = data.find(sig, offset)
            if pos == -1:
                break
            if _is_word_boundary(data, pos - 1) and _is_word_boundary(data, pos + len(sig)):
                findings.append({
                    'address': hex(base_addr + pos),
                    'signature': sig.decode('latin-1', 'replace'),
                    'category': category,
                })
            offset = pos + 1


# ---------------------------------------------------------------------------
# Python-native mod scanner (ported from checkmods_standalone.ps1)
# ---------------------------------------------------------------------------
_XAIRO_MIN_VERSION = (25, 3, 0)
_MODRINTH_API = 'https://api.modrinth.com/v2'

_SCAN_DIRS = [
    os.path.join(os.environ.get('USERPROFILE', 'C:\\'), 'Downloads'),
    os.path.join(os.environ.get('USERPROFILE', 'C:\\'), 'Desktop'),
    os.path.join(os.environ.get('USERPROFILE', 'C:\\'), 'Documents'),
    os.path.join(os.environ.get('APPDATA', ''), '.minecraft', 'mods'),
    os.path.join(
        os.environ.get('APPDATA', ''), '.tlauncher', 'legacy',
        'Minecraft', 'game', 'mods',
    ),
    os.path.join(os.environ.get('APPDATA', ''), 'PrismLauncher', 'instances'),
    os.path.join(os.environ.get('LOCALAPPDATA', ''), 'PrismLauncher', 'instances'),
    os.path.join(
        os.environ.get('USERPROFILE', 'C:\\'),
        'curseforge', 'minecraft', 'Instances',
    ),
    os.path.join(os.environ.get('USERPROFILE', 'C:\\'), '.lunarclient', 'profiles'),
    os.path.join(os.environ.get('APPDATA', ''), 'MultiMC', 'instances'),
    os.path.join(os.environ.get('LOCALAPPDATA', ''), 'MultiMC', 'instances'),
    os.path.join(os.environ.get('APPDATA', ''), 'ATLauncher', 'instances'),
    os.path.join(os.environ.get('APPDATA', ''), 'PolyMC', 'instances'),
    os.path.join(os.environ.get('LOCALAPPDATA', ''), 'PolyMC', 'instances'),
    os.path.join(os.environ.get('LOCALAPPDATA', ''), 'GDLauncher', 'instances'),
    os.path.join(os.environ.get('APPDATA', ''), 'hmcl'),
    os.path.join(os.environ.get('APPDATA', ''), '.technic', 'mods'),
    os.path.join(os.environ.get('APPDATA', ''), '.minecraft', 'SKlauncher', 'mods'),
    os.path.join(os.environ.get('APPDATA', ''), '.legacyfabric', 'mods'),
]

_EXCLUDE_DIRS = frozenset({
    os.environ.get('SystemRoot', 'C:\\Windows').lower(),
    os.environ.get('ProgramFiles', 'C:\\Program Files').lower(),
    os.environ.get('ProgramFiles(x86)', 'C:\\Program Files (x86)').lower(),
    os.environ.get('ProgramData', 'C:\\ProgramData').lower(),
})

_EXCLUDE_FOLDER_NAMES = frozenset({
    'libraries', 'assets', 'runtime', 'versions',
    'jdk', 'jre', 'java', 'python', 'node_modules',
    'gradle', 'maven', 'pip', 'venv',
    '__pycache__', '.git', '.idea', '.vs',
})

_EXCLUDE_PATH_PATTERNS = ('\\libraries\\', '\\assets\\', '\\runtime\\', '\\versions\\')


def _load_red_names_for_mods():
    from core.memory_scan import _load_red_names
    return _load_red_names()


def _read_mod_metadata(jar_path):
    meta = {
        'name': None, 'version': None, 'modloader': None,
        'authors': [], 'description': None,
    }

    try:
        with zipfile.ZipFile(jar_path, 'r') as zf:
            names = zf.namelist()
            _read_fabric_meta(zf, names, meta)
            _read_quilt_meta(zf, names, meta)
            _read_forge_meta(zf, names, meta)
            _read_legacy_meta(zf, names, meta)
            _read_manifest_meta(zf, names, meta)
    except Exception:
        pass

    return meta


def _read_fabric_meta(zf, names, meta):
    if 'fabric.mod.json' not in names:
        return
    try:
        data = json.loads(zf.read('fabric.mod.json'))
        meta['name'] = data.get('name')
        meta['version'] = data.get('version')
        meta['description'] = data.get('description')
        meta['modloader'] = 'Fabric'
        if data.get('authors'):
            meta['authors'] = [str(a) for a in data['authors']]
    except Exception:
        pass


def _read_quilt_meta(zf, names, meta):
    if 'quilt.mod.json' not in names:
        return
    try:
        data = json.loads(zf.read('quilt.mod.json'))
        ql = data.get('quilt_loader', {}).get('metadata', {})
        if not meta['name']:
            meta['name'] = ql.get('name')
        if not meta['version']:
            meta['version'] = ql.get('version')
        meta['modloader'] = 'Quilt'
    except Exception:
        pass


def _read_forge_meta(zf, names, meta):
    for n in names:
        if n.endswith('META-INF/mods.toml') or (
            n.endswith('mods.toml') and 'META-INF' not in n
        ):
            try:
                toml_str = zf.read(n).decode('utf-8', errors='replace')
                m = re.search(r'displayName\s*=\s*"(.+)"', toml_str)
                if m and not meta['name']:
                    meta['name'] = m.group(1)
                m = re.search(r'version\s*=\s*"(.+)"', toml_str)
                if m and not meta['version']:
                    meta['version'] = m.group(1)
                if not meta['modloader']:
                    meta['modloader'] = 'Forge'
            except Exception:
                pass
            break


def _read_legacy_meta(zf, names, meta):
    if 'mcmod.info' not in names:
        return
    try:
        data = json.loads(zf.read('mcmod.info'))
        if isinstance(data, list) and data:
            if not meta['name']:
                meta['name'] = data[0].get('name')
            if not meta['version']:
                meta['version'] = data[0].get('version')
            if not meta['description']:
                meta['description'] = data[0].get('description')
    except Exception:
        pass


def _read_manifest_meta(zf, names, meta):
    if 'META-INF/MANIFEST.MF' not in names:
        return
    try:
        mf = zf.read('META-INF/MANIFEST.MF').decode('utf-8', errors='replace')
        m = re.search(r'^Implementation-Title:\s*(.+)$', mf, re.MULTILINE)
        if m and not meta['name']:
            meta['name'] = m.group(1).strip()
        m = re.search(r'^Implementation-Version:\s*(.+)$', mf, re.MULTILINE)
        if m and not meta['version']:
            meta['version'] = m.group(1).strip()
    except Exception:
        pass


def _get_jar_class_names(jar_path):
    classes = []
    try:
        with zipfile.ZipFile(jar_path, 'r') as zf:
            for entry in zf.namelist():
                if entry.endswith('.class'):
                    cls = entry.replace('/', '.').replace('.class', '')
                    classes.append(cls)
    except Exception:
        pass
    return classes


def _compute_sha512(filepath):
    sha = hashlib.sha512()
    try:
        with open(filepath, 'rb') as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                sha.update(chunk)
        return sha.hexdigest()
    except (OSError, PermissionError):
        return None


def _modrinth_lookup(sha512):
    url = f'{_MODRINTH_API}/version_file/{sha512}?algorithm=sha512'
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'HolyCheck/1.0'})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
            return {
                'found': True,
                'name': data.get('name'),
                'project_id': data.get('project_id'),
                'version_number': data.get('version_number'),
            }
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {'found': False}
        return None
    except Exception:
        return None


def _parse_version(vstr):
    if not vstr:
        return None
    m = re.search(r'(\d+)\.(\d+)(?:\.(\d+))?', vstr)
    if m:
        return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def _check_xaero(meta, jar_path):
    name = (meta.get('name') or '').lower()
    if 'xaero' in name:
        ver = _parse_version(meta.get('version'))
        if ver and ver >= _XAIRO_MIN_VERSION:
            return True

    classes = _get_jar_class_names(jar_path)
    has_xaero = any(
        'xaero' in c.lower() or 'minimap' in c.lower()
        for c in classes
    )
    if has_xaero:
        for c in classes:
            if 'version' in c.lower():
                ver = _parse_version(c)
                if ver and ver >= _XAIRO_MIN_VERSION:
                    return True

    return False


def _check_renamed_cheat(meta, jar_path):
    jar_name = os.path.splitext(os.path.basename(jar_path))[0].lower().replace(' ', '')
    meta_name = (meta.get('name') or '').lower().replace(' ', '')

    if meta_name:
        max_len = max(len(jar_name), len(meta_name))
        if max_len > 0:
            diff = (
                sum(1 for a, b in zip(jar_name, meta_name) if a != b)
                + abs(len(jar_name) - len(meta_name))
            )
            if diff / max_len > 0.5:
                return True, (
                    f"filename '{os.path.basename(jar_path)}' differs "
                    f"from internal name '{meta.get('name')}'"
                )

    if jar_path.lower().endswith('.jar.jar'):
        return True, 'double .jar.jar extension'

    try:
        with zipfile.ZipFile(jar_path, 'r') as zf:
            nested = [
                n for n in zf.namelist()
                if n.endswith('.jar') and zf.getinfo(n).file_size > 10000
            ]
            if nested:
                return True, f'contains nested .jar: {", ".join(nested[:3])}'
    except Exception:
        pass

    return False, None


def run_checkmods_python(full_scan=False, extra_dirs=None, progress_cb=None):
    if progress_cb:
        progress_cb(0, 'loading cheat database...')
    red_names = _load_red_names_for_mods()

    scan_dirs = list(_SCAN_DIRS)
    if extra_dirs:
        for d in extra_dirs:
            if d and d.strip():
                scan_dirs.append(d.strip())
                mods_dir = os.path.join(d.strip(), 'mods')
                if os.path.isdir(mods_dir):
                    scan_dirs.append(mods_dir)

    if progress_cb:
        progress_cb(5, 'scanning directories for .jar files...')

    all_jars = {}
    scanned_dirs = []

    for dir_pattern in scan_dirs:
        if not dir_pattern or not os.path.exists(dir_pattern):
            continue
        if any(dir_pattern.lower().startswith(ex) for ex in _EXCLUDE_DIRS):
            continue

        scanned_dirs.append(dir_pattern)
        try:
            for root, dirs, files in os.walk(dir_pattern):
                folder_name = os.path.basename(root).lower()
                if folder_name in _EXCLUDE_FOLDER_NAMES:
                    dirs.clear()
                    continue
                if any(pat in root.lower() for pat in _EXCLUDE_PATH_PATTERNS):
                    dirs.clear()
                    continue

                for f in files:
                    ext = os.path.splitext(f)[1].lower()
                    if ext != '.jar':
                        continue
                    fp = os.path.join(root, f)
                    try:
                        sz = os.path.getsize(fp)
                    except OSError:
                        continue
                    if sz < 1000:
                        continue

                    key = fp.lower()
                    if key not in all_jars:
                        all_jars[key] = {'name': f, 'path': fp, 'size': sz}

        except (OSError, PermissionError):
            pass

    if progress_cb:
        progress_cb(30, f'found {len(all_jars)} .jar files, analyzing...')

    results = _init_mod_results(scanned_dirs, len(all_jars))

    total = len(all_jars)
    for idx, (key, jar) in enumerate(all_jars.items()):
        if progress_cb and idx % 10 == 0:
            pct = 30 + int((idx / max(total, 1)) * 65)
            progress_cb(pct, f'analyzing {jar["name"]}...')

        _analyze_single_mod(jar, red_names, results)

    if progress_cb:
        progress_cb(100, 'done')

    return results


def _init_mod_results(scanned_dirs, total_mods):
    return {
        'Cheats': [],
        'Renamed': [],
        'Unknown': [],
        'XaeroMinimap25': [],
        'ScannedDirs': scanned_dirs,
        'TotalMods': total_mods,
        'TotalArchives': 0,
        'Stats': {
            'KnownClean': 0, 'KnownCheat': 0, 'Renamed': 0,
            'Unknown': 0, 'XaeroFlagged': 0, 'Failed': 0,
        },
        'Errors': [],
    }


def _analyze_single_mod(jar, red_names, results):
    fp = jar['path']
    fname_lower = jar['name'].lower()

    # 1. Check filename against red names
    cheat_hit = _find_red_name_match(fname_lower, red_names)
    if cheat_hit:
        results['Cheats'].append({
            'FileName': jar['name'], 'Path': jar['path'],
            'Size': jar['size'], 'Match': cheat_hit, 'Type': 'known_name',
        })
        results['Stats']['KnownCheat'] += 1
        return

    # 2. Check metadata name against red names
    meta = _read_mod_metadata(fp)
    if meta['name']:
        cheat_hit = _find_red_name_match(meta['name'].lower(), red_names)
        if cheat_hit:
            results['Cheats'].append({
                'FileName': jar['name'], 'Path': jar['path'],
                'Size': jar['size'], 'Match': cheat_hit,
                'Type': 'known_metadata',
                'MetadataName': meta['name'],
                'MetadataVersion': meta['version'],
            })
            results['Stats']['KnownCheat'] += 1
            return

    # 3. Xaero's Minimap check
    if _check_xaero(meta, fp):
        results['XaeroMinimap25'].append({
            'FileName': jar['name'], 'Path': jar['path'],
            'Size': jar['size'],
            'MetadataName': meta['name'],
            'MetadataVersion': meta['version'],
        })
        results['Stats']['XaeroFlagged'] += 1

    # 4. Renamed cheat check
    renamed, reason = _check_renamed_cheat(meta, fp)
    if renamed:
        results['Renamed'].append({
            'FileName': jar['name'], 'Path': jar['path'],
            'Size': jar['size'], 'Reason': reason,
            'MetadataName': meta['name'],
        })
        results['Stats']['Renamed'] += 1

    # 5. Modrinth API lookup
    sha512 = _compute_sha512(fp)
    if sha512:
        modrinth = _modrinth_lookup(sha512)
        if modrinth and modrinth.get('found'):
            results['Stats']['KnownClean'] += 1
        elif modrinth and not modrinth.get('found'):
            results['Unknown'].append({
                'FileName': jar['name'], 'Path': jar['path'],
                'Size': jar['size'], 'Sha512': sha512,
                'MetadataName': meta['name'],
            })
            results['Stats']['Unknown'] += 1
    else:
        results['Stats']['Failed'] += 1


def _find_red_name_match(name, red_names):
    for cn in red_names:
        if cn in name:
            return cn
    return None
