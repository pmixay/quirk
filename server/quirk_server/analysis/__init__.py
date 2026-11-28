"""Analysis runner: turns stored raw task results into :class:`StageReport`s.

Analysis runs in a small thread pool right after a result arrives, so the
agent gets its next task immediately and moderators see partial results while
the scan is still running.
"""

from __future__ import annotations

import json
import logging
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

import httpx

from .. import store
from ..config import Settings
from ..db import Database
from ..report import StageReport
from .context import AnalysisContext, unpack_raw

log = logging.getLogger("quirk.analysis")

Analyzer = Callable[[dict, AnalysisContext], StageReport]

#: Bump to make the panel offer re-analysis of old scans.
ANALYSIS_VERSION = 1

STAGE_TITLES = {
    "vm_check": "Virtual machine",
    "system_info": "System",
    "processes": "Processes",
    "jvm_probe": "Game internals",
    "memory_scan": "Memory",
    "mod_scan": "Mods",
    "prefetch": "Prefetch",
    "usn_journal": "File system journal",
    "bam": "Execution history (BAM)",
    "recycle_bin": "Recycle Bin",
    "services": "Services",
    "event_logs": "Event logs",
    "registry_read": "Registry traces",
    "user_assist": "UserAssist",
    "read_files": "Game & system files",
    "dll_scan": "DLL files",
    "file_check": "File types",
    "stat_paths": "Traced files",
    "upload_files": "Uploaded mods",
}


def _analyzers() -> dict[str, Analyzer]:
    from . import (
        bam,
        dlls,
        eventlogs,
        files,
        filecheck,
        jvm,
        memory,
        prefetch,
        processes,
        recycle,
        registry,
        services,
        system,
        traces,
        userassist,
        usn,
        vm,
    )

    return {
        "vm_check": vm.analyze,
        "system_info": system.analyze,
        "processes": processes.analyze,
        "jvm_probe": jvm.analyze,
        "memory_scan": memory.analyze,
        "prefetch": prefetch.analyze,
        "usn_journal": usn.analyze,
        "bam": bam.analyze,
        "recycle_bin": recycle.analyze,
        "services": services.analyze,
        "event_logs": eventlogs.analyze,
        "registry_read": registry.analyze,
        "user_assist": userassist.analyze,
        "read_files": files.analyze,
        "dll_scan": dlls.analyze,
        "file_check": filecheck.analyze,
        "stat_paths": traces.analyze,
    }


class AnalysisRunner:
    def __init__(self, db: Database, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self.pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="analysis")
        self.http = httpx.Client(timeout=httpx.Timeout(20.0, connect=10.0), headers={"User-Agent": "quirk-server/0.1"})
        self._analyzers: dict[str, Analyzer] | None = None
        self._modchecker = None
        self._lock = threading.Lock()

    def close(self) -> None:
        self.pool.shutdown(wait=False, cancel_futures=True)
        self.http.close()

    def analyzer_for(self, kind: str) -> Analyzer | None:
        with self._lock:
            if self._analyzers is None:
                self._analyzers = _analyzers()
            if kind == "mod_scan":
                if self._modchecker is None:
                    from ..modcheck import ModChecker

                    self._modchecker = ModChecker(self.db, self.settings)
                return self._modchecker.analyze
            if kind == "upload_files":
                from ..modcheck.uploads import analyze as analyze_uploads

                return analyze_uploads
            return self._analyzers.get(kind)

    def submit(self, pin_id: int, kind: str) -> None:
        self.pool.submit(self._run_safe, pin_id, kind)

    def finalize(self, pin_id: int) -> None:
        """Recomputes the verdict once every queued analysis has run."""
        self.pool.submit(store.recompute_verdict, self.db, pin_id)

    def run_sync(self, pin_id: int, kind: str) -> None:
        self._run_safe(pin_id, kind)

    def _run_safe(self, pin_id: int, kind: str) -> None:
        try:
            self._run(pin_id, kind)
        except Exception as e:
            log.exception("analysis %s for pin %s failed", kind, pin_id)
            rep = StageReport(kind, STAGE_TITLES.get(kind, kind), error=f"analysis failed: {e}")
            self._store(pin_id, kind, rep)
        finally:
            try:
                store.recompute_verdict(self.db, pin_id)
            except Exception:
                log.exception("verdict recompute failed")

    def _run(self, pin_id: int, kind: str) -> None:
        row = self.db.query_one("SELECT raw, error FROM results WHERE pin_id = ? AND kind = ?", (pin_id, kind))
        if row is None:
            return
        title = STAGE_TITLES.get(kind, kind)
        if row["error"]:
            rep = StageReport(kind, title, error=f"The agent could not complete this task: {row['error']}")
        else:
            raw = unpack_raw(row["raw"]) or {}
            analyzer = self.analyzer_for(kind)
            if analyzer is None:
                rep = StageReport(kind, title, error="no analyzer for this task")
            else:
                ctx = AnalysisContext(self.db, self.settings, pin_id, self.http if self.settings.modrinth_enabled else None)
                rep = analyzer(ctx.without_self(raw) or {}, ctx)
                rep.stage, rep.title = kind, rep.title or title
        self._store(pin_id, kind, rep)

    def _store(self, pin_id: int, kind: str, rep: StageReport) -> None:
        self.db.execute(
            "UPDATE results SET analysis = ?, analyzed_at = ? WHERE pin_id = ? AND kind = ?",
            (json.dumps(rep.to_dict(), default=str), store.now(), pin_id, kind),
        )
