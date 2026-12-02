from __future__ import annotations

from ..report import StageReport
from .bam import judge_executed
from .common import Anchors, ago, filetime_to_unix, fmt_ts
from .context import AnalysisContext

#: Known-folder GUIDs that prefix UserAssist names.
KNOWN_FOLDERS = {
    "{1ac14e77-02e7-4e5d-b744-2eb1ae5198b7}": "C:\\Windows\\System32",
    "{6d809377-6af0-444b-8957-a3773f02200e}": "C:\\Program Files",
    "{7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e}": "C:\\Program Files (x86)",
    "{f38bf404-1d43-42f2-9305-67de0b28fc23}": "C:\\Windows",
    "{d65231b0-b2f1-4857-a4ce-a8e7c6ea7d27}": "C:\\Windows\\SysWOW64",
    "{374de290-123f-4565-9164-39c4925e467b}": "%USERPROFILE%\\Downloads",
    "{b4bfcc3a-db2c-424c-b029-7fe99a87c641}": "%USERPROFILE%\\Desktop",
    "{fdd39ad0-238f-46af-adb4-6c85480369c7}": "%USERPROFILE%\\Documents",
    "{0762d272-c50a-4bb0-a382-697dcd729b80}": "%USERPROFILE%",
}


def resolve(name: str) -> str:
    low = name.lower()
    for guid, folder in KNOWN_FOLDERS.items():
        if low.startswith(guid):
            return folder + name[len(guid):]
    return name


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("user_assist", "UserAssist")
    a = Anchors(ctx)
    if raw.get("error"):
        rep.add("info", "UserAssist could not be read", raw["error"], "error")
    entries = []
    for e in raw.get("entries") or []:
        entries.append((resolve(e.get("name") or ""), filetime_to_unix(e.get("last_run_filetime")), e.get("run_count") or 0, e.get("focus_ms") or 0))
    entries.sort(key=lambda x: x[1] or 0, reverse=True)
    rep.stat("Entries", len(entries))
    flagged = []
    for path, ts, runs, _ in entries:
        if "\\" not in path and "%" not in path:
            continue  # UEME_CTL* counters and AppIDs, not file paths
        for sev, title, cat, old in judge_executed(path, ts, a.since, a.active_from):
            rep.add(sev, f"{title} (UserAssist)", f"{path}, last run {fmt_ts(ts)} UTC, {runs} run(s)", cat, old)
            flagged.append([path, fmt_ts(ts), runs, title])
    rep.table("Flagged entries", ["Program", "Last run (UTC)", "Runs", "Reason"], flagged, open=True)
    rep.table("All entries (most recent first)", ["Program", "Last run (UTC)", "Ago", "Runs", "Focus (s)"],
              [[p, fmt_ts(ts), ago(ts, a.t0), runs, focus // 1000] for p, ts, runs, focus in entries], cap=400)
    return rep
