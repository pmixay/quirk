from __future__ import annotations

from ..report import StageReport
from .common import RECENT, Anchors, fmt_ts, mods_dir
from .context import AnalysisContext
from .names import extension, match_exec_name

_EXEC_ARCHIVES = (".jar", ".exe", ".dll", ".zip", ".rar", ".7z", ".bat", ".cmd")


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("recycle_bin", "Recycle Bin")
    a = Anchors(ctx)
    entries = sorted((e for e in raw.get("entries") or [] if isinstance(e, dict)),
                     key=lambda e: e.get("deleted_unix") or 0, reverse=True)
    rep.stat("Items", len(entries))
    for err in raw.get("errors") or []:
        rep.add("info", "Recycle Bin partially unreadable", err, "error")

    during = []
    for e in entries:
        path = e.get("original_path") or ""
        ts = e.get("deleted_unix")
        ext = extension(path)
        hits = [h for h in match_exec_name(path) if h.severity == "detect"]
        if hits:
            rep.add("detect", f"{hits[0].label} file in the Recycle Bin", f"{path}, deleted {fmt_ts(ts)} UTC", "cheat_name")
        if ts and ts >= a.since and ext in _EXEC_ARCHIVES:
            during.append(path)
        elif ext == ".jar" and mods_dir(path) and not hits:
            rep.add("info", "Mod deleted to the Recycle Bin", f"{path}, {fmt_ts(ts)} UTC", "mods")
    if during:
        rep.add("detect", f"Executables/archives deleted {RECENT}",
                f"{len(during)} item(s) moved to the Recycle Bin, e.g. {during[0]}. {a.window_note()}", "tamper")
    for sid, mtime in raw.get("bins") or []:
        if mtime and mtime >= a.since and not during:
            rep.add("warning", f"Recycle Bin changed {RECENT}",
                    f"Folder of {sid} modified {fmt_ts(mtime)} UTC (emptied or files deleted). {a.window_note()}", "tamper")

    rep.table("Items (most recent first)", ["Original path", "Size", "Deleted (UTC)", "SID"],
              [[e.get("original_path"), e.get("size"), fmt_ts(e.get("deleted_unix")), e.get("sid")] for e in entries],
              cap=500, open=bool(entries) and len(entries) <= 30)
    rep.table("Bins", ["SID", "Last change (UTC)"], [[sid, fmt_ts(m)] for sid, m in raw.get("bins") or []])
    return rep
