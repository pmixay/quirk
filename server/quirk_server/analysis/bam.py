from __future__ import annotations

from .. import signatures as sig
from ..report import StageReport
from .common import DAY, RECENT, Anchors, Volumes, ago, filetime_to_unix, fmt_ts, in_user_dir, in_windows_dir
from .context import AnalysisContext
from .libraries import judge_library_image, verdict_title
from .names import basename, extension, extension_class, has_invisible_chars, match_exec_name


def judge_executed(path: str, ts: int | None, since: int, active_from: int | None = None) -> list[tuple[str, str, str, bool]]:
    """Rules shared by every execution trace (BAM, UserAssist, MuiCache, PCA):
    returns ``(severity, title, category, inactive)``. ``since`` starts the
    recency window (:attr:`Anchors.since`). Inactive threats: a named cheat
    run before ``active_from`` (:attr:`Anchors.active_from`) or at an unknown
    time; generic evidence (disguise, masquerade) only when its run is known
    to be before ``active_from``."""
    out: list[tuple[str, str, str, bool]] = []
    name = basename(path)
    ext = extension(name)
    stale = bool(ts) and active_from is not None and ts < active_from
    old = stale or (not ts and active_from is not None)  # named cheats only
    for h in match_exec_name(path):
        if h.severity == "detect":
            if ts and ts >= since:
                out.append(("detect", f"{h.label} was run {RECENT}", "cheat_name", False))
            else:
                out.append(("detect", f"{h.label} was run", "cheat_name", old))
        else:
            out.append(("info", f"Program with a generic cheat name ({h.label}) was run", "weak_name", False))
    cls = extension_class(name)
    if cls == "library":
        v = judge_library_image(path)
        if v.severity:
            title, cat = verdict_title(v, path)
            out.append((v.severity, title, cat, stale and v.severity == "detect"))
    elif cls == "data":
        out.append(("detect", f"Program disguised as a {ext} file was run", "fake_ext", stale))
    elif cls == "unusual" and ext not in (".lnk", ".url"):
        out.append(("warning", f"Program with an unusual extension ({ext}) was run", "fake_ext", False))
    if name.lower() in sig.SYSTEM_BINARY_NAMES and path[1:3] == ":\\" and not in_windows_dir(path[2:]):
        out.append(("detect", f"Windows system binary name run from {path.rsplit(chr(92), 1)[0]}", "masquerade", stale))
    if has_invisible_chars(name):
        out.append(("detect", "Program name contains invisible/bidirectional characters", "masquerade", stale))
    return out


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("bam", "Execution history (BAM)")
    a = Anchors(ctx)
    vols = Volumes(ctx)
    if raw.get("error"):
        rep.add("warning", "BAM registry could not be read", raw["error"], "tamper")
    entries = []
    for e in raw.get("entries") or []:
        path = vols.normalize(e.get("path") or "")
        entries.append((path, filetime_to_unix(e.get("filetime")), e.get("sid") or ""))
    entries.sort(key=lambda x: x[1] or 0, reverse=True)
    rep.stat("Entries", len(entries))
    rep.stat("Run since boot", sum(1 for _, ts, _ in entries if ts and a.boot and ts >= a.boot))

    flagged = []
    for path, ts, sid in entries:
        for sev, title, cat, old in judge_executed(path, ts, a.since, a.active_from):
            rep.add(sev, title, f"{path}, last run {fmt_ts(ts)} UTC" if ts else path, cat, old)
            flagged.append([path, fmt_ts(ts), title])
    if not entries and not raw.get("error"):
        rep.add("warning", "BAM has no entries", "The BAM service may be disabled or its data cleared.", "tamper")

    rep.table("Flagged entries", ["Path", "Last run (UTC)", "Reason"], flagged, open=True)
    rep.table(
        "Programs from user folders",
        ["Path", "Last run (UTC)", "Ago"],
        [[p, fmt_ts(ts), ago(ts, a.t0)] for p, ts, _ in entries if in_user_dir(p)],
    )
    rep.table("All entries (most recent first)", ["Path", "Last run (UTC)", "Ago", "SID"],
              [[p, fmt_ts(ts), ago(ts, a.t0), sid] for p, ts, sid in entries], cap=500)
    return rep


def executed_paths(raw: dict | None, vols: Volumes) -> list[str]:
    return [vols.normalize(e.get("path") or "") for e in (raw or {}).get("entries") or []]
