"""Checks whether files seen in execution traces still exist, plus game
library markers (Impact/Baritone/X-Ray folders)."""

from __future__ import annotations

import re

from .. import launchers
from .. import signatures as sig
from ..report import StageReport
from . import prefetch
from .common import Anchors, Volumes, filetime_to_unix, fmt_ts, in_user_dir
from .context import AnalysisContext
from .names import basename, match_exec_name


def paths_to_stat(ctx: AnalysisContext) -> list[str]:
    from . import bam, prefetch, registry

    vols = Volumes(ctx)
    out: list[str] = []
    out += prefetch.java_references(ctx.stage_raw("prefetch"), vols)
    for p in bam.executed_paths(ctx.stage_raw("bam"), vols) + registry.executed_paths(ctx.stage_raw("registry_read")):
        if in_user_dir(p) or match_exec_name(p):
            out.append(p)
    return out[:1800]


#: Folders Windows, drivers and Defender update themselves (WinSxS, DriverStore,
#: the Defender platform): a file Java loaded there and that is gone was serviced.
_SYSTEM_MANAGED = re.compile(r"^[a-z]:\\(?:windows|program files(?: \(x86\))?|programdata\\microsoft)\\")


def last_runs(ctx: AnalysisContext, vols: Volumes) -> dict[str, int]:
    """Newest recorded run of each traced path (BAM, and Java's prefetch run
    for the files it loaded). MuiCache keeps no time, so its paths are absent."""
    out: dict[str, int] = {}

    def put(p: str, ts: int | None) -> None:
        if ts:
            k = p.lower()
            out[k] = max(out.get(k, 0), ts)

    for e in (ctx.stage_raw("bam") or {}).get("entries") or []:
        put(vols.normalize(e.get("path") or ""), filetime_to_unix(e.get("filetime")))
    for f in (ctx.stage_raw("prefetch") or {}).get("files") or []:
        if isinstance(f, dict) and prefetch._JAVA_PF.match(f.get("file_name") or ""):
            last = max(f.get("last_runs_unix") or [0]) or f.get("modified_unix")
            for ref in f.get("references") or []:
                put(vols.normalize(ref), last)
    return out


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("stat_paths", "Traced files")
    a = Anchors(ctx)
    entries = [e for e in raw.get("entries") or [] if isinstance(e, dict)]
    gone_rows, present_rows, transient_rows = [], [], []
    vols = Volumes(ctx)
    java_refs = {p.lower() for p in prefetch.java_references(ctx.stage_raw("prefetch"), vols)}
    runs = last_runs(ctx, vols)
    java_gone: list[str] = []
    old_gone = 0
    for e in entries:
        path = e.get("path") or ""
        low = path.lower().replace("/", "\\")
        marker = next(((m, v) for m, v in sig.GAME_LIBRARY_MARKERS.items() if low.endswith("\\" + m.lower().replace("/", "\\"))), None)
        if marker:
            if e.get("exists"):
                label, sev = marker[1]
                rep.add(sev, f"{label} present in the game folder", path, "game_libs")
            continue
        client = next((c for f, c in sig.CLIENT_FOLDERS.items() if low.endswith("\\" + f)), None)
        if client:
            if e.get("exists"):
                rep.evidence_for(client, f"its folder {path} exists ({'folder' if e.get('is_dir') else 'file'}, "
                                         f"modified {fmt_ts(e.get('modified_unix'))} UTC)")
            continue
        if low.endswith("\\baritone"):
            if e.get("exists"):
                rep.add("warning", "Baritone folder present in the game directory",
                        f"{path}, Baritone (automation) is banned on most servers.", "baritone")
            continue
        if e.get("exists"):
            present_rows.append([path, e.get("size"), fmt_ts(e.get("modified_unix"))])
            continue
        hits = [h for h in match_exec_name(path) if h.severity == "detect"]
        if not hits and launchers.is_transient_launcher_file(path):
            # Per-launch files the launcher deletes itself (Modrinth's
            # theseus.jar, extracted LWJGL natives): gone by design.
            transient_rows.append([path])
            continue
        gone_rows.append([path])
        ran = runs.get(low)
        when = f", last run {fmt_ts(ran)} UTC" if ran else ""
        if low in java_refs:
            if hits:
                rep.add("detect", f"File loaded by Java no longer exists: {basename(path)}",
                        f"{path} was loaded by java/javaw (prefetch{when}) but has since been deleted.", "deleted_java_ref",
                        a.inactive(ran))
            elif not any(t in low for t in prefetch.LAUNCHER_TREES + prefetch._TEMP_NATIVES) and not _SYSTEM_MANAGED.match(low):
                # at any age: an old cheat download stays visible (its run time is shown)
                java_gone.append(f"- {path} (last Java run {fmt_ts(ran)} UTC)" if ran else f"- {path}")
            else:
                old_gone += 1  # a launcher's, runtime's or Windows' own file, updated or uninstalled
        elif hits:
            rep.add("detect", f"{hits[0].label} was run and then deleted", path + when, "deleted", a.inactive(ran))
    if java_gone:
        more = f"\nand {len(java_gone) - 10} more (see the table)" if len(java_gone) > 10 else ""
        rep.add("warning", "Files loaded by Java no longer exist", "\n".join(java_gone[:10]) + more, "deleted_java_ref")
    if old_gone:
        rep.add("info", "Launcher, runtime and Windows files Java loaded no longer exist",
                f"{old_gone} file(s) from launcher, Java runtime, library and Windows folders (updated or uninstalled), see the table.",
                "deleted_java_ref")
    if gone_rows:
        rep.add("info", "Executed files that no longer exist", f"{len(gone_rows)} file(s), see table.", "deleted")
    rep.stat("Paths checked", len(entries))
    rep.stat("Missing", len(gone_rows))
    rep.table("Traced files that no longer exist", ["Path"], gone_rows, open=bool(gone_rows) and len(gone_rows) <= 20)
    rep.table("Traced files still present", ["Path", "Size", "Modified (UTC)"], present_rows)
    rep.table("Per-launch launcher files (deleted by the launcher)", ["Path"], transient_rows)
    return rep
