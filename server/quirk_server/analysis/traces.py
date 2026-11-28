"""Checks whether files seen in execution traces still exist, plus game
library markers (Impact/Baritone/X-Ray folders)."""

from __future__ import annotations

from .. import launchers
from .. import signatures as sig
from ..report import StageReport
from . import prefetch
from .common import Volumes, fmt_ts, in_user_dir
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


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("stat_paths", "Traced files")
    entries = [e for e in raw.get("entries") or [] if isinstance(e, dict)]
    gone_rows, present_rows, transient_rows = [], [], []
    vols = Volumes(ctx)
    java_refs = {p.lower() for p in prefetch.java_references(ctx.stage_raw("prefetch"), vols)}
    for e in entries:
        path = e.get("path") or ""
        low = path.lower().replace("/", "\\")
        marker = next(((m, v) for m, v in sig.GAME_LIBRARY_MARKERS.items() if low.endswith(m.lower().replace("/", "\\"))), None)
        if marker:
            if e.get("exists"):
                label, sev = marker[1]
                rep.add(sev, f"{label} present in the game folder", path, "game_libs")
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
        if low in java_refs:
            sev = "detect" if hits else "warning"
            rep.add(sev, f"File loaded by Java no longer exists: {basename(path)}",
                    f"{path} was loaded by java/javaw (prefetch) but has since been deleted.", "deleted_java_ref")
        elif hits:
            rep.add("detect", f"{hits[0].label} was run and then deleted", path, "deleted")
    if gone_rows:
        rep.add("info", "Executed files that no longer exist", f"{len(gone_rows)} file(s), see table.", "deleted")
    rep.stat("Paths checked", len(entries))
    rep.stat("Missing", len(gone_rows))
    rep.table("Traced files that no longer exist", ["Path"], gone_rows, open=bool(gone_rows) and len(gone_rows) <= 20)
    rep.table("Traced files still present", ["Path", "Size", "Modified (UTC)"], present_rows)
    rep.table("Per-launch launcher files (deleted by the launcher)", ["Path"], transient_rows)
    return rep
