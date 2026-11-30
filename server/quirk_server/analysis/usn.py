from __future__ import annotations

from collections import defaultdict

from .. import launchers
from ..report import StageReport
from .common import RECENT, Anchors, filetime_to_unix, fmt_ts, mods_dir, relevant_deletion
from .context import AnalysisContext
from .names import extension, match_exec_name
from .prefetch import pf_exe_part

DELETED_RECENT = f"deleted {RECENT}"
DELETED_UNKNOWN = f"deleted {RECENT}, folder unknown"
#: Without a folder only these count (an updater rarely deletes them).
_UNKNOWN_FOLDER_EXT = (".jar", ".exe")


def _file_list(rows: list[list], limit: int = 10) -> str:
    """One line per deleted file: full path (or name) and time."""
    rows = sorted(rows, key=lambda r: r[0], reverse=True)
    lines = [f"- {r[1]} at {r[0]} UTC" for r in rows[:limit]]
    if len(rows) > limit:
        lines.append(f"and {len(rows) - limit} more (see the table)")
    return "\n".join(lines)
_INTERESTING_EXT = (".jar", ".exe", ".dll", ".zip", ".rar", ".7z", ".bat", ".cmd", ".ps1", ".vbs")


def _has(reasons: list[str], word: str) -> bool:
    return any(word in r.lower() for r in reasons)


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("usn_journal", "File system journal")
    a = Anchors(ctx)
    cheat_rows: list[list] = []
    deleted_rows: list[list] = []
    rename_rows: list[list] = []
    total = 0
    for vol in raw.get("volumes") or []:
        name = vol.get("volume") or "?"
        recs = [r for r in vol.get("records") or [] if isinstance(r, dict)]
        total += len(recs)
        if vol.get("error"):
            system_vol = name.upper().startswith("C")
            err = vol["error"].lower()
            # ERROR_JOURNAL_NOT_ACTIVE (1179) / ERROR_JOURNAL_DELETE_IN_PROGRESS (1178):
            # Windows keeps the journal on the system drive on; someone deleted it
            off = "not active" in err or "1179" in err or "1178" in err or "delete in progress" in err
            if system_vol and off:
                rep.add("detect", f"USN journal on {name} is turned off",
                        f"{vol['error']}. Windows keeps it on for the system drive; it is deleted with fsutil usn deletejournal "
                        "to erase file history.", "tamper")
            else:
                rep.add("info", f"USN journal on {name} unavailable", vol["error"], "tamper")
            continue
        created = filetime_to_unix(vol.get("journal_id"))
        if created and created >= a.since and not (a.install and a.install >= a.since):
            rep.add("detect", f"USN journal on {name} was recreated {RECENT}",
                    f"Journal ID corresponds to {fmt_ts(created)} UTC.", "tamper")
        oldest = vol.get("oldest_record_unix")

        # Pair renames by file reference.
        olds: dict[int, dict] = {}
        pf_deleted_recent = 0
        for r in sorted(recs, key=lambda x: x.get("time_unix") or 0):
            reasons = [str(x) for x in r.get("reasons") or []]
            fname = r.get("name") or ""
            ts = r.get("time_unix") or 0
            path = f"{r.get('parent') or ''}\\{fname}" if r.get("parent") else fname
            ext = extension(fname)
            during = ts >= a.since
            if _has(reasons, "rename_old"):
                olds[r.get("file_ref") or 0] = r
            if _has(reasons, "rename_new"):
                old = olds.pop(r.get("file_ref") or 0, None)
                if old:
                    old_name = old.get("name") or ""
                    rename_rows.append([fmt_ts(ts), old_name, fname, r.get("parent") or ""])
                    if old_name.lower().endswith(".pf") and fname.lower().endswith(".pf"):
                        if pf_exe_part(old_name).upper() != pf_exe_part(fname).upper():
                            rep.add("detect", "Prefetch file renamed (trace cleaning)",
                                    f"{old_name} → {fname} at {fmt_ts(ts)} UTC", "tamper")
                    old_hits = [h for h in match_exec_name(old_name) if h.severity == "detect"]
                    if old_hits and not [h for h in match_exec_name(fname) if h.severity == "detect"]:
                        rep.add("detect", f"{old_hits[0].label} file renamed to hide it",
                                f"{old_name} → {fname} at {fmt_ts(ts)} UTC ({r.get('parent') or name})", "trace", a.inactive(ts))
            hits = [h for h in match_exec_name(fname) if h.severity == "detect"]
            deleted = _has(reasons, "delete")
            if hits:
                action = "deleted" if deleted else ("created" if _has(reasons, "create") else "modified")
                rep.add("detect", f"{hits[0].label} file {action}", f"{path} at {fmt_ts(ts)} UTC", "trace", a.inactive(ts))
                cheat_rows.append([fmt_ts(ts), path, action, hits[0].label])
            if deleted:
                # extension() strips the prefetch "-HASH.pf" suffix, so test the raw name
                if fname.lower().endswith(".pf"):
                    if during:
                        pf_deleted_recent += 1
                elif ext in _INTERESTING_EXT:
                    note = ""
                    if not hits and launchers.is_transient_launcher_record(fname, r.get("parent")):
                        # Modrinth's theseus.jar / extracted natives: the
                        # launcher deletes them when the game exits.
                        note = "per-launch launcher file"
                    elif during and relevant_deletion(path):
                        note = DELETED_RECENT
                    elif during and "\\" not in path and ext in _UNKNOWN_FOLDER_EXT:
                        note = DELETED_UNKNOWN
                    elif a.java_start and ts >= a.java_start and ext == ".jar" and mods_dir(path):
                        note = "mod deleted while Minecraft was running"
                    deleted_rows.append([fmt_ts(ts), path, note])
        if pf_deleted_recent >= 3:
            rep.add("detect", f"Prefetch files deleted {RECENT}", f"{pf_deleted_recent} .pf files on {name}.", "tamper")
        rep.stat(f"Journal {name}", f"{len(recs)} records" + (f", oldest {fmt_ts(oldest)}" if oldest else ""))

    during_deletes = [r for r in deleted_rows if r[2] == DELETED_RECENT]
    if during_deletes:
        rep.add("detect", f"Executables/archives/mods deleted {RECENT}", _file_list(during_deletes), "tamper")
    unknown_deletes = [r for r in deleted_rows if r[2] == DELETED_UNKNOWN]
    if unknown_deletes:
        rep.add("warning", f"Files deleted {RECENT}, folder unknown",
                _file_list(unknown_deletes) + "\nThe folder was deleted too, so where the files were is not known.", "tamper")
    mod_deletes = [r for r in deleted_rows if r[2].startswith("mod deleted")]
    if mod_deletes:
        rep.add("warning", "Mods deleted while Minecraft was running",
                f"{len(mod_deletes)} jar(s), e.g. {mod_deletes[0][1]}", "trace")
    rep.stat("Records", total)
    rep.table("Cheat-named files in the journal", ["Time (UTC)", "Path", "Action", "Match"], cheat_rows, open=True)
    rep.table("Deleted executables / archives / mods", ["Time (UTC)", "Path", "Note"],
              sorted(deleted_rows, key=lambda r: r[0], reverse=True), cap=400)
    rep.table("Renames", ["Time (UTC)", "Old name", "New name", "Folder"],
              sorted(rename_rows, key=lambda r: r[0], reverse=True), cap=300)
    return rep


def deleted_paths(raw: dict | None) -> dict[str, int]:
    out: dict[str, int] = defaultdict(int)
    for vol in (raw or {}).get("volumes") or []:
        for r in vol.get("records") or []:
            if _has([str(x) for x in r.get("reasons") or []], "delete"):
                out[(r.get("name") or "").lower()] = max(out[(r.get("name") or "").lower()], r.get("time_unix") or 0)
    return out
