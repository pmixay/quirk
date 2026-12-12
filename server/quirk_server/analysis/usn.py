from __future__ import annotations

from collections import defaultdict

from .. import launchers
from ..report import StageReport
from .common import RECENT, Anchors, Volumes, filetime_to_unix, fmt_ts, mods_dir, relevant_deletion
from .context import AnalysisContext
from .names import extension, invisible_chars, match_exec_name
from .prefetch import java_references, pf_exe_part

DELETED_RECENT = f"deleted {RECENT}"
#: Files whose wipe-and-delete is reported.
_WIPE_EXT = (".jar", ".exe", ".dll")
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
    # programs, scripts and archives whose name holds invisible characters: path -> (time, characters)
    invisible: dict[str, tuple[int, str]] = {}
    deleted_rows: list[list] = []
    rename_rows: list[list] = []
    total = 0
    seen_deletes: set[tuple[str, str]] = set()
    history: dict[str, list[tuple[int, str, str]]] = defaultdict(list)
    downloaded: set[str] = set()
    # where a file whose folder is gone used to be: Java's prefetch remembers
    # the full paths of what it loaded
    known_paths: dict[str, list[str]] = defaultdict(list)
    known_paths_all = java_references(ctx.stage_raw("prefetch"), Volumes(ctx))
    for ref in known_paths_all:
        known_paths[ref.rsplit("\\", 1)[-1].lower()].append(ref)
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
            if r.get("parent") and ext in _WIPE_EXT:
                key = path.lower()
                prev = olds.get(r.get("file_ref") or 0) if _has(reasons, "rename_new") else None
                if prev and (prev.get("name") or "").lower().endswith(".crdownload"):
                    downloaded.add(key)  # a finished browser download
                if _has(reasons, "delete"):
                    history[key].append((ts, "delete", path))
                elif _has(reasons, "create"):
                    history[key].append((ts, "create", path))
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
            if ext in _INTERESTING_EXT and (chars := invisible_chars(fname)):
                invisible[path] = (max(ts, invisible.get(path, (0, ""))[0]), ", ".join(dict.fromkeys(chars)))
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
                    if "\\" not in path and known_paths.get(fname.lower()):
                        cands = known_paths[fname.lower()]
                        if all(launchers.is_transient_launcher_file(c) for c in cands):
                            path = cands[0]  # e.g. Lunar's Fabric shim folder, removed with its folder
                        elif len(set(c.lower() for c in cands)) == 1:
                            path = cands[0]
                    if not hits and (launchers.is_transient_launcher_record(fname, r.get("parent"))
                                     or ("\\" in path and launchers.is_transient_launcher_file(path))):
                        # Modrinth's theseus.jar / extracted natives: the
                        # launcher deletes them when the game exits.
                        note = "per-launch launcher file"
                    elif during and relevant_deletion(path):
                        note = DELETED_RECENT
                    elif during and "\\" not in path and ext in _UNKNOWN_FOLDER_EXT:
                        note = DELETED_UNKNOWN
                    elif a.java_start and ts >= a.java_start and ext == ".jar" and mods_dir(path):
                        note = "mod deleted while Minecraft was running"
                    if (fmt_ts(ts), path.lower()) not in seen_deletes:  # the journal can hold the same delete twice
                        seen_deletes.add((fmt_ts(ts), path.lower()))
                        deleted_rows.append([fmt_ts(ts), path, note])
        if pf_deleted_recent >= 3:
            rep.add("detect", f"Prefetch files deleted {RECENT}", f"{pf_deleted_recent} .pf files on {name}.", "tamper")
        rep.stat(f"Journal {name}", f"{len(recs)} records" + (f", oldest {fmt_ts(oldest)}" if oldest else ""))

    # Self-destruct: a file deleted, written again and deleted within seconds
    # (its content overwritten before it goes), as Doomsday's loader does.
    java_ran = {k.lower() for k in known_paths_all}
    for key, ev in history.items():
        for i in range(len(ev) - 2):
            (t1, k1, p), (_, k2, _), (t3, k3, _) = ev[i], ev[i + 1], ev[i + 2]
            if (k1, k2, k3) == ("delete", "create", "delete") and t3 - t1 <= 5:
                ran = key in java_ran
                how = "downloaded, " if key in downloaded else ""
                rep.add("detect" if ran else "warning", "File wiped and deleted" + (" after Java ran it" if ran else ""),
                        f"{p} at {fmt_ts(t3)} UTC: {how}{'run with Java, ' if ran else ''}then deleted, written again and deleted "
                        "within seconds. Self-destructing loaders overwrite their file this way before removing it.", "tamper",
                        a.stale(t3))
                break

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
    if invisible:
        rows = sorted(([fmt_ts(t), p, c] for p, (t, c) in invisible.items()), key=lambda r: r[0], reverse=True)
        newest = max(t for t, _ in invisible.values())
        rep.add("warning", "Invisible characters in program or archive names",
                f"{len(rows)} file(s) whose name holds characters that show nothing, a way to hide a name from a search:\n"
                + _file_list(rows), "masquerade", a.inactive(newest))
        rep.table("Names with invisible characters", ["Last change (UTC)", "Path", "Characters"], rows, open=True)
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
