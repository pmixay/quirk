from __future__ import annotations

from .. import signatures as sig
from ..report import StageReport
from .context import AnalysisContext
from .names import basename, invisible_chars

MP3_HITBOX_SIZE = 9_400_174  # guide p6/p63: "mp3 hitboxes" loader, any extension


def real_type(magic_hex: str) -> str:
    m = (magic_hex or "").lower()
    for prefix, label in sig.MAGIC_TYPES:
        if m.startswith(prefix):
            return label
    return "unknown"


def _int(raw: dict, key: str) -> int:
    v = raw.get(key)
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


def _cut_short(raw: dict, listed: int, total: int) -> tuple[str, str] | None:
    """(title, detail) of the note when the check did not cover everything."""
    from ..plan import FILE_CHECK_TIME_BUDGET_MS

    scanned, found = _int(raw, "scanned"), _int(raw, "candidates")
    stopped = raw.get("stopped")
    if stopped == "time_budget":
        secs = FILE_CHECK_TIME_BUDGET_MS // 1000
        if found > scanned:
            return ("File type check was cut short",
                    f"Stopped at the {secs} s time limit: {scanned} of the {found} files found were inspected "
                    "(pictures, audio and documents first, executables last).")
        return ("File type check was cut short",
                f"Stopped at the {secs} s time limit while listing folders: {scanned} files were inspected, "
                "folders not reached were not checked.")
    if stopped == "max_files":
        return ("File type check was cut short",
                f"The walk stopped at its file limit after {found} files with a checked extension; "
                "folders not reached were not checked.")
    if stopped == "cancelled":
        return "File type check was cut short", "The check was interrupted before it finished."
    if stopped:
        return "File type check was cut short", f"The walk ended early ({str(stopped)[:40]})."
    if total > listed:
        return "Not every mismatch is listed", f"{total} mismatches were found, the first {listed} are listed."
    if raw.get("truncated"):
        # Agents before the time budget only said "truncated".
        return "File type check was cut short", "The walk hit a limit: some files were not inspected."
    return None


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("file_check", "File types")
    rows = []
    rep.stat("Files inspected", raw.get("scanned", 0))
    mism = [m for m in raw.get("mismatches") or [] if isinstance(m, dict)]
    total = max(len(mism), _int(raw, "mismatches_total"))
    rep.stat("Mismatches", total)
    for label, key in (("Cloud-only files skipped", "cloud_skipped"), ("Folders skipped", "dirs_skipped"),
                       ("Unreadable files", "unreadable")):
        if _int(raw, key):
            rep.stat(label, _int(raw, key))
    note = _cut_short(raw, len(mism), total)
    if note:
        rep.add("info", *note)
    for m in mism:
        path, ext = m.get("path") or "", (m.get("ext") or "").lower()
        rtype = real_type(m.get("magic_hex") or "")
        rows.append([path, ext, rtype, m.get("size"), m.get("magic_hex")])
        if rtype.startswith("Windows executable") and ext not in (".exe", ".dll"):
            rep.add("detect", f"Executable disguised as {ext}",
                    f"{path} is a Windows program (MZ header), the 'mp3/png hitbox' disguise.", "disguise")
        elif rtype == "Java class" and ext != ".class":
            rep.add("warning", f"Java class disguised as {ext}", path, "disguise")
        elif rtype == "ZIP/JAR archive" and ext in (".dll", ".exe", ".png", ".mp3", ".jpg"):
            rep.add("warning", f"Archive/jar disguised as {ext}", path, "disguise")
        if chars := invisible_chars(basename(path)):
            rep.add("warning", "Invisible characters in a file name",
                    f"{path} ({', '.join(dict.fromkeys(chars))}): characters that show nothing, a way to hide a name from a search.",
                    "disguise")
        if int(m.get("size") or 0) == MP3_HITBOX_SIZE:
            rep.add("warning", "File with the exact size of the 'mp3 hitboxes' loader", path, "size")
    rep.table("Extension / content mismatches", ["Path", "Extension", "Real type", "Size", "Header"], rows, cap=500)
    return rep
