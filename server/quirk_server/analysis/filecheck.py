from __future__ import annotations

from .. import signatures as sig
from ..report import StageReport
from .context import AnalysisContext

MP3_HITBOX_SIZE = 9_400_174  # guide p6/p63: "mp3 hitboxes" loader, any extension


def real_type(magic_hex: str) -> str:
    m = (magic_hex or "").lower()
    for prefix, label in sig.MAGIC_TYPES:
        if m.startswith(prefix):
            return label
    return "unknown"


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("file_check", "File types")
    rows = []
    rep.stat("Files inspected", raw.get("scanned", 0))
    mism = [m for m in raw.get("mismatches") or [] if isinstance(m, dict)]
    rep.stat("Mismatches", len(mism))
    for m in mism:
        path, ext = m.get("path") or "", (m.get("ext") or "").lower()
        rtype = real_type(m.get("magic_hex") or "")
        rows.append([path, ext, rtype, m.get("size"), m.get("magic_hex")])
        if rtype.startswith("Windows executable") and ext not in (".exe", ".dll"):
            rep.add("detect", f"Executable disguised as {ext}",
                    f"{path} is a Windows program (MZ header) — the 'mp3/png hitbox' disguise.", "disguise")
        elif rtype == "Java class" and ext != ".class":
            rep.add("warning", f"Java class disguised as {ext}", path, "disguise")
        elif rtype == "ZIP/JAR archive" and ext in (".dll", ".exe", ".png", ".mp3", ".jpg"):
            rep.add("warning", f"Archive/jar disguised as {ext}", path, "disguise")
        if int(m.get("size") or 0) == MP3_HITBOX_SIZE:
            rep.add("warning", "File with the exact size of the 'mp3 hitboxes' loader", path, "size")
    rep.table("Extension / content mismatches", ["Path", "Extension", "Real type", "Size", "Header"], rows, cap=500)
    return rep
