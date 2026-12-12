"""Executable / file name matching for execution traces (BAM, Prefetch, USN,
Recycle Bin, UserAssist, MuiCache, PCA, processes).

False-positive safeguards: names are split into tokens, distinctive cheat
names must match a whole token (or a token prefix for names of 6+ chars), and
ordinary words (``impact``, ``future``, ``sigma``...) only count when the whole
base name equals them — and then only as a warning.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .. import signatures as sig

_SPLIT = re.compile(r"[^a-z0-9_]+")
_PF_SUFFIX = re.compile(r"-[0-9a-f]{8}\.pf$", re.IGNORECASE)


@dataclass(slots=True, frozen=True)
class NameHit:
    token: str
    label: str
    severity: str  # "detect" for distinctive names, "warning" for exact generic words
    kind: str  # "strong" | "weak" | "config"


def basename(path: str) -> str:
    return re.split(r"[\\/]", path.rstrip("\\/"))[-1]


def stem(name: str) -> str:
    """``C:\\x\\Nursultan Beta.exe`` -> ``nursultan beta``; strips a prefetch
    ``-HASH.pf`` suffix as well."""
    b = _PF_SUFFIX.sub("", basename(name)).lower()
    if "." in b:
        b = b.rsplit(".", 1)[0]
    return b.strip()


def extension(name: str) -> str:
    b = _PF_SUFFIX.sub("", basename(name)).lower()
    return "." + b.rsplit(".", 1)[1] if "." in b else ""


def match_exec_name(path: str) -> list[NameHit]:
    name = basename(path)
    s = stem(name)
    if not s:
        return []
    low_path = path.lower()
    if any(tool in low_path for tool in sig.SCREENSHARE_TOOLS):
        return []
    hits: list[NameHit] = []
    tokens = [t for t in _SPLIT.split(s) if t]
    compact = re.sub(r"[^a-z0-9]", "", s)
    seen: set[str] = set()
    for key, label in sig.EXEC_STRONG_TOKENS.items():
        key_compact = key.replace("_", "")
        ok = (
            key in tokens
            or compact == key_compact
            or (len(key) >= 6 and any(t.startswith(key) for t in tokens))
            or (len(key_compact) >= 8 and compact.startswith(key_compact))
        )
        if ok and label not in seen:
            seen.add(label)
            hits.append(NameHit(key, label, "detect", "strong"))
    if not hits:
        label = sig.EXEC_WEAK_EXACT.get(compact)
        if label:
            hits.append(NameHit(compact, label, "warning", "weak"))
    ext = extension(name)
    if ext in sig.CHEAT_CONFIG_EXTENSIONS:
        hits.append(NameHit(ext, sig.CHEAT_CONFIG_EXTENSIONS[ext] + " config", "detect", "config"))
    return hits


def best_hit(path: str) -> NameHit | None:
    hits = match_exec_name(path)
    if not hits:
        return None
    return max(hits, key=lambda h: 1 if h.severity == "detect" else 0)


def is_executable_extension(path: str) -> bool:
    return extension(path) in sig.EXECUTABLE_EXTENSIONS


def extension_class(path: str) -> str:
    """``exe`` (normal), ``data`` (program disguised as a data file),
    ``library`` (DLL family, judged by location in ``libraries``),
    ``unusual`` (odd extension) or ``none`` (no / version-number extension)."""
    ext = extension(path)
    if not ext or ext[1:].isdigit() or len(ext) > 12:
        return "none"
    if ext in sig.EXECUTABLE_EXTENSIONS:
        return "exe"
    if ext in sig.LIBRARY_EXTENSIONS:
        return "library"
    if ext in sig.DATA_EXTENSIONS:
        return "data"
    return "unusual"


#: Characters that show nothing (or reorder what is shown) in a file name:
#: zero-width and bidirectional controls, word joiners, the BOM, the soft
#: hyphen, the Hangul fillers and the Mongolian vowel separator.
_INVISIBLE = re.compile("[\u00ad\u115f\u1160\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069"
                        "\u3164\ufeff\uffa0]")
#: Characters that belong to a script and are normal next to its letters:
#: the Hangul fillers in Korean, the Mongolian vowel separator in Mongolian.
_SCRIPT_OF: dict[str, tuple[tuple[int, int], ...]] = {
    "\u115f": ((0x1100, 0x11FF), (0xA960, 0xA97F), (0xD7B0, 0xD7FF)),  # conjoining jamo
    "\u1160": ((0x1100, 0x11FF), (0xA960, 0xA97F), (0xD7B0, 0xD7FF)),
    "\u3164": ((0x3131, 0x318E), (0xAC00, 0xD7A3)),  # compatibility jamo, syllables
    "\uffa0": ((0xFFA1, 0xFFDC),),  # halfwidth jamo
    "\u180e": ((0x1820, 0x18AF),),  # Mongolian letters
}
#: Joiners that scripts and emoji use between their own characters (Persian
#: and Indic words, emoji sequences): normal when both neighbours are outside
#: ASCII and Latin-1; a disguise puts them among Latin letters.
_JOINERS = frozenset("\u200c\u200d")


def _in(ch: str, ranges: tuple[tuple[int, int], ...]) -> bool:
    return any(lo <= ord(ch) <= hi for lo, hi in ranges)


def _normal_in_context(name: str, i: int) -> bool:
    ch = name[i]
    before, after = name[i - 1] if i > 0 else "", name[i + 1] if i + 1 < len(name) else ""
    if ch in _SCRIPT_OF:
        return any(n and _in(n, _SCRIPT_OF[ch]) for n in (before, after))
    if ch in _JOINERS:
        return all(n and ord(n) > 0xFF and not _INVISIBLE.match(n) for n in (before, after))
    return False


def invisible_chars(name: str) -> list[str]:
    """The disguising invisible characters in ``name`` as ``U+XXXX`` (a Hangul
    filler in a Korean name or a joiner inside a Persian word is not one)."""
    return [f"U+{ord(m.group()):04X}" for m in _INVISIBLE.finditer(name) if not _normal_in_context(name, m.start())]


def has_invisible_chars(name: str) -> bool:
    """Zero-width / bidirectional override characters used to disguise names."""
    return bool(invisible_chars(name))
