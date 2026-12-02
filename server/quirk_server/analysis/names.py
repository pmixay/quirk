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


_INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")


def has_invisible_chars(name: str) -> bool:
    """Zero-width / bidirectional override characters used to disguise names."""
    return bool(_INVISIBLE.search(name))
