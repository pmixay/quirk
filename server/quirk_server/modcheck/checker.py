"""Server-side mod analysis of the agent's raw ``ModScanResult``.

Order of evidence per jar (identical files are grouped by content hash),
following docs/modcheck-fp-analysis.md:

1. moderator override (``modcheck_overrides``): ``clean`` stops, ``cheat`` detects;
2. Fluddy hash DB by MD5: ``hack`` detects; ``normal`` finishes the jar as
   clean and no further check can raise it. Policy facts (banned-utility
   identity, Xaero's Minimap version) stay visible as *info*. Exception:
   :data:`rules.CHEAT_MODS` (Freecam, Baritone; the DB lists genuine Freecam
   builds as ``normal``) stay cheats;
3. Modrinth by SHA-512 (SHA-1 when that is all there is), cached; ``found``
   means a published file: cheat-name hits drop one level (not for
   :data:`rules.CHEAT_MODS`), policy facts are info and path heuristics are
   skipped; errors make the jar "unverified", never suspicious; "not on
   Modrinth" is context, not a finding;
4. content rules (cached per hash + ruleset + reported contents): cheat
   package paths, cheat brand names in entry paths, cheat-module class
   names, red names in the main class and embedded jar names, broken zips,
   Xaero's Minimap version (info);
5. red names in the file name, metadata name and mod id together
   (:func:`names.match_jar`: per-entry modes, corroborating and anti-cheat
   words, mod-id allowlist; evaluated per scan because the file name takes
   part);
6. popular-mod spoofing (metadata claims e.g. Sodium, exact file unknown);
7. per-path heuristics (never cached): file named exactly like a popular mod
   while its metadata is unrelated (impersonation), file name unrelated to the
   metadata (name mismatch), ``.jar.jar``.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from ..config import Settings
from ..db import Database
from ..report import StageReport
from . import rules
from .cache import FOUND, NOT_FOUND, CacheEntry, CacheUpdate, ModCache, Override, content_key
from .hashdb import HACK, NORMAL, HashDB, get_hash_db
from .modrinth import ModrinthVersion, fetch_projects, lookup_hashes
from .names import (
    BANNED_UTILITY,
    CHEAT_CLIENT,
    REVIEW,
    STRONG,
    VERDICT_RANK,
    NameHit,
    clean_file_name,
    identity_tokens,
    is_placeholder,
    match_jar,
    match_names,
    parse_name,
    rule_display,
)
from .spec import MAX_ENTRY_SAMPLES

if TYPE_CHECKING:
    from ..analysis.context import AnalysisContext

INFO, WARNING, DETECT = rules.INFO, rules.WARNING, rules.DETECT
H = rules.HEURISTIC_LEVELS

# Families -> finding category "mods.<family>".
FAMILY_ORDER = ("override", "hashdb", "package", "name", "heuristic", "spoof", "structure", "rename", "archive", "policy")
INFO_TITLES = {
    "package": "Cheat-related names in jar contents",
    "name": "Names resembling cheat clients or restricted mods",
    "heuristic": "Cheat-like class names",
    "spoof": "Unrecognised builds of popular mods",
    "structure": "Unusual jar structure",
    "rename": "Jar names that differ from their metadata",
    "archive": "Archives with jars named like cheats or restricted mods",
    "policy": "Mods some servers restrict",
}
FIELD_LABELS = {
    "mod_id": "mod id",
    "name": "mod name",
    "main_class": "main class",
    "authors": "authors",
    "file": "file name",
    "folder": "folder name",
    "nested": "embedded jar",
    "archive": "archive entry",
    "modrinth": "Modrinth project",
}
VERDICT_LABELS = {CHEAT_CLIENT: "cheat client", BANNED_UTILITY: "banned utility", REVIEW: "review"}
STATUS_ORDER = {"cheat": 0, "suspicious": 1, "unknown": 2, "unverified": 3, "client": 4, "clean": 5}
VERIFIED_HASHDB = " (file is verified clean by the hash DB)"
#: Genuine release of a mod that counts as a cheat anyway.
GENUINE_CHEAT_MOD = " (genuine release of this mod, it still counts as a cheat)"
VERIFIED_MODRINTH = " (exact file published on Modrinth)"
FOLDER_IGNORE = {"mods", "mod", "versions", "downloads", "desktop", "documents", ".minecraft", "minecraft", "game"}


# ---------------------------------------------------------------------------
# Model
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Signal:
    family: str
    level: str
    title: str
    reason: str
    subject: str = ""
    #: A cheat-client *name* hit (downgraded when Modrinth knows the file).
    name_based: bool = False
    #: ``False``: context for the tables only, never a finding.
    finding: bool = True
    #: ``cheat_client`` / ``banned_utility`` / ``review`` for name and package
    #: evidence, empty for other heuristics.
    verdict: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Signal | None:
        try:
            s = cls(
                family=str(d["family"]),
                level=str(d["level"]),
                title=str(d["title"]),
                reason=str(d.get("reason", "")),
                subject=str(d.get("subject", "")),
                name_based=bool(d.get("name_based", False)),
                finding=bool(d.get("finding", True)),
                verdict=str(d.get("verdict", "")),
            )
        except (KeyError, TypeError):
            return None
        return s if s.level in rules.LEVELS else None


@dataclass(slots=True)
class Jar:
    path: str
    name: str
    size: int
    modified: int | None
    md5: str | None
    sha1: str | None
    sha512: str | None
    zip_ok: bool
    meta: dict[str, Any]
    entry_count: int
    class_count: int
    samples: list[str]
    nested: list[tuple[str, int]]
    key: str | None
    client_jar: bool

    @property
    def group_key(self) -> str:
        return self.key or "path:" + self.path.lower()


@dataclass(slots=True)
class _Group:
    gkey: str
    key: str | None
    jars: list[Jar]
    entry: CacheEntry | None = None
    override: Override | None = None
    hashdb: str | None = None
    modrinth_status: str | None = None
    modrinth: ModrinthVersion | None = None
    modrinth_cached: bool = False
    modrinth_fresh: bool = False
    content: list[Signal] = field(default_factory=list)
    content_cached: bool = False
    input_fp: str = ""
    fp_conflict: bool = False
    signals: list[Signal] = field(default_factory=list)
    verified_by: str | None = None

    @property
    def rep(self) -> Jar:
        return self.jars[0]

    @property
    def package_hit(self) -> bool:
        """A cheat package signature matched (corroborates ordinary-word names)."""
        return any(s.family == "package" and s.verdict == CHEAT_CLIENT for s in self.content)


@dataclass(slots=True)
class _JarResult:
    jar: Jar
    group: _Group
    signals: list[Signal]
    status: str
    notes: list[str]


# ---------------------------------------------------------------------------
# Raw result parsing (defensive: the agent is a separate code base)
# ---------------------------------------------------------------------------


def _str(v: Any, cap: int = 400) -> str | None:
    if v is None:
        return None
    if not isinstance(v, str):
        v = str(v)
    v = v.strip()
    return v[:cap] if v else None


def _hex(v: Any, n: int) -> str | None:
    if not isinstance(v, str):
        return None
    v = v.strip().lower()
    if len(v) != n or any(c not in "0123456789abcdef" for c in v):
        return None
    return v


def _int(v: Any) -> int | None:
    try:
        return int(v) if v is not None else None
    except (TypeError, ValueError):
        return None


def _basename(path: str) -> str:
    return re.split(r"[\\/]", path.rstrip("\\/"))[-1]


def _parent(path: str) -> str:
    parts = re.split(r"[\\/]", path.rstrip("\\/"))
    return parts[-2] if len(parts) >= 2 else ""


def file_stem(name: str) -> str:
    """``Sodium.jar.jar`` -> ``Sodium``."""
    stem = name
    while True:
        low = stem.lower()
        for ext in (".jar", ".zip", ".disabled", ".litemod", ".rar", ".7z"):
            if low.endswith(ext) and len(stem) > len(ext):
                stem = stem[: -len(ext)]
                break
        else:
            return stem


def _is_client_jar(path: str) -> bool:
    parts = [p.lower() for p in re.split(r"[\\/]", path) if p]
    return len(parts) >= 3 and parts[-3] == "versions" and file_stem(parts[-1]) == parts[-2]


def _identity_field(v: Any, cap: int) -> str | None:
    """Metadata name / mod id; unreplaced templates (``${name}``, ``Example Mod``) count as absent."""
    s = _str(v, cap)
    return None if s is None or is_placeholder(s) else s


def parse_jar(d: Any) -> Jar | None:
    if not isinstance(d, dict):
        return None
    path = _str(d.get("path"), 1000) or _str(d.get("name"), 1000)
    if not path:
        return None
    name = _str(d.get("name"), 300) or _basename(path)
    m = d.get("meta") if isinstance(d.get("meta"), dict) else {}
    meta = {
        "name": _identity_field(m.get("name"), 200),
        "version": _str(m.get("version"), 100),
        "mod_id": _identity_field(m.get("mod_id"), 100),
        "loader": _str(m.get("loader"), 40),
        "description": _str(m.get("description"), 300),
        "main_class": _str(m.get("main_class"), 300),
        "authors": [a for a in (_str(x, 80) for x in (m.get("authors") or [])[:10]) if a],
        "sources": [s for s in (_str(x, 80) for x in (m.get("sources") or [])[:10]) if s],
    }
    samples = [s.replace("\\", "/") for s in (d.get("entry_samples") or [])[:2000] if isinstance(s, str) and s]
    nested: list[tuple[str, int]] = []
    for n in (d.get("nested_jars") or [])[:500]:
        if isinstance(n, dict) and isinstance(n.get("name"), str):
            nested.append((n["name"].replace("\\", "/"), _int(n.get("size")) or 0))
    md5, sha1, sha512 = _hex(d.get("md5"), 32), _hex(d.get("sha1"), 40), _hex(d.get("sha512"), 128)
    return Jar(
        path=path,
        name=name,
        size=_int(d.get("size")) or 0,
        modified=_int(d.get("modified_unix")),
        md5=md5,
        sha1=sha1,
        sha512=sha512,
        zip_ok=bool(d.get("zip_ok", True)),
        meta=meta,
        entry_count=_int(d.get("entry_count")) or 0,
        class_count=_int(d.get("class_count")) or 0,
        samples=samples,
        nested=nested,
        key=content_key(md5, sha1, sha512),
        client_jar=_is_client_jar(path),
    )


def input_fingerprint(jar: Jar) -> str:
    """Fingerprint of everything content rules read (not path / file name)."""
    payload = {
        "zip": jar.zip_ok,
        "entries": jar.entry_count,
        "classes": jar.class_count,
        "meta": {k: v for k, v in sorted(jar.meta.items()) if k != "description"},
        "samples": sorted({s.lower() for s in jar.samples}),
        "nested": sorted((n.lower(), s) for n, s in jar.nested),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:32]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_NON_ALNUM = re.compile(r"[^0-9a-z]+")


def _compact(s: str | None) -> str:
    return _NON_ALNUM.sub("", (s or "").lower())


def _short(s: str, n: int = 90) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


def _human_size(n: int) -> str:
    if n <= 0:
        return ""
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def _fmt_ts(ts: int | None) -> str:
    if not ts:
        return ""
    try:
        return datetime.fromtimestamp(int(ts), UTC).strftime("%Y-%m-%d %H:%M")
    except (OverflowError, OSError, ValueError):
        return ""


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _dedupe(signals: Iterable[Signal]) -> list[Signal]:
    """One signal per (family, subject): the highest level (then the strongest
    verdict), extra reasons appended."""

    def rank(x: Signal) -> tuple[int, int]:
        return rules.level_rank(x.level), VERDICT_RANK.get(x.verdict, -1)

    best: dict[tuple[str, str], Signal] = {}
    extra: dict[tuple[str, str], list[str]] = {}
    for s in signals:
        k = (s.family, s.subject or s.title)
        cur = best.get(k)
        if cur is None:
            best[k] = s
            extra[k] = []
        elif rank(s) > rank(cur):
            extra[k].insert(0, cur.reason)
            best[k] = s
        elif s.reason != cur.reason:
            extra[k].append(s.reason)
    out = []
    for k, s in best.items():
        reasons = [r for r in dict.fromkeys(extra[k]) if r and r != s.reason][:2]
        if reasons:
            s = replace(s, reason="; ".join([s.reason, *reasons]))
        out.append(s)
    return out


def _family_rank(family: str) -> int:
    return FAMILY_ORDER.index(family) if family in FAMILY_ORDER else len(FAMILY_ORDER)


def _sort_signals(signals: list[Signal]) -> list[Signal]:
    return sorted(signals, key=lambda s: (-rules.level_rank(s.level), _family_rank(s.family)))


# ---------------------------------------------------------------------------
# Name hits -> signals
# ---------------------------------------------------------------------------


def name_signals(text: str | None, field_name: str, label: str | None = None) -> list[Signal]:
    """Red-name hits in a single ``text`` as signals; ``field_name`` selects
    the level from :data:`rules.NAME_LEVELS`, ``label`` overrides how the
    field is named in the reason."""
    out: list[Signal] = []
    if not text:
        return out
    for hit in match_names(text):
        s = hit_signal(hit, field_name, text, label)
        if s is not None:
            out.append(s)
    return out


def jar_name_signals(jar: Jar, package_hit: bool = False, fields: tuple[str, ...] = ("file", "name", "mod_id")) -> list[Signal]:
    """Red names in the jar's file name, metadata name and mod id, judged
    together (corroboration, anti-cheat context and the allowlist look at all
    three). ``fields`` limits which matches are reported."""
    out: list[Signal] = []
    for jh in match_jar(jar.name, jar.meta.get("name"), jar.meta.get("mod_id"), package_hit=package_hit):
        if jh.field not in fields:
            continue
        s = hit_signal(jh.hit, jh.field, jh.text)
        if s is not None:
            out.append(s)
    return out


#: Review hints only make sense for a jar's own identity names.
REVIEW_FIELDS = frozenset({"file", "name", "mod_id"})

_NAME_TITLE_PREFIX = {
    DETECT: "Cheat client mod: ",
    WARNING: "Possible cheat client: ",
    INFO: "Name resembles cheat client: ",
}
_CHEAT_MOD_TITLE_PREFIX = {
    DETECT: "Cheat mod: ",
    WARNING: "Possible cheat mod: ",
    INFO: "Name resembles cheat mod: ",
}


def is_cheat_mod(s: Signal) -> bool:
    """Evidence for a mod that counts as a cheat even as a genuine release."""
    return s.verdict == CHEAT_CLIENT and s.subject in rules.CHEAT_MODS


def cheat_kind(display: str) -> str:
    return "cheat mod" if display in rules.CHEAT_MODS else "cheat client"


def hit_signal(hit: NameHit, field_name: str, text: str, label: str | None = None) -> Signal | None:
    where = label or FIELD_LABELS.get(field_name, field_name)
    reason = f"{where} '{_short(text, 80)}' matches '{hit.entry}'"
    if hit.verdict == REVIEW:
        if field_name not in REVIEW_FIELDS:
            return None
        why = f"; {hit.note}" if hit.note else ""
        return Signal("name", INFO, f"Name similar to {hit.display} (review)", reason + why, hit.display, verdict=REVIEW)
    level = rules.name_level(hit.category, hit.strength, field_name)
    if level is None:
        return None
    reason += f" ({hit.severity} severity)"
    if hit.category == CHEAT_CLIENT:
        prefixes = _CHEAT_MOD_TITLE_PREFIX if hit.display in rules.CHEAT_MODS else _NAME_TITLE_PREFIX
        return Signal("name", level, prefixes[level] + hit.display, reason, hit.display, name_based=True, verdict=CHEAT_CLIENT)
    title = f"Banned utility: {hit.display}" if level != INFO else f"Restricted on some servers: {hit.display}"
    return Signal("policy", level, title, reason, hit.display, verdict=BANNED_UTILITY)


def _as_info(s: Signal, why: str) -> Signal:
    """Verified jars are finished as clean: policy facts stay visible as info."""
    if s.level == INFO:
        return s
    title = s.title.replace("Banned utility: ", "Restricted on some servers: ")
    return replace(s, level=INFO, title=title, reason=s.reason + why)


def _downgraded(s: Signal, note: str) -> Signal:
    level = rules.downgrade(s.level)
    title = s.title
    for prefix in _NAME_TITLE_PREFIX.values():
        if title.startswith(prefix):
            title = _NAME_TITLE_PREFIX[level] + title[len(prefix) :]
            break
    return replace(s, level=level, title=title, reason=s.reason + note)


# ---------------------------------------------------------------------------
# Content rules (cacheable: depend only on what the agent read inside the jar)
# ---------------------------------------------------------------------------


def _prefix_hit(entry: str, sig: rules.PackageSig) -> bool:
    if entry.startswith(sig.prefix):
        return True
    return not sig.anchored and ("/" + sig.prefix) in entry


_TRIPLE_RE = re.compile(r"(?<![\d.])(\d+)\.(\d+)\.(\d+)(?![\d.])")
_PAIR_RE = re.compile(r"(?<![\d.])(\d+)\.(\d+)(?![\d.])")


def xaero_version(text: str | None) -> tuple[int, int, int] | None:
    """The mod's own version from a metadata version string: the *last*
    ``X.Y.Z`` (``1.21.11-25.3.5`` -> 25.3.5, ``fabric-26.3-26.6.2`` -> 26.6.2),
    else the last ``X.Y``."""
    t = text or ""
    triples = _TRIPLE_RE.findall(t)
    if triples:
        return tuple(int(x) for x in triples[-1])  # type: ignore[return-value]
    pairs = _PAIR_RE.findall(t)
    if pairs:
        return (int(pairs[-1][0]), int(pairs[-1][1]), 0)
    return None


def _is_xaero_minimap(meta: dict[str, Any]) -> bool:
    """Xaero's Minimap itself, by mod id only (not the Fair-Play edition,
    World Map, XaeroPlus, XaeroLib or addons)."""
    return (meta.get("mod_id") or "").strip().lower() in rules.XAERO_MOD_IDS


def _xaero_signal(meta: dict[str, Any], version: tuple[int, int, int]) -> Signal | None:
    if version < rules.XAERO_MIN_VERSION:
        return None
    v = ".".join(map(str, version))
    floor = ".".join(map(str, rules.XAERO_MIN_VERSION))
    return Signal(
        "policy",
        H["xaero"],
        f"Xaero's Minimap {floor}+",
        f"Xaero's Minimap version {v} (metadata): radar and cave mode depend on the server's config profile",
        "xaero",
    )


def _brands_in(segment: str) -> list[str]:
    """Distinctive cheat brands in one entry-path segment (csub brands inside
    it, token brands only as whole tokens)."""
    p = parse_name(segment)
    return [t for t, mode in rules.BRAND_TOKENS if (t in p.compact if mode == "csub" else t in p.joins)]


def content_signals(jar: Jar, max_samples: int = MAX_ENTRY_SAMPLES) -> list[Signal]:
    """Rules that depend only on the jar's contents as reported by the agent."""
    sigs: list[Signal] = []
    meta = jar.meta
    if not jar.zip_ok:
        sigs.append(
            Signal(
                "structure",
                H["zip_broken"],
                "Jar is not a valid zip",
                "the file could not be opened as a zip/jar archive: a renamed executable/DLL or a damaged download",
                "zip_broken",
            )
        )
        return sigs

    samples = [s.lower() for s in jar.samples]
    original = {s.lower(): s for s in jar.samples}
    main_class_path = (meta.get("main_class") or "").lower().replace(".", "/") + "/"

    # 1. exact package paths
    for sig in rules.PACKAGE_SIGNATURES:
        hit = next((s for s in samples if _prefix_hit(s, sig)), None)
        if hit is None and main_class_path != "/" and _prefix_hit(main_class_path, sig):
            hit = "main class " + (meta.get("main_class") or "")
        if hit is None:
            continue
        where = f"contains {sig.prefix} ({_short(original.get(hit, hit))})"
        if sig.category == CHEAT_CLIENT:
            sigs.append(Signal("package", sig.level, f"{cheat_kind(sig.display).capitalize()} code: {sig.display}", where, sig.display, verdict=CHEAT_CLIENT))
        else:
            sigs.append(Signal("policy", sig.level, f"Banned utility: {sig.display}", where, sig.display, verdict=BANNED_UTILITY))

    # 2. distinctive cheat names inside entry paths
    in_dir: dict[str, str] = {}
    in_file: dict[str, str] = {}
    for s in samples:
        parts = s.split("/")
        for seg in parts[:-1]:
            for t in _brands_in(seg):
                in_dir.setdefault(t, s)
        for t in _brands_in(parts[-1].rsplit(".", 1)[0]):
            in_file.setdefault(t, s)
    for t, s in in_dir.items():
        level = rules.name_level(CHEAT_CLIENT, STRONG, "package_dir")
        if level:
            d = rule_display(t)
            sigs.append(Signal("package", level, f"Cheat client code: {d}", f"entry path contains '{t}' ({_short(original.get(s, s))})", d, verdict=CHEAT_CLIENT))
    for t, s in in_file.items():
        level = rules.name_level(CHEAT_CLIENT, STRONG, "class_name")
        if level and t not in in_dir:
            d = rule_display(t)
            sigs.append(
                Signal("name", level, f"Cheat client name inside jar: {d}", f"entry '{_short(original.get(s, s))}' contains '{t}'", d,
                       name_based=True, verdict=CHEAT_CLIENT)
            )

    # 3. cheat-module class names
    modules: dict[str, str] = {}
    for s in samples:
        parts = s.split("/")
        base = parts[-1]
        if base.endswith(".class"):
            b = base[:-6].split("$", 1)[0]
            for m in rules.MODULE_NAMES:
                if b.startswith(m) and b[len(m) :] in rules.MODULE_SUFFIXES:
                    modules.setdefault(m, s)
        for seg in parts[:-1]:
            if seg in rules.MODULE_NAMES:
                modules.setdefault(seg, s)
    if modules:
        plugin = any(s in rules.PLUGIN_MARKERS for s in samples)
        names = ", ".join(sorted(modules))
        if len(modules) >= rules.MODULE_MIN_DISTINCT:
            level = H["module_names_plugin"] if plugin else H["module_names"]
            where = " (server plugin: anti-cheats name their checks like this)" if plugin else ""
            sigs.append(Signal("heuristic", level, "Cheat-module class names", f"classes named like cheat modules: {names}{where}", "modules"))
        else:
            sigs.append(Signal("heuristic", INFO, "Cheat-module class names", f"class names like cheat modules: {names}", "modules", finding=False))

    # 4. main class and authors (the metadata name and mod id are judged
    #    together with the file name in jar_name_signals, per scan)
    sigs += name_signals(meta.get("main_class"), "main_class")
    if meta.get("authors"):
        sigs += name_signals(", ".join(meta["authors"]), "authors")

    # 5. embedded jars: jar-in-jar under META-INF/jars|jarjar is normal
    nonstandard: list[str] = []
    for n, _size in jar.nested:
        nl = n.lower().lstrip("/")
        if not nl.startswith(rules.JIJ_PREFIXES):
            nonstandard.append(n)
        sigs += name_signals(file_stem(_basename(n)), "nested")
    if nonstandard:
        sigs.append(
            Signal(
                "structure",
                H["nested_nonstandard"],
                "Embedded jar outside META-INF/jars",
                "embedded jar(s) outside the jar-in-jar folders: " + ", ".join(_short(n, 60) for n in nonstandard[:3]),
                "nested",
                finding=False,
            )
        )

    # 6. no metadata at all
    if not (meta.get("mod_id") or meta.get("name") or meta.get("sources")) and jar.class_count > 0:
        sigs.append(Signal("structure", H["no_metadata"], "No mod metadata", "contains classes but no mod metadata", "no_meta", finding=False))

    # 7. Xaero's Minimap version (info fact)
    if _is_xaero_minimap(meta):
        v = xaero_version(meta.get("version"))
        if v is not None:
            s = _xaero_signal(meta, v)
            if s:
                sigs.append(s)

    return _dedupe(sigs)


# ---------------------------------------------------------------------------
# Popular-mod spoofing and rename heuristics
# ---------------------------------------------------------------------------


def claimed_popular(meta: dict[str, Any]) -> rules.PopularMod | None:
    mid = _compact(meta.get("mod_id"))
    nm = _compact(meta.get("name"))
    for p in rules.POPULAR_MODS:
        if (mid and mid in {_compact(i) for i in p.mod_ids}) or (nm and nm in p.names):
            return p
    return None


def spoof_signal(jar: Jar, max_samples: int = MAX_ENTRY_SAMPLES) -> Signal | None:
    """For a jar whose exact file is unknown to the hash DB and Modrinth."""
    p = claimed_popular(jar.meta)
    if p is None:
        return None
    claim = jar.meta.get("mod_id") or jar.meta.get("name")
    samples = [s.lower() for s in jar.samples]
    if p.packages and jar.zip_ok:
        if any(s.startswith(pkg) for s in samples for pkg in p.packages):
            return Signal(
                "spoof",
                H["spoof_fork"],
                f"Unrecognised build of {p.display}",
                f"claims {p.display} and contains its code, but this exact file is unknown to the hash DB and "
                "Modrinth (fork, port or dev build?)",
                p.display,
            )
        if len(jar.samples) < max_samples:
            return Signal(
                "spoof",
                H["spoof"],
                f"Possible disguised mod: claims to be {p.display}",
                f"metadata claims {p.display} ('{claim}'), but this exact file is unknown to the hash DB and Modrinth "
                f"and it lacks {p.display}'s code ({', '.join(p.packages)})",
                p.display,
            )
    return Signal(
        "spoof",
        H["spoof"],
        f"Possible disguised mod: claims to be {p.display}",
        f"metadata claims {p.display} ('{claim}'), but this exact file is unknown to the hash DB and Modrinth",
        p.display,
    )


#: Tokens too generic to relate two names (docs/modcheck-fp-analysis.md §4.2).
_RELATION_STOP = frozenset(
    {
        "mod", "mods", "api", "lib", "library", "core", "client", "config", "addon", "addons", "compat", "fix",
        "fixes", "port", "extra", "extras", "better", "simple", "more", "utils", "util", "tweaks", "plus", "the",
        "fabric", "forge", "neoforge", "quilt", "minecraft", "edition", "integration", "support", "tools", "server",
    }
)


def _lcs(a: str, b: str) -> int:
    """Length of the longest common substring."""
    best = 0
    prev = [0] * (len(b) + 1)
    for ca in a:
        cur = [0]
        for j, cb in enumerate(b, 1):
            v = prev[j - 1] + 1 if ca == cb else 0
            cur.append(v)
            if v > best:
                best = v
        prev = cur
    return best


def _initials(tokens: list[str]) -> str:
    return "".join(t[0] for t in tokens if t and not t.isdigit())


def names_related(file_name: str, meta_name: str | None, mod_id: str | None) -> bool:
    """Whether a jar's file name plausibly belongs to the mod in its metadata
    (token-aware relation test, docs/modcheck-fp-analysis.md §4.2). Missing
    metadata counts as related."""
    fp = parse_name(file_name, True)
    metas = [parse_name(x) for x in (meta_name, mod_id) if x and not is_placeholder(x)]
    if not metas or not fp.compact:
        return True
    f_ids = {i for i in fp.identities if i}
    f_tokens = identity_tokens(fp.tokens, keep_loaders=True)
    f_distinct = {t for t in f_tokens if len(t) >= 4 and t not in _RELATION_STOP}
    for m in metas:
        # 1. raw compact containment, digits kept (e4mc, ae2, c2me)
        if len(m.compact) >= 3 and m.compact in fp.compact:
            return True
        # 2. identity containment (with and without loader words)
        for a in f_ids:
            for b in m.identities:
                if min(len(a), len(b)) >= 3 and (a in b or b in a):
                    return True
        # 3. a shared distinctive token (equal, a >= 4-char prefix, or contained for >= 5 chars)
        m_tokens = identity_tokens(m.tokens, keep_loaders=True)
        for x in f_distinct:
            for y in (t for t in m_tokens if len(t) >= 4 and t not in _RELATION_STOP):
                if x == y or x.startswith(y) or y.startswith(x):
                    return True
                if min(len(x), len(y)) >= 5 and (x in y or y in x):
                    return True
        # 4. acronym (jei = Just Enough Items, ipn, yacl)
        f_first = f_tokens[0] if f_tokens else ""
        m_init = _initials(m_tokens)
        f_init = _initials(f_tokens)
        if len(m_init) >= 2 and (m_init in f_ids or f_first == m_init):
            return True
        m_ident = "".join(identity_tokens(m.tokens))
        if len(f_init) >= 2 and (m_ident == f_init or m.compact == f_init):
            return True
        # 5. fuzzy: similar identities, or a long common substring
        for a in f_ids:
            for b in m.identities:
                if not a or not b:
                    continue
                if 1 - _levenshtein(a, b) / max(len(a), len(b)) >= 0.6:
                    return True
                lcs = _lcs(a, b)
                if lcs >= 5 and lcs >= 0.5 * min(len(a), len(b)):
                    return True
    return False


def impersonated_mod(file_name: str) -> str | None:
    """The popular mod a file name is named exactly after (by identity)."""
    pops = rules.popular_identities()
    for ident in sorted(parse_name(file_name, True).identities):
        if ident in pops:
            return pops[ident]
    return None


def path_signals(jar: Jar) -> list[Signal]:
    """Per-path heuristics (never cached): impersonation, name mismatch,
    ``.jar.jar``. Red names in the file name are part of :func:`jar_name_signals`."""
    sigs: list[Signal] = []
    if jar.client_jar:
        return sigs
    if jar.name.lower().endswith(".jar.jar"):
        sigs.append(
            Signal("rename", H["double_extension"], "Double .jar extension", f"file name '{jar.name}' ends in .jar.jar", "double_ext",
                   finding=False)
        )
    mname, mid = jar.meta.get("name"), jar.meta.get("mod_id")
    if not (mname or mid):
        return sigs
    if names_related(jar.name, mname, mid):
        return sigs
    target = impersonated_mod(jar.name)
    own = {impersonated_mod(x) for x in (mname, mid) if x} - {None}
    if target is not None and target not in own:
        sigs.append(
            Signal(
                "rename",
                H["impersonation"],
                f"Jar named like {target} contains another mod",
                f"file '{clean_file_name(jar.name)}' is named like the popular mod {target}, but its metadata says "
                f"'{mname or mid}' (id {mid or '?'})",
                "impersonation",
            )
        )
    else:
        sigs.append(
            Signal(
                "rename",
                H["rename_mismatch"],
                "File name differs from mod metadata",
                f"file '{jar.name}' vs mod '{mname or ''}' (id {mid or '?'})",
                "rename",
            )
        )
    return sigs


# ---------------------------------------------------------------------------
# Checker
# ---------------------------------------------------------------------------


def top_verdict(signals: Iterable[Signal]) -> str:
    """Strongest name/package verdict among signals: ``cheat_client`` >
    ``banned_utility`` > ``review`` > ``""``."""
    best = ""
    for s in signals:
        if s.verdict and VERDICT_RANK.get(s.verdict, -1) > VERDICT_RANK.get(best, -1):
            best = s.verdict
    return best


class ModChecker:
    """Analyzes ``mod_scan`` results. One instance is shared by the analysis
    threads; :meth:`analyze` keeps no per-call state on ``self``."""

    def __init__(
        self,
        db: Database,
        settings: Settings,
        *,
        clock: Callable[[], float] = time.time,
        hash_db: HashDB | None = None,
    ) -> None:
        self.db = db
        self.settings = settings
        self.clock = clock
        self.cache = ModCache(db, clock=clock)
        self._hash_db = hash_db

    def hash_db(self) -> HashDB:
        return self._hash_db if self._hash_db is not None else get_hash_db()

    # -- entry point ------------------------------------------------------------

    def analyze(self, raw: dict, ctx: AnalysisContext) -> StageReport:
        rep = StageReport("mod_scan", "Mods")
        if not isinstance(raw, dict):
            rep.error = "empty or malformed mod scan result"
            return rep
        now = int(self.clock())

        jars: list[Jar] = []
        seen_paths: set[str] = set()
        for d in raw.get("jars") or []:
            j = parse_jar(d)
            if j is not None and j.path.lower() not in seen_paths:
                seen_paths.add(j.path.lower())
                jars.append(j)

        groups: dict[str, _Group] = {}
        for j in jars:
            g = groups.get(j.group_key)
            if g is None:
                groups[j.group_key] = _Group(j.group_key, j.key, [j])
            else:
                g.jars.append(j)
        glist = list(groups.values())

        # 1. cache, overrides, hash DB
        entries = self.cache.get_many(g.key for g in glist if g.key)
        overrides = self.cache.overrides_for(h for j in jars for h in (j.md5, j.sha1, j.sha512))
        try:
            hdb: HashDB | None = self.hash_db()
        except Exception as e:  # missing/corrupt data file: keep going without it
            hdb = None
            rep.error = f"hash database unavailable: {e}"
        for g in glist:
            r = g.rep
            g.entry = entries.get(g.key) if g.key else None
            g.override = next((overrides[h] for h in (r.sha512, r.sha1, r.md5) if h and h in overrides), None)
            g.hashdb = hdb.lookup(r.md5) if hdb is not None else None

        # 2. Modrinth
        lookup_error = self._modrinth(glist, ctx, now)

        # 3. content rules (cached)
        for g in glist:
            g.input_fp = input_fingerprint(g.rep)
            cached = g.entry.content_for(rules.RULESET_VERSION, g.input_fp) if g.entry else None
            if cached is not None:
                g.content = [s for s in (Signal.from_dict(d) for d in cached if isinstance(d, dict)) if s]
                g.content_cached = True
            else:
                g.content = content_signals(g.rep)
                g.fp_conflict = bool(g.entry and g.entry.conflicts_with(rules.RULESET_VERSION, g.input_fp))

        # 4. verification-dependent signals
        for g in glist:
            g.signals = self._group_signals(g)

        # 5. per path
        results: list[_JarResult] = []
        for g in glist:
            for j in g.jars:
                results.append(self._jar_result(g, j))

        # 6. cache
        seen = self.cache.record([self._cache_update(g, now) for g in glist if g.key], getattr(ctx, "pin_id", None))

        self._report(rep, raw, results, glist, seen, lookup_error)
        return rep

    # -- Modrinth -----------------------------------------------------------------

    def _modrinth(self, glist: list[_Group], ctx: AnalysisContext, now: int) -> str | None:
        need: list[_Group] = []
        for g in glist:
            r = g.rep
            if g.override is not None or g.hashdb is not None or all(j.client_jar for j in g.jars):
                g.modrinth_status = "skipped"
                continue
            if not (r.sha512 or r.sha1):
                g.modrinth_status = "no_hash"
                continue
            if g.entry is not None and not self.cache.needs_modrinth(g.entry, now):
                g.modrinth_status = g.entry.modrinth_status
                g.modrinth = ModrinthVersion.from_dict(g.entry.modrinth)
                g.modrinth_cached = True
                continue
            need.append(g)
        if not need:
            return None
        http = getattr(ctx, "http", None)
        if not self.settings.modrinth_enabled:
            for g in need:
                g.modrinth_status = "disabled"
            return None
        if http is None:
            for g in need:
                g.modrinth_status = "offline"
            return "offline (no HTTP client)"
        api = self.settings.modrinth_api
        error: str | None = None
        for algo, sel in (("sha512", lambda j: j.sha512), ("sha1", lambda j: None if j.sha512 else j.sha1)):
            batch = [g for g in need if sel(g.rep)]
            if not batch:
                continue
            res = lookup_hashes(http, api, [sel(g.rep) for g in batch], algo)
            error = error or res.error
            for g in batch:
                h = sel(g.rep)
                if h in res.found:
                    g.modrinth_status, g.modrinth, g.modrinth_fresh = FOUND, res.found[h], True
                elif h in res.not_found:
                    g.modrinth_status, g.modrinth_fresh = NOT_FOUND, True
                else:
                    g.modrinth_status = "error"
        fresh = [g.modrinth for g in need if g.modrinth_fresh and g.modrinth is not None]
        if fresh:
            projects = fetch_projects(http, api, [v.project_id for v in fresh])
            for v in fresh:
                v.project_slug, v.project_title = projects.get(v.project_id, ("", ""))
        return error

    # -- signals --------------------------------------------------------------------

    def _group_signals(self, g: _Group) -> list[Signal]:
        r = g.rep
        if g.override is not None and g.override.verdict == "clean":
            g.verified_by = "moderator"
            return []
        if g.override is not None:
            label = f" ({g.override.label})" if g.override.label else ""
            note = f": {g.override.note}" if g.override.note else ""
            head = Signal(
                "override",
                DETECT,
                "Marked as cheat by a moderator",
                f"{g.override.algo.upper()} {g.override.hash} is marked as cheat{label}{note}",
                "override",
            )
            return _sort_signals(_dedupe([head, *g.content]))
        if g.hashdb == HACK:
            head = Signal("hashdb", DETECT, "Known cheat (hash DB)", f"MD5 {r.md5} is listed as a hack in the Fluddy hash database", "hashdb")
            return _sort_signals(_dedupe([head, *g.content]))
        if g.hashdb == NORMAL:
            g.verified_by = "hash DB"
            kept = [replace(s, reason=s.reason + GENUINE_CHEAT_MOD) for s in g.content if is_cheat_mod(s)]
            return _sort_signals(kept + [_as_info(s, VERIFIED_HASHDB) for s in g.content if s.family == "policy"])
        sigs = list(g.content)
        if g.modrinth_status == FOUND:
            g.verified_by = "Modrinth"
            if g.modrinth is not None:
                sigs += name_signals(g.modrinth.project_slug, "modrinth")
                sigs += name_signals(g.modrinth.project_title, "modrinth")
            sigs = [self._verified_by_modrinth(s) for s in sigs]
        elif g.modrinth_status == NOT_FOUND and not all(j.client_jar for j in g.jars):
            s = spoof_signal(r)
            if s is not None:
                sigs.append(s)
        return _sort_signals(_dedupe(sigs))

    @staticmethod
    def _verified_by_modrinth(s: Signal) -> Signal:
        if is_cheat_mod(s):
            return replace(s, reason=s.reason + GENUINE_CHEAT_MOD)
        if s.name_based:
            return _downgraded(s, " (but Modrinth publishes this exact file)")
        if s.family == "policy":
            return _as_info(s, VERIFIED_MODRINTH)
        return s

    def _name_signals(self, g: _Group, j: Jar) -> list[Signal]:
        """Red names in file name + metadata, adjusted to how the file was verified."""
        if g.override is not None and g.override.verdict == "clean":
            return []
        if g.override is not None or g.hashdb == HACK:
            return jar_name_signals(j, g.package_hit)
        if g.hashdb == NORMAL:
            # finished as clean: only policy facts from the jar's own metadata, as info
            meta = jar_name_signals(j, g.package_hit, fields=("name", "mod_id"))
            return [
                replace(s, reason=s.reason + GENUINE_CHEAT_MOD) if is_cheat_mod(s) else _as_info(s, VERIFIED_HASHDB)
                for s in meta
                if s.verdict == BANNED_UTILITY or is_cheat_mod(s)
            ]
        if g.verified_by == "Modrinth":
            return [self._verified_by_modrinth(s) for s in jar_name_signals(j, g.package_hit, fields=("name", "mod_id"))]
        return jar_name_signals(j, g.package_hit)

    def _jar_result(self, g: _Group, j: Jar) -> _JarResult:
        sigs = list(g.signals) + self._name_signals(g, j)
        resolved = g.override is not None or g.hashdb is not None or g.verified_by is not None
        if not resolved:
            sigs += path_signals(j)
        sigs = _sort_signals(_dedupe(sigs))
        level = rules.max_level(s.level for s in sigs if s.family != "policy")
        if g.override is not None and g.override.verdict == "clean":
            status = "clean"
        elif level == DETECT:
            status = "cheat"
        elif level == WARNING:
            status = "suspicious"
        elif g.verified_by:
            status = "clean"
        elif g.modrinth_status == NOT_FOUND:
            status = "unknown"
        elif j.client_jar:
            status = "client"
        else:
            status = "unverified"
        notes = [s.reason for s in sigs if s.level == INFO]
        if g.fp_conflict:
            notes.append("contents differ from an earlier report of this exact file")
        if g.modrinth_status in ("error", "offline", "disabled", "no_hash") and status in ("unverified", "suspicious", "cheat"):
            notes.append(
                {
                    "error": "Modrinth lookup failed",
                    "offline": "Modrinth not queried (offline)",
                    "disabled": "Modrinth lookups disabled",
                    "no_hash": "no hash (unreadable or over the hash size cap)",
                }[g.modrinth_status]
            )
        return _JarResult(j, g, sigs, status, notes)

    def _cache_update(self, g: _Group, now: int) -> CacheUpdate:
        r = g.rep
        level = rules.max_level(s.level for s in g.signals if s.family != "policy")
        if g.override is not None:
            verdict = "cheat" if g.override.verdict == "cheat" else "clean"
        elif level == DETECT:
            verdict = "cheat"
        elif level == WARNING:
            verdict = "suspicious"
        elif g.verified_by:
            verdict = "clean"
        elif g.modrinth_status == NOT_FOUND:
            verdict = "unknown"
        else:
            verdict = None
        return CacheUpdate(
            key=g.key or "",
            md5=r.md5,
            sha1=r.sha1,
            sha512=r.sha512,
            size=r.size,
            mod_id=r.meta.get("mod_id"),
            meta_name=r.meta.get("name"),
            meta_version=r.meta.get("version"),
            file_name=r.name,
            path=r.path,
            hashdb=g.hashdb,
            modrinth_status=g.modrinth_status if g.modrinth_fresh and g.modrinth_status in (FOUND, NOT_FOUND) else None,
            modrinth=g.modrinth.to_dict() if g.modrinth_fresh and g.modrinth is not None else None,
            modrinth_checked_at=now if g.modrinth_fresh else None,
            rules_version=rules.RULESET_VERSION,
            input_fp=g.input_fp,
            content=None if g.content_cached else [s.to_dict() for s in g.content],
            verdict=verdict,
            fp_conflict=g.fp_conflict,
        )

    # -- report ---------------------------------------------------------------------

    def _report(
        self,
        rep: StageReport,
        raw: dict,
        results: list[_JarResult],
        glist: list[_Group],
        seen: dict,
        lookup_error: str | None,
    ) -> None:
        sev = rules.report_severity
        findings: list[tuple[int, int, str, str, str, str]] = []  # (rank, order, sev, title, detail, category)

        def add(level: str, title: str, detail: str, family: str) -> None:
            findings.append((-rules.level_rank(level), len(findings), level, title, detail, f"mods.{family}"))

        by_group: dict[str, list[_JarResult]] = {}
        for res in results:
            by_group.setdefault(res.group.gkey, []).append(res)

        # family -> jar name -> reasons (one aggregated info finding per family)
        info_by_family: dict[str, dict[str, list[str]]] = {}
        for g in glist:
            members = by_group.get(g.gkey, [])
            if not members:
                continue
            sigs = _sort_signals(_dedupe(s for m in members for s in m.signals))
            first = members[0].jar
            loc = self._location(g, members)
            detects = [s for s in sigs if s.level == DETECT and s.family != "policy"]
            if detects:
                head = detects[0]
                reasons = [f"- {s.reason}" for s in sigs if s.level != INFO]
                add(DETECT, head.title, "\n".join([*reasons, loc]), head.family)
                continue
            families_with_warning: set[str] = set()
            for fam in dict.fromkeys(s.family for s in sigs if s.level == WARNING):
                fam_sigs = [s for s in sigs if s.family == fam]
                families_with_warning.add(fam)
                reasons = [f"- {s.reason}" for s in fam_sigs]
                add(WARNING, fam_sigs[0].title, "\n".join([*reasons, loc]), fam)
            for s in sigs:
                if s.level == INFO and s.finding and s.family not in families_with_warning:
                    per_jar = info_by_family.setdefault(s.family, {}).setdefault(first.name, [])
                    if s.reason not in per_jar:
                        per_jar.append(s.reason)

        for fam in sorted(info_by_family, key=_family_rank):
            per_jar = info_by_family[fam]
            lines = [f"{name}: {'; '.join(reasons)}" for name, reasons in per_jar.items()]
            more = f"\n… and {len(lines) - 10} more (see tables)" if len(lines) > 10 else ""
            add(INFO, f"{INFO_TITLES.get(fam, fam)} ({len(lines)})", "\n".join(f"- {_short(x, 240)}" for x in lines[:10]) + more, fam)

        # folders named like cheat clients (Desktop\Nursultan\...)
        folders: dict[str, tuple[str, list[str]]] = {}
        for res in results:
            parent = _parent(res.jar.path)
            if not parent or parent.lower() in FOLDER_IGNORE or parent.lower() == file_stem(res.jar.name).lower():
                continue
            for hit in match_names(parent):
                if hit.verdict == CHEAT_CLIENT and hit.strength == STRONG:
                    folders.setdefault(parent.lower(), (hit.display, []))[1].append(res.jar.path)
        for _, (display, paths) in folders.items():
            level = rules.name_level(CHEAT_CLIENT, STRONG, "file") or WARNING
            add(level, f"Folder named like {cheat_kind(display)}: {display}", "\n".join(f"- {p}" for p in paths[:5]), "name")

        # "Not on Modrinth" is the normal state for CurseForge-only, repacked or
        # private builds: context in the tables, never a finding. Jars that
        # could not be checked at all are a scan-coverage fact.
        unknown = [r for r in results if r.status == "unknown"]
        unverified = [r for r in results if r.status == "unverified"]
        if unverified:
            why = lookup_error or ("Modrinth lookups are disabled" if not self.settings.modrinth_enabled else "no Modrinth lookup possible")
            names = ", ".join(r.jar.name for r in unverified[:10]) + (f", … (+{len(unverified) - 10})" if len(unverified) > 10 else "")
            add(INFO, f"Jars not checked against Modrinth ({len(unverified)})", f"{why}. {names}", "scan")

        archive_sigs = self._archive_signals(raw)
        self._archive_findings(archive_sigs, add)

        if raw.get("truncated"):
            add(
                H["truncated"],
                "Jar limit reached",
                f"The agent stopped after {len(results)} jars (max_jars); further jars were not inspected. "
                "Large numbers of filler jars can be used to hide a cheat.",
                "scan",
            )
        errors = [str(e) for e in raw.get("errors") or [] if e]
        if errors:
            add(INFO, f"Agent errors while scanning ({len(errors)})", "\n".join(f"- {_short(e, 200)}" for e in errors[:10]), "scan")

        findings.sort(key=lambda f: (f[0], f[1]))
        for _, _, level, title, detail, cat in findings:
            rep.add(sev(level), title, detail, cat)

        # summary
        def count(pred: Callable[[_JarResult], bool]) -> int:
            return sum(1 for r in results if pred(r))

        policy_jars = [r for r in results if any(s.family == "policy" and s.level != INFO for s in r.signals)]
        rep.stat("Jars scanned", len(results))
        rep.stat("Clean (hash DB)", count(lambda r: r.status == "clean" and r.group.verified_by == "hash DB"))
        rep.stat("Clean (Modrinth)", count(lambda r: r.status == "clean" and r.group.verified_by == "Modrinth"))
        rep.stat(
            "Cache hits",
            count(lambda r: r.group.modrinth_cached or (r.group.content_cached and r.group.hashdb is None and r.group.override is None)),
        )
        rep.stat("Cheats", count(lambda r: r.status == "cheat"))
        rep.stat("Suspicious", count(lambda r: r.status == "suspicious"))
        rep.stat("Unknown", len(unknown))
        if unverified:
            rep.stat("Unverified", len(unverified))
        if policy_jars:
            rep.stat("Banned / restricted", len(policy_jars))
        archives = [a for a in raw.get("archives") or [] if isinstance(a, dict)]
        if archives:
            rep.stat("Archives with jars", sum(1 for a in archives if a.get("jars_inside")))
        rep.stat("Directories scanned", len(raw.get("scanned_dirs") or []))

        self._tables(rep, raw, results, seen, policy_jars, archive_sigs)

    @classmethod
    def _location(cls, g: _Group, members: list[_JarResult]) -> str:
        r = g.rep
        paths = [m.jar.path for m in members]
        lines = [f"File: {r.name} ({_human_size(r.size)})"]
        lines += [f"Path: {p}" for p in paths[:5]]
        if len(paths) > 5:
            lines.append(f"… and {len(paths) - 5} more locations")
        meta = r.meta
        if meta.get("mod_id") or meta.get("name"):
            lines.append(f"Mod: {meta.get('name') or ''} ({meta.get('mod_id') or '?'}) {meta.get('version') or ''}".rstrip())
        lines.append(f"Verification: {cls._verification_text(g)}")
        if r.md5:
            lines.append(f"MD5: {r.md5}")
        if r.sha512:
            lines.append(f"SHA-512: {r.sha512}")
        return "\n".join(lines)

    @staticmethod
    def _archive_signals(raw: dict) -> list[tuple[dict, list[dict], list[Signal]]]:
        out = []
        for a in raw.get("archives") or []:
            if not isinstance(a, dict):
                continue
            path = _str(a.get("path"), 1000) or ""
            inner = [n for n in a.get("jars_inside") or [] if isinstance(n, dict) and isinstance(n.get("name"), str)]
            sigs = name_signals(file_stem(_basename(path)), "archive", "archive name") if path else []
            for n in inner:
                sigs += name_signals(file_stem(_basename(n["name"])), "archive")
            out.append((a, inner, _sort_signals(_dedupe(sigs))))
        return out

    @staticmethod
    def _archive_findings(archives: list[tuple[dict, list[dict], list[Signal]]], add: Callable[[str, str, str, str], None]) -> None:
        infos: list[str] = []
        for a, _inner, sigs in archives:
            path = _str(a.get("path"), 1000) or ""
            warn = [s for s in sigs if s.level != INFO]
            if warn:
                lines = [f"- {s.reason}" for s in sigs] + [f"Archive: {path}"]
                add(warn[0].level, f"Archive contains {warn[0].title[0].lower()}{warn[0].title[1:]}", "\n".join(lines), "archive")
            elif sigs:
                infos.append(f"{_basename(path)}: {sigs[0].reason}")
        if infos:
            add(INFO, f"{INFO_TITLES['archive']} ({len(infos)})", "\n".join(f"- {x}" for x in infos[:10]), "archive")

    def _tables(
        self,
        rep: StageReport,
        raw: dict,
        results: list[_JarResult],
        seen: dict,
        policy_jars: list[_JarResult],
        archive_sigs: list[tuple[dict, list[dict], list[Signal]]],
    ) -> None:
        def mod_label(j: Jar) -> str:
            m = j.meta
            if not (m.get("name") or m.get("mod_id")):
                return ""
            return f"{m.get('name') or ''} ({m.get('mod_id') or '?'}) {m.get('version') or ''}".strip()

        def detection_rows(status: str) -> list[list[Any]]:
            rows = []
            for r in results:
                if r.status != status:
                    continue
                main = next((s for s in r.signals if s.family != "policy" and s.level != INFO), None)
                rows.append(
                    [
                        r.jar.name,
                        main.title if main else "",
                        "; ".join(s.reason for s in r.signals if s.level != INFO),
                        mod_label(r.jar),
                        _human_size(r.jar.size),
                        _fmt_ts(r.jar.modified),
                        r.jar.path,
                        r.jar.md5 or "",
                        r.jar.sha512 or "",
                    ]
                )
            return rows

        cols = ["File", "Detection", "Reasons", "Mod", "Size", "Modified", "Path", "MD5", "SHA-512"]
        rep.table("Cheats", cols, detection_rows("cheat"), open=True)
        rep.table("Suspicious jars", cols, detection_rows("suspicious"), open=True)

        rep.table(
            "Banned / restricted mods",
            ["File", "Mod", "Rule", "Level", "Verified by", "Path"],
            [
                [
                    r.jar.name,
                    mod_label(r.jar),
                    "; ".join(s.reason for s in r.signals if s.family == "policy"),
                    rules.max_level(s.level for s in r.signals if s.family == "policy") or "",
                    self._verified_label(r.group),
                    r.jar.path,
                ]
                for r in policy_jars
            ],
            note="Utilities that many servers ban; whether they are allowed depends on the server's rules.",
        )

        unknown_rows = []
        for r in sorted((r for r in results if r.status in ("unknown", "unverified")), key=lambda r: (r.status, r.jar.name.lower())):
            s = seen.get(r.group.key) if r.group.key else None
            m = r.jar.meta
            unknown_rows.append(
                [
                    r.jar.name,
                    "not on Modrinth" if r.status == "unknown" else "unverified",
                    m.get("mod_id") or "",
                    " / ".join(x for x in (m.get("name"), m.get("version"), m.get("loader")) if x),
                    _human_size(r.jar.size),
                    s.seen_count if s else "",
                    _fmt_ts(s.first_seen) if s else "",
                    _fmt_ts(r.jar.modified),
                    r.jar.path,
                    r.jar.sha512 or "",
                    "; ".join(r.notes),
                ]
            )
        rep.table(
            "Unknown mods",
            ["File", "Status", "Mod ID", "Name / version / loader", "Size", "Seen in scans", "First seen", "Modified", "Path", "SHA-512", "Notes"],
            unknown_rows,
            note="Not in the hash DB and not on Modrinth (or not checkable). 'Seen in scans' counts all scans on this server.",
        )

        arch_rows = []
        for a, inner, sigs in archive_sigs:
            notes = [s.reason for s in sigs]
            if a.get("error"):
                notes.append(f"error: {a.get('error')}")
            arch_rows.append(
                [
                    _str(a.get("path"), 1000) or "",
                    _human_size(_int(a.get("size")) or 0),
                    ", ".join(n["name"] for n in inner[:15]) + (f", … (+{len(inner) - 15})" if len(inner) > 15 else ""),
                    "; ".join(notes),
                ]
            )
        rep.table(
            "Archives containing jars",
            ["Archive", "Size", "Jars inside", "Notes"],
            arch_rows,
            note=f"{raw.get('archives_total') or len(arch_rows)} archives inspected; jars inside archives are checked by name only.",
        )

        rep.table(
            "Game client jars",
            ["File", "Status", "Size", "Path", "SHA-1", "Notes"],
            [
                [r.jar.name, r.status, _human_size(r.jar.size), r.jar.path, r.jar.sha1 or "", "; ".join(r.notes)]
                for r in results
                if r.jar.client_jar
            ],
            note="Jars in versions/<id>/: game clients, not mods. Not looked up on Modrinth.",
        )

        all_rows = [
            [
                r.jar.name,
                r.status,
                VERDICT_LABELS.get(top_verdict(r.signals), ""),
                rules.max_level(s.level for s in r.signals) or "",
                self._verified_label(r.group),
                r.jar.meta.get("mod_id") or "",
                r.jar.meta.get("version") or "",
                r.jar.meta.get("loader") or "",
                _human_size(r.jar.size),
                r.jar.path,
            ]
            for r in sorted(results, key=lambda r: (STATUS_ORDER.get(r.status, 9), r.jar.name.lower()))
        ]
        rep.table(
            "All jars",
            ["File", "Status", "Category", "Level", "Verified by", "Mod ID", "Version", "Loader", "Size", "Path"],
            all_rows,
            cap=1000,
            note="Category: strongest name/package evidence (cheat client, banned utility, review). Level: strongest signal.",
        )

        rep.table("Scanned directories", ["Directory"], [[str(d)] for d in raw.get("scanned_dirs") or []])
        rep.table("Agent errors", ["Error"], [[str(e)] for e in raw.get("errors") or [] if e])

    @staticmethod
    def _verification_text(g: _Group) -> str:
        if g.override is not None:
            return f"marked {g.override.verdict} by a moderator"
        if g.hashdb == NORMAL:
            return "exact file verified as a genuine, non-hack jar by the hash DB"
        if g.hashdb == HACK:
            return "exact file listed as a hack in the hash DB"
        if g.modrinth_status == FOUND and g.modrinth is not None:
            return f"exact file published on Modrinth ({g.modrinth.label})"
        return {
            NOT_FOUND: "exact file unknown to the hash DB and Modrinth",
            "error": "not verified (Modrinth lookup failed)",
            "offline": "not verified (Modrinth not queried: offline)",
            "disabled": "not verified (Modrinth lookups disabled)",
            "no_hash": "not verified (no hash: unreadable or over the size cap)",
            "skipped": "game client jar (not looked up)",
        }.get(g.modrinth_status or "", "not verified")

    @staticmethod
    def _verified_label(g: _Group) -> str:
        if g.verified_by == "Modrinth" and g.modrinth is not None:
            return f"Modrinth: {g.modrinth.label}"
        if g.override is not None:
            return f"moderator ({g.override.verdict})"
        if g.hashdb == HACK:
            return "hash DB (hack)"
        return g.verified_by or ""
