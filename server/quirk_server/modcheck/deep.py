"""Deep analysis of a jar's bytes on the server (uploaded mods, panel uploads).

The agent only reports hashes, metadata and hinted entry names; this module
reads the whole archive the way Java would (bomb-safe, see :mod:`.zipsafe`),
nested jars included, and judges the code itself:

* metadata (``fabric.mod.json``, ``quilt.mod.json``, ``mods.toml``,
  ``neoforge.mods.toml``, ``mcmod.info``, ``plugin.yml``, the manifest) and
  mixin configs with the classes each mixin targets;
* the mod check's content rules (cheat package paths, cheat brands in
  package paths, cheat-module class names) over *every* entry name;
* class files: constant pools matched against the memory signatures, cheat
  client domains, cheat-module names in string literals, runtime class
  definition and remote code loading, JNI loaders, Java agents, reflection
  into Minecraft internals, obfuscation markers;
* native libraries inside the jar, searched for the DLL signatures.

Each finding stands on its own (title names the problem, detail carries the
class, path or value). Nothing is executed. The result is cached by SHA-256
and :data:`deeprules.DEEP_VERSION` (see :mod:`.uploads`).
"""

from __future__ import annotations

import bisect
import hashlib
import json
import math
import re
import time
import tomllib
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any

from .. import signatures as sig
from . import deeprules as R
from . import rules
from .classfile import ClassFormatError, ClassInfo, mixin_targets, parse_class
from .zipsafe import Archive, Budget, Entry, Limits, Problem, ZipError, is_zip, open_archive, read

INFO, WARNING, DETECT = rules.INFO, rules.WARNING, rules.DETECT
_RANK = {INFO: 0, WARNING: 1, DETECT: 2}
VERDICTS = {None: "clean", INFO: "clean", WARNING: "suspicious", DETECT: "cheat"}

MAX_META_BYTES = 1 << 20
MAX_NATIVE_BYTES = 48 << 20
MAX_ROWS = 400
NESTED_EXT = (".jar", ".zip", ".litemod")
KIND_PHRASE = {"own class": "the class's own name", "class reference": "a class reference", "string": "a string literal",
               "member": "a field or method name", "built": "a string the code builds one character at a time"}
NATIVE_EXT = (".dll", ".so", ".dylib", ".jnilib", ".exe", ".sys")

#: Column headers of the result tables (the first column is always where in
#: the jar the row comes from, so nested rows merge into the parent's table).
#: Tables that hold signature patterns: admins only.
PRIVATE_TABLES: frozenset[str] = frozenset({"Signatures"})


def public_detail(f: DeepFinding) -> str:
    """What a moderator sees of a finding: signature findings without the
    pattern and the matched text."""
    if f.family == "signature":
        return "The code matches a cheat client's signature (shown to admins only)."
    return f.detail


TABLES: dict[str, list[str]] = {
    "Nested jars": ["Path", "Size", "SHA-256", "Mod", "Version", "Verdict"],
    "Signatures": ["Class", "Client", "Pattern", "Context"],
    "URLs and domains": ["Class", "Host", "Text"],
    "Runtime code loading": ["Class", "What"],
    "Native libraries": ["Path", "Size", "Type", "Notes"],
    "Mixins": ["Mixin", "Config", "Targets", "Note"],
    "Java agent": ["Where", "Attribute", "Value"],
    "Reflection into Minecraft": ["Class", "Target"],
    "Obfuscation": ["Where", "Marker", "Evidence"],
    "Packages": ["Where", "Package", "Classes"],
    "Archive structure": ["Where", "Problem"],
}


# ---------------------------------------------------------------------------
# Result model
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class DeepFinding:
    level: str
    title: str
    detail: str
    #: ``rules`` (mod-check content rules), ``signature``, ``domain``,
    #: ``modules``, ``loader``, ``native``, ``agent``, ``obfuscation``,
    #: ``mixin``, ``reflection``, ``structure``, ``names``.
    family: str
    #: The cheat client this is exact evidence of (client identification).
    client: str = ""


@dataclass(slots=True)
class DeepResult:
    version: str
    sha256: str
    sha512: str
    sha1: str
    md5: str
    size: int
    file_name: str = ""
    zip_ok: bool = True
    error: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)
    stats: dict[str, Any] = field(default_factory=dict)
    findings: list[DeepFinding] = field(default_factory=list)
    tables: dict[str, list[list[Any]]] = field(default_factory=dict)

    @property
    def level(self) -> str | None:
        """Strongest level, policy facts (banned utilities) excluded like in the mods stage."""
        return rules.max_level(f.level for f in self.findings if f.family != "policy")

    @property
    def verdict(self) -> str:
        return VERDICTS[self.level]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["verdict"] = self.verdict
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> DeepResult | None:
        try:
            return cls(
                version=str(d["version"]), sha256=str(d["sha256"]), sha512=str(d.get("sha512") or ""),
                sha1=str(d.get("sha1") or ""), md5=str(d.get("md5") or ""), size=int(d.get("size") or 0),
                file_name=str(d.get("file_name") or ""), zip_ok=bool(d.get("zip_ok", True)), error=d.get("error"),
                meta=dict(d.get("meta") or {}), stats=dict(d.get("stats") or {}),
                findings=[DeepFinding(str(f["level"]), str(f["title"]), str(f.get("detail") or ""), str(f.get("family") or ""),
                                      str(f.get("client") or ""))
                          for f in d.get("findings") or [] if isinstance(f, dict) and f.get("level") in _RANK],
                tables={str(k): [list(r) for r in v] for k, v in (d.get("tables") or {}).items() if isinstance(v, list)},
            )
        except (KeyError, TypeError, ValueError):
            return None


def hashes(data: bytes) -> dict[str, str]:
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha512": hashlib.sha512(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
    }


# ---------------------------------------------------------------------------
# Signature matchers (built once)
# ---------------------------------------------------------------------------


class _Matchers:
    def __init__(self) -> None:
        variants: dict[str, int] = {}
        for idx, s in enumerate(sig.MEMORY_SIGNATURES):
            if s.client in R.OBFUSCATION_SIGNATURE_CLIENTS:
                continue
            variants.setdefault(s.pattern, idx)
            if not s.exact and s.pattern[:1].isalpha():
                variants.setdefault(s.pattern[:1].swapcase() + s.pattern[1:], idx)
        self.variant_sig = variants
        self.sig_re = re.compile("|".join(re.escape(v) for v in sorted(variants, key=len, reverse=True)))
        self.obf = [(n, d, lv, w) for n, d, lv, w in R.OBFUSCATORS]
        self.obf_code_re = re.compile("|".join(re.escape(n) for n, _, _, w in R.OBFUSCATORS if w == "any"), re.IGNORECASE)
        self.obf_by_needle = {n: (d, lv) for n, d, lv, _ in R.OBFUSCATORS}
        self.url_re = re.compile(r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?::\d+)?[^\s\"'<>]*")
        self.domain_re = re.compile(
            r"(?<![A-Za-z0-9-])((?:[A-Za-z0-9-]+\.)*(?:" + "|".join(re.escape(d) for d in sorted(R.CHEAT_DOMAINS, key=len, reverse=True)) + r"))(?![A-Za-z0-9-])",
            re.IGNORECASE,
        )
        self.webhook_re = re.compile(R.WEBHOOK_RE, re.IGNORECASE)
        self.mc_member_re = re.compile(R.MC_MEMBER_RE)
        self.dll = [(p.lower().encode(), group, label) for p, group, label in sig.DLL_SIGNATURES]


_M: _Matchers | None = None


def _matchers() -> _Matchers:
    global _M
    if _M is None:
        _M = _Matchers()
    return _M


_IDENT = r"[A-Za-z0-9_$]"


def looks_like_code(text: str, pattern: str) -> bool:
    """The match sits in a Java package/class path (``net/wurstclient/x``,
    ``Lnet.ccbluex.liquidbounce;``), same rule as the memory analysis."""
    if any(c in pattern for c in "/."):
        return True
    low, pat = text.lower(), pattern.lower()
    for m in re.finditer(re.escape(pat), low):
        before = low[max(0, m.start() - 2) : m.start()]
        after = low[m.end() : m.end() + 2]
        if re.match(rf"[/.]{_IDENT}", after) or re.search(rf"{_IDENT}[/.]$", before):
            return True
    return False


# ---------------------------------------------------------------------------
# Metadata
# ---------------------------------------------------------------------------


def _json_lenient(text: str) -> Any:
    try:
        return json.loads(text, strict=False)
    except ValueError:
        pass
    stripped = re.sub(r"(?m)^\s*//.*$", "", text)
    stripped = re.sub(r",(\s*[}\]])", r"\1", stripped)
    try:
        return json.loads(stripped, strict=False)
    except ValueError:
        return None


def _s(v: Any, cap: int = 200) -> str | None:
    if isinstance(v, str) and v.strip():
        return v.strip()[:cap]
    return None


def _people(v: Any) -> list[str]:
    out: list[str] = []
    if isinstance(v, str):
        v = [x.strip() for x in re.split(r",|\band\b", v)]
    if isinstance(v, dict):
        v = list(v.keys())
    for x in v if isinstance(v, list) else []:
        name = _s(x.get("name")) if isinstance(x, dict) else _s(x)
        if name and name not in out:
            out.append(name[:80])
    return out[:10]


def parse_manifest(text: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    key = None
    for line in text.splitlines():
        if line.startswith(" ") and key:
            attrs[key] += line[1:]
            continue
        if not line.strip():
            if attrs:
                break  # main section only
            continue
        if ":" in line:
            key, _, val = line.partition(":")
            key = key.strip()
            attrs[key] = val.strip()
    return attrs


def _toml_mods(text: str) -> tuple[dict[str, Any], list[str]]:
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        doc = {}
        for k in ("modId", "version", "displayName", "authors", "description"):
            m = re.search(rf'(?m)^\s*{k}\s*=\s*"([^"\n]*)"', text)
            if m:
                doc.setdefault("mods", [{}])[0][k] = m.group(1)
        mixins = [{"config": c} for c in re.findall(r'(?m)^\s*config\s*=\s*"([^"\n]+)"', text)]
        doc["mixins"] = mixins
    mods = doc.get("mods") if isinstance(doc.get("mods"), list) else []
    first = mods[0] if mods and isinstance(mods[0], dict) else {}
    configs = [m.get("config") for m in doc.get("mixins") or [] if isinstance(m, dict) and isinstance(m.get("config"), str)]
    return first, configs


def _yaml_value(text: str, key: str) -> str | None:
    m = re.search(rf"(?m)^{key}\s*:\s*['\"]?([^'\"\n#]+)", text)
    return m.group(1).strip()[:200] if m else None


@dataclass(slots=True)
class _Meta:
    meta: dict[str, Any] = field(default_factory=lambda: {"name": None, "mod_id": None, "version": None, "loader": None,
                                                         "authors": [], "description": None, "main_class": None,
                                                         "sources": []})
    manifest: dict[str, str] = field(default_factory=dict)
    manifest_text: str = ""
    mixin_configs: list[str] = field(default_factory=list)
    plugin: bool = False

    def set(self, key: str, value: Any) -> None:
        if value and not self.meta.get(key):
            self.meta[key] = value


def read_metadata(arch: Archive, budget: Budget) -> _Meta:
    out = _Meta()
    by_name = {e.name.lower(): e for e in arch.entries if not e.is_dir}

    def text(name: str) -> str | None:
        e = by_name.get(name)
        if e is None:
            return None
        r = read(arch, e, MAX_META_BYTES, budget)
        return r.data.decode("utf-8", errors="replace").lstrip("﻿") if r.data else None

    if (t := text("fabric.mod.json")) is not None and isinstance(d := _json_lenient(t), dict):
        out.meta["sources"].append("fabric.mod.json")
        out.set("mod_id", _s(d.get("id"), 100))
        out.set("name", _s(d.get("name")))
        out.set("version", _s(d.get("version"), 100))
        out.set("loader", "fabric")
        out.set("description", _s(d.get("description"), 300))
        out.meta["authors"] = out.meta["authors"] or _people(d.get("authors"))
        eps = d.get("entrypoints") if isinstance(d.get("entrypoints"), dict) else {}
        for k in ("main", "client"):
            for ep in eps.get(k) or []:
                v = ep.get("value") if isinstance(ep, dict) else ep
                out.set("main_class", _s(v, 300))
        for m in d.get("mixins") or []:
            c = m.get("config") if isinstance(m, dict) else m
            if isinstance(c, str):
                out.mixin_configs.append(c)
    if (t := text("quilt.mod.json")) is not None and isinstance(d := _json_lenient(t), dict):
        out.meta["sources"].append("quilt.mod.json")
        ql = d.get("quilt_loader") if isinstance(d.get("quilt_loader"), dict) else {}
        md = ql.get("metadata") if isinstance(ql.get("metadata"), dict) else {}
        out.set("mod_id", _s(ql.get("id"), 100))
        out.set("version", _s(ql.get("version"), 100))
        out.set("name", _s(md.get("name")))
        out.set("loader", "quilt")
        out.set("description", _s(md.get("description"), 300))
        out.meta["authors"] = out.meta["authors"] or _people(md.get("contributors"))
        mx = d.get("mixin")
        out.mixin_configs += [mx] if isinstance(mx, str) else [x for x in mx or [] if isinstance(x, str)]
    for path, loader in (("meta-inf/neoforge.mods.toml", "neoforge"), ("meta-inf/mods.toml", "forge")):
        if (t := text(path)) is not None:
            out.meta["sources"].append(path.split("/")[-1])
            first, configs = _toml_mods(t)
            out.set("mod_id", _s(first.get("modId"), 100))
            out.set("name", _s(first.get("displayName")))
            out.set("version", _s(first.get("version"), 100))
            out.set("loader", loader)
            out.set("description", _s(first.get("description"), 300))
            out.meta["authors"] = out.meta["authors"] or _people(first.get("authors"))
            out.mixin_configs += configs
    if (t := text("mcmod.info")) is not None:
        d = _json_lenient(t)
        lst = d.get("modList") if isinstance(d, dict) else d
        first = lst[0] if isinstance(lst, list) and lst and isinstance(lst[0], dict) else {}
        if first:
            out.meta["sources"].append("mcmod.info")
            out.set("mod_id", _s(first.get("modid"), 100))
            out.set("name", _s(first.get("name")))
            out.set("version", _s(first.get("version"), 100))
            out.set("loader", "forge")
            out.set("description", _s(first.get("description"), 300))
            out.meta["authors"] = out.meta["authors"] or _people(first.get("authorList") or first.get("authors"))
    for path in ("plugin.yml", "paper-plugin.yml", "bungee.yml"):
        if (t := text(path)) is not None:
            out.plugin = True
            out.meta["sources"].append(path)
            out.set("name", _yaml_value(t, "name"))
            out.set("version", _yaml_value(t, "version"))
            out.set("main_class", _yaml_value(t, "main"))
            out.set("loader", "server plugin")
            a = _yaml_value(t, "author")
            if a and not out.meta["authors"]:
                out.meta["authors"] = [a]
    if "velocity-plugin.json" in by_name:
        out.plugin = True
        out.meta["sources"].append("velocity-plugin.json")
    if (t := text("litemod.json")) is not None and isinstance(d := _json_lenient(t), dict):
        out.meta["sources"].append("litemod.json")
        out.set("name", _s(d.get("name")))
        out.set("version", _s(d.get("version"), 100))
        out.set("loader", "liteloader")
    if (t := text("meta-inf/manifest.mf")) is not None:
        out.manifest_text = t[:20000]
        out.manifest = parse_manifest(t)
        mf = out.manifest
        out.set("main_class", _s(mf.get("Main-Class"), 300))
        out.set("version", _s(mf.get("Implementation-Version"), 100))
        for c in (mf.get("MixinConfigs") or "").split(","):
            if c.strip():
                out.mixin_configs.append(c.strip())
        if any(k in mf for k in ("TweakClass", "FMLCorePlugin", "MixinConfigs")):
            out.meta["sources"].append("MANIFEST.MF")
            out.set("loader", "forge" if "FMLCorePlugin" in mf else "launchwrapper")
    if any(n.startswith("optifine/") for n in by_name):
        out.set("name", "OptiFine")
        out.set("loader", "optifine")
        out.meta["sources"].append("optifine")
    for name in by_name:
        if "/" not in name and name.endswith(".json") and "mixin" in name:
            original = by_name[name].name
            if original not in out.mixin_configs:
                out.mixin_configs.append(original)
    out.mixin_configs = list(dict.fromkeys(out.mixin_configs))[:50]
    return out


# ---------------------------------------------------------------------------
# The walk
# ---------------------------------------------------------------------------


def _native_kind(head: bytes, name: str) -> str | None:
    low = name.lower()
    if head[:2] == b"MZ":
        return "Windows PE"
    if head[:4] == b"\x7fELF":
        return "Linux ELF"
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        return "macOS Mach-O"
    if head[:4] == b"\xca\xfe\xba\xbe" and not low.endswith(".class") and len(head) >= 8 and int.from_bytes(head[4:8], "big") < 20:
        return "macOS Mach-O"
    if low.endswith(NATIVE_EXT):
        return "native (unknown format)"
    return None


def _pe_is_dll(data: bytes) -> bool:
    try:
        off = int.from_bytes(data[0x3C:0x40], "little")
        if data[off : off + 4] != b"PE\x00\x00":
            return False
        return bool(int.from_bytes(data[off + 22 : off + 24], "little") & 0x2000)
    except (IndexError, ValueError):
        return False


def _classify_name(simple: str) -> str | None:
    if not simple or simple in ("package-info", "module-info"):
        return None
    if re.fullmatch(r"[Il1|]{4,}", simple) or simple in R.JAVA_KEYWORDS or not re.fullmatch(r"[A-Za-z0-9_$]+", simple) or len(simple) > 80:
        return "confusing"
    if re.fullmatch(r"[a-z]{1,2}", simple):
        return "short"
    return None


@dataclass(slots=True)
class _ArchState:
    """Evidence gathered in one archive (top-level or nested)."""

    chain: str
    meta: _Meta
    classes: int = 0
    parsed: int = 0
    bad_magic: list[str] = field(default_factory=list)
    unparsable: list[str] = field(default_factory=list)
    defined: set[str] = field(default_factory=set)
    mc_refs: set[str] = field(default_factory=set)
    #: Minecraft class names in string literals (transformers match classes by name).
    mc_names: set[str] = field(default_factory=set)
    sig_hits: dict[int, list[tuple[str, str, str, str]]] = field(default_factory=lambda: defaultdict(list))
    modules: dict[str, str] = field(default_factory=dict)
    define: list[tuple[str, str]] = field(default_factory=list)
    remote: list[tuple[str, str]] = field(default_factory=list)
    jni: list[str] = field(default_factory=list)
    instrument: list[str] = field(default_factory=list)
    reflect: list[tuple[str, str]] = field(default_factory=list)
    domains: dict[str, tuple[str, str, str]] = field(default_factory=dict)
    webhooks: list[tuple[str, str]] = field(default_factory=list)
    hosts: dict[str, tuple[str, str]] = field(default_factory=dict)
    mixins: dict[str, list[str]] = field(default_factory=dict)
    names: Counter = field(default_factory=Counter)
    name_examples: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))
    obf: dict[str, tuple[str, str, str]] = field(default_factory=dict)
    packages: Counter = field(default_factory=Counter)
    #: Mixin class (internal name) -> its config file.
    config_of: dict[str, str] = field(default_factory=dict)


class _Run:
    def __init__(self, budget: Budget, include_names: bool, file_name: str) -> None:
        self.budget = budget
        self.m = _matchers()
        self.include_names = include_names
        self.file_name = file_name
        self.findings: list[DeepFinding] = []
        self.tables: dict[str, list[list[Any]]] = defaultdict(list)
        self.seen_nested: dict[str, str] = {}
        self.stats = Counter()
        self.top_meta: dict[str, Any] = {}

    # -- helpers ----------------------------------------------------------------

    def add(self, level: str, title: str, detail: str, family: str, chain: str, client: str = "") -> None:
        where = f"in nested jar {chain}: " if chain else ""
        self.findings.append(DeepFinding(level, title, where + detail, family, client))

    def row(self, table: str, row: list[Any]) -> None:
        rows = self.tables[table]
        if len(rows) < MAX_ROWS:
            rows.append(row)
        else:
            self.stats[f"rows_dropped:{table}"] += 1

    @staticmethod
    def where(chain: str, inner: str) -> str:
        return f"{chain}!/{inner}" if chain else inner

    # -- archives -----------------------------------------------------------------

    def archive(self, arch: Archive, chain: str, depth: int, ancestors: tuple[str, ...]) -> tuple[str | None, dict[str, Any]]:
        """Walks one archive; returns its level and metadata."""
        start = len(self.findings)
        st = _ArchState(chain, read_metadata(arch, self.budget))
        st.config_of = _read_mixin_configs(arch, st.meta, self.budget)
        if depth == 0:
            self.top_meta = st.meta.meta
        for p in arch.problems:
            self.problem(p, chain)
        files = [e for e in arch.entries if not e.is_dir]
        self.stats["entries"] += len(files)
        nested: list[Entry] = []
        natives: list[Entry] = []
        for e in files:
            low = e.name.lower()
            if low.endswith(".class"):
                st.classes += 1
                pkg = e.name.rsplit("/", 1)[0] if "/" in e.name else "(root)"
                st.packages[pkg] += 1
            elif low.endswith(NESTED_EXT):
                nested.append(e)
            elif low.endswith(NATIVE_EXT) or (e.usize >= 1024 and "." not in low.rsplit("/", 1)[-1]):
                natives.append(e)
        self.stats["classes"] += st.classes
        for e in files:
            if self.budget.time_up():
                break
            if e.name.lower().endswith(".class"):
                self.klass(arch, e, st)
        self.rule_signals(arch, st, nested)
        for e in natives:
            if self.budget.time_up():
                break
            self.native(arch, e, st)
        for e in nested:
            if self.budget.time_up():
                break
            self.nested(arch, e, st, depth, ancestors)
        if not chain:
            self.payload(arch, files, st)
        self.archive_findings(st, start)
        for pkg, n in st.packages.most_common(40):
            self.row("Packages", [chain or "(this jar)", pkg, n])
        return rules.max_level(f.level for f in self.findings[start:]), st.meta.meta

    # -- encrypted class payloads -------------------------------------------------------

    def payload(self, arch: Archive, files: list[Entry], st: _ArchState) -> None:
        """A jar whose own code defines classes from bytes and that carries big
        extensionless entries that look random: its real code is encrypted and
        only exists in memory once loaded (Doomsday's loader). With entry
        points for many loaders at once (Fabric, Forge, LabyMod, agent, plain
        main), every way of starting it runs the same decryptor."""
        if not st.define:
            return
        blobs: list[tuple[str, int]] = []
        for e in files:
            base = e.name.rsplit("/", 1)[-1]
            if "." in base or e.usize < R.PAYLOAD_MIN_BYTES or self.budget.time_up():
                continue
            r = read(arch, e, 64 * 1024, self.budget)
            if len(r.data) >= 4096 and _entropy(r.data) >= R.PAYLOAD_MIN_ENTROPY:
                blobs.append((e.name, e.usize))
        if not blobs:
            return
        kinds = self.entry_kinds(arch, files, st)
        total = sum(n for _, n in blobs)
        what = (f"{len(blobs)} encrypted-looking entr{'y' if len(blobs) == 1 else 'ies'} ({total >> 10} KiB, e.g. {blobs[0][0]}) "
                f"decrypted into classes by {st.define[0][0]}")
        for name, size in blobs[:20]:
            self.row("Runtime code loading", [name, f"encrypted-looking data, {size} bytes"])
        if len(kinds) >= R.PAYLOAD_MIN_ENTRY_KINDS:
            self.add(DETECT, "Encrypted client behind every loader's entry point",
                     f"{what}; started the same way from {', '.join(kinds)}. Injected clients ship like this.", "loader", "")
        else:
            self.add(WARNING, "Decrypts its classes from bundled data",
                     f"{what}{'; entry points: ' + ', '.join(kinds) if kinds else ''}. The real code only exists in memory.", "loader", "")

    def entry_kinds(self, arch: Archive, files: list[Entry], st: _ArchState) -> list[str]:
        meta, sources = st.meta, set(st.meta.meta.get("sources") or [])
        kinds = []
        if sources & {"fabric.mod.json", "quilt.mod.json"}:
            kinds.append("Fabric")
        if any(s.endswith("mods.toml") for s in sources):
            kinds.append("Forge")
        if "mcmod.info" in sources:
            kinds.append("old Forge")
        if any(meta.manifest.get(k) for k in R.AGENT_ATTRIBUTES):
            kinds.append("Java agent")
        if meta.manifest.get("Main-Class"):
            kinds.append("java -jar")
        if any("/" not in e.name and re.fullmatch(r"mod_\w+\.class", e.name) for e in files):
            kinds.append("ModLoader")
        for e in files:
            if "/" in e.name or not e.name.lower().endswith(".json") or e.usize > 64 * 1024:
                continue
            text = read(arch, e, 64 * 1024, self.budget).data.decode("utf-8", "replace")
            if '"mainClass"' in text and '"uuid"' in text:
                kinds.append("LabyMod addon")
                break
        return kinds

    def bomb(self, path: str) -> None:
        lim = self.budget.limits
        self.add(WARNING, "Zip bomb", f"{path}: inflates past {lim.ratio_min_bytes >> 20} MiB at {lim.ratio_max}:1 or more "
                 "(reading stopped)", "structure", "")
        self.row("Archive structure", [path, "bomb: inflation stopped"])

    def problem(self, p: Problem, chain: str) -> None:
        self.row("Archive structure", [chain or "(this jar)", f"{p.kind}: {p.detail}"])
        if p.kind == "overlap":
            self.add(WARNING, "Overlapping zip entries", f"{p.detail}. No build tool produces this: the archive was crafted "
                     "(a zip bomb or an attempt to hide content from tools).", "structure", chain)
        elif p.kind == "bomb":
            self.add(WARNING, "Zip bomb", p.detail, "structure", chain)
        elif p.kind in ("header_mismatch", "broken", "encrypted"):
            self.add(INFO, "Unusual zip structure", p.detail, "structure", chain)

    def nested(self, arch: Archive, e: Entry, parent: _ArchState, depth: int, ancestors: tuple[str, ...]) -> None:
        path = self.where(parent.chain, e.name)
        if depth + 1 > self.budget.limits.max_depth:
            self.row("Archive structure", [path, "nested deeper than the analysis goes: not inspected"])
            self.add(INFO, "Nested jars too deep to inspect", f"{path}: more than {self.budget.limits.max_depth} levels", "structure", "")
            return
        if self.budget.archives_left <= 0:
            self.budget.stop("archives")
            return
        r = read(arch, e, self.budget.limits.max_entry_bytes, self.budget)
        if r.status == "bomb":
            self.bomb(path)
            return
        if r.status in ("skipped", "error") or not r.data:
            self.row("Archive structure", [path, f"embedded archive not readable ({r.status})"])
            return
        if r.status in ("truncated", "budget"):
            self.row("Archive structure", [path, "embedded archive larger than the analysis budget: not inspected"])
            return
        h = hashlib.sha256(r.data).hexdigest()
        if h in ancestors:
            self.add(WARNING, "Self-containing archive (zip quine)", f"{path} contains itself", "structure", "")
            return
        if not is_zip(r.data):
            self.row("Nested jars", [path, len(r.data), h, "", "", "not a zip"])
            return
        self.budget.archives_left -= 1
        self.stats["nested"] += 1
        if h in self.seen_nested:
            self.row("Nested jars", [path, len(r.data), h, "", "", f"same as {self.seen_nested[h]}"])
            return
        self.seen_nested[h] = path
        try:
            child = open_archive(r.data, self.budget)
        except ZipError as ex:
            self.row("Nested jars", [path, len(r.data), h, "", "", f"not readable: {ex}"])
            return
        level, cm = self.archive(child, path, depth + 1, (*ancestors, h))
        self.row("Nested jars", [path, len(r.data), h, cm.get("name") or cm.get("mod_id") or "", cm.get("version") or "",
                                 VERDICTS[level]])

    # -- classes --------------------------------------------------------------------

    def klass(self, arch: Archive, e: Entry, st: _ArchState) -> None:
        r = read(arch, e, self.budget.limits.max_class_bytes, self.budget)
        if r.status == "bomb":
            self.bomb(self.where(st.chain, e.name))
            return
        if not r.data:
            return
        if r.data[:4] != b"\xca\xfe\xba\xbe":
            if len(r.data) >= 4:
                st.bad_magic.append(e.name)
            return
        try:
            info = parse_class(r.data)
        except (ClassFormatError, RecursionError):
            st.unparsable.append(e.name)
            return
        st.parsed += 1
        self.stats["classes_parsed"] += 1
        name = info.name
        st.defined.add(name)
        where = self.where(st.chain, name)
        simple = name.rsplit("/", 1)[-1]
        outer = simple.split("$", 1)[0] if not simple.startswith("$") else simple
        kind = _classify_name(outer)
        if kind:
            st.names[kind] += 1
            if len(st.name_examples[kind]) < 5:
                st.name_examples[kind].append(name)
        for ref in info.class_refs:
            if ref.startswith(R.MC_PREFIXES):
                st.mc_refs.add(ref)
        for s in info.strings:
            if s.startswith(R.MC_PREFIXES) or s.startswith(("net.minecraft.", "com.mojang.blaze3d.")):
                st.mc_names.add(s.replace(".", "/"))
        self.signatures(info, where, st)
        self.strings(info, where, st)
        self.calls(info, where, st)
        targets = mixin_targets(info)
        if targets is not None:
            st.mixins[name] = targets

    def signatures(self, info: ClassInfo, where: str, st: _ArchState) -> None:
        if not info.utf8:
            return
        joined = "\x01".join(info.utf8)
        starts: list[int] = []
        p = 0
        for u in info.utf8:
            starts.append(p)
            p += len(u) + 1
        own = info.name
        own_dotted = own.replace("/", ".")
        for m in self.m.sig_re.finditer(joined):
            variant = m.group(0)
            idx = self.m.variant_sig[variant]
            k = bisect.bisect_right(starts, m.start()) - 1
            u = info.utf8[k]
            pool = info.utf8_index[k]
            if variant in own or variant in own_dotted:
                kind = "own class"
            elif pool in info.class_idx or (u[:1] in "L([" and ";" in u and "/" in u):
                kind = "class reference"
            elif pool in info.literal_idx:
                kind = "string"
            else:
                kind = "member"
            st.sig_hits[idx].append((where, variant, kind, u[:160]))
        # strings kept out of the constant pool on purpose: a client name hidden this way is code
        for text in info.built_strings:
            low = text.lower()
            for idx, s in enumerate(sig.MEMORY_SIGNATURES):
                pat = s.pattern.decode("latin-1") if isinstance(s.pattern, bytes) else s.pattern
                if len(pat) >= 6 and pat.lower() in low:
                    st.sig_hits[idx].append((where, pat, "built", text[:160]))
        for m in self.m.obf_code_re.finditer(joined):
            needle = m.group(0).lower()
            display, level = self.m.obf_by_needle.get(needle, (needle, INFO))
            if display not in st.obf:
                st.obf[display] = (level, where, m.group(0))

    def strings(self, info: ClassInfo, where: str, st: _ArchState) -> None:
        for s in [*info.strings, *info.built_strings]:
            if not s or len(s) > 4000:
                continue
            norm = re.sub(r"[\s_\-]", "", s).lower()
            if norm in R.MODULE_LITERALS and norm not in st.modules:
                st.modules[norm] = where
            if "." not in s:
                continue
            for um in self.m.url_re.finditer(s):
                host = um.group(1).lower()
                if host not in st.hosts:
                    st.hosts[host] = (where, um.group(0)[:200])
            for dm in self.m.domain_re.finditer(s):
                host = dm.group(1).lower()
                base = next((d for d in R.CHEAT_DOMAINS if host == d or host.endswith("." + d)), None)
                if base and base not in st.domains:
                    st.domains[base] = (where, host, s[:200])
            if self.m.webhook_re.search(s):
                st.webhooks.append((where, s[:120]))
            if s.startswith(("net.minecraft.", "com.mojang.blaze3d.")) and re.fullmatch(r"[\w.$]+", s):
                st.reflect.append((where, s))
            elif self.m.mc_member_re.match(s):
                st.reflect.append((where, s))

    def calls(self, info: ClassInfo, where: str, st: _ArchState) -> None:
        define, fetch, urlcl, forname = [], False, False, False
        for owner, name, desc in info.method_refs:
            if name in R.DEFINE_CLASS_METHODS and ("[B" in desc or "ByteBuffer" in desc):
                define.append(f"{owner.rsplit('/', 1)[-1]}.{name}")
            elif (owner, name) in R.URL_FETCH:
                fetch = True
            elif owner == "java/net/URLClassLoader" and name in ("<init>", "newInstance"):
                urlcl = True
            elif (owner, name) in R.JNI_LOAD:
                st.jni.append(f"{where} ({owner.rsplit('/', 1)[-1]}.{name})")
            elif owner == "java/lang/instrument/Instrumentation" and name in R.INSTRUMENTATION:
                st.instrument.append(f"{where} ({name})")
            elif owner == "java/lang/Class" and name in ("forName", "getDeclaredMethod"):
                forname = True
        if "defineClass" in info.strings and forname:
            define.append("ClassLoader.defineClass via reflection")
        if define:
            st.define.append((where, ", ".join(sorted(set(define)))))
            self.row("Runtime code loading", [where, "defines classes from bytes: " + ", ".join(sorted(set(define)))])
        # an address with a real host: URL.openStream alone mostly reads jar resources
        remote_urls = [m.group(0) for s in info.strings for m in [self.m.url_re.match(s)] if m]
        if remote_urls and ((define and fetch) or urlcl):
            how = "downloads data and defines classes from the bytes" if define and fetch else "loads classes from a URL with a URLClassLoader"
            st.remote.append((where, f"{how} ({remote_urls[0][:120]})"))
            self.row("Runtime code loading", [where, st.remote[-1][1]])

    # -- rules from the mod check -------------------------------------------------------

    def rule_signals(self, arch: Archive, st: _ArchState, nested: list[Entry]) -> None:
        try:
            from .checker import content_signals, jar_name_signals, parse_jar
            from .spec import entry_hints
        except ImportError:  # pragma: no cover - checker API changed
            return
        hints = entry_hints()
        names = [e.name for e in arch.entries if not e.is_dir]
        hinted = [n for n in names if any(h in n.lower() for h in hints)]
        if len(hinted) > 2000:
            per: dict[str, list[str]] = defaultdict(list)
            for n in hinted:
                per[next(h for h in hints if h in n.lower())].append(n)
            picked: list[str] = []
            while len(picked) < 2000 and any(per.values()):
                for h in list(per):
                    if per[h]:
                        picked.append(per[h].pop(0))
            hinted = picked[:2000]
        meta = dict(st.meta.meta)
        jar = parse_jar({
            "path": st.chain or self.file_name or "upload.jar",
            "name": (st.chain.rsplit("/", 1)[-1] if st.chain else self.file_name) or "upload.jar",
            "zip_ok": True,
            "meta": meta,
            "entry_count": len(names),
            "class_count": st.classes,
            "entry_samples": hinted,
            "nested_jars": [{"name": e.name, "size": e.usize} for e in nested][:500],
        })
        if jar is None:
            return
        signals = content_signals(jar, max_samples=2000)
        if self.include_names and not st.chain:
            signals += jar_name_signals(jar)
        from .names import CHEAT_CLIENT as _CC

        for s in signals:
            if s.finding:
                self.add(s.level, s.title, s.reason, _family(s.family), st.chain, s.subject if s.verdict == _CC else "")

    # -- natives ----------------------------------------------------------------------------

    def native(self, arch: Archive, e: Entry, st: _ArchState) -> None:
        r = read(arch, e, MAX_NATIVE_BYTES, self.budget)
        if r.status == "bomb":
            self.bomb(self.where(st.chain, e.name))
            return
        kind = _native_kind(r.data[:8], e.name) if r.data else None
        if not kind:
            return
        where = self.where(st.chain, e.name)
        if kind == "Windows PE":
            kind = "Windows DLL" if _pe_is_dll(r.data) else "Windows executable"
        low = r.data.lower()
        groups: dict[str, set[str]] = defaultdict(set)
        for pat, group, label in self.m.dll:
            if pat in low or (group in ("client", "mc_jni") and pat.decode().encode("utf-16-le") in low):
                groups[group].add(label)
        notes = "; ".join(f"{g}: {', '.join(sorted(v))}" for g, v in sorted(groups.items()))
        self.row("Native libraries", [where, len(r.data), kind, notes])
        self.stats["natives"] += 1
        if not kind.startswith("Windows"):
            return
        self.stats["windows_natives"] += 1
        if "client" in groups:
            self.add(DETECT, "Native code with cheat client strings", f"{where}: {', '.join(sorted(groups['client']))}", "native", "")
        mc = "mc_jni" in groups
        if mc and ("jvm" in groups or "imgui" in groups):
            self.add(DETECT, "Native code that attaches to the game's JVM and uses Minecraft classes",
                     f"{where}: {', '.join(sorted(groups['mc_jni'] | groups['jvm'] | groups['imgui']))}", "native", "")
        elif mc:
            self.add(WARNING, "Native code that uses Minecraft classes", f"{where}: {', '.join(sorted(groups['mc_jni']))}", "native", "")
        elif "jvm" in groups and "weak" in groups:
            self.add(WARNING, "Native code that attaches to a JVM and names cheat features",
                     f"{where}: {', '.join(sorted(groups['weak']))}", "native", "")
        else:
            extra = f" ({notes})" if notes else ""
            self.add(INFO, "Windows native code inside the jar", f"{where}, {len(r.data)} bytes{extra}", "native", "")

    # -- per-archive findings -------------------------------------------------------------------

    def archive_findings(self, st: _ArchState, start: int) -> None:
        chain = st.chain
        meta = st.meta
        rule_detects = [f.detail for f in self.findings[start:] if f.family == "rules" and f.level == DETECT]
        # signatures in constant pools
        for idx, hits in st.sig_hits.items():
            s = sig.MEMORY_SIGNATURES[idx]
            if len(hits) < s.min_count:
                continue
            best_level, best = None, None
            for where, variant, kind, text in hits:
                path_pattern = "/" in s.pattern or "." in s.pattern
                if kind in ("own class", "class reference"):
                    lv = DETECT if path_pattern else (s.code_severity or s.severity)
                elif kind == "built":
                    lv = s.code_severity or s.severity
                else:
                    lv = (s.code_severity or s.severity) if looks_like_code(text, variant) else s.severity
                lv = rules.max_level([lv]) or INFO
                if best is None or _RANK[lv] > _RANK[best_level]:
                    best_level, best = lv, (where, variant, kind, text)
            for where, variant, kind, text in hits[:5]:
                self.row("Signatures", [where, s.client, variant, f"{kind}: {text}"])
            where, variant, kind, text = best or ("", "", "", "")
            # the class sits in a cheat package the content rules already reported
            redundant = kind == "own class" and any(variant.replace(".", "/") in d for d in rule_detects)
            if best_level in (WARNING, DETECT) and not redundant:
                more = f" (and {len(hits) - 1} more)" if len(hits) > 1 else ""
                self.add(best_level, "Cheat client signature in the code", f"{where}: '{variant}' in {KIND_PHRASE[kind]} ({text}){more}",
                         "signature", chain, s.client)
        # cheat client hosts
        for base, (where, host, text) in st.domains.items():
            self.add(DETECT, "Cheat client website in the code", f"{where}: {host} ({text})", "domain", chain, R.CHEAT_DOMAINS[base])
        for host, (where, text) in sorted(st.hosts.items()):
            self.row("URLs and domains", [where, host, text])
        for where, text in st.webhooks[:3]:
            self.add(WARNING, "Discord webhook in the code", f"{where}: {text}... Session stealers send tokens to webhooks.",
                     "domain", chain)
        # cheat module names as strings
        if len(st.modules) >= R.MODULE_LITERAL_MIN and not meta.plugin:
            names = ", ".join(sorted(st.modules)[:12])
            self.add(WARNING, "Cheat module names in the code",
                     f"{len(st.modules)} string literals name cheat modules: {names} (e.g. in {next(iter(st.modules.values()))})",
                     "modules", chain)
        # runtime code loading
        if st.remote:
            where, what = st.remote[0]
            more = f" (and {len(st.remote) - 1} more)" if len(st.remote) > 1 else ""
            self.add(WARNING, "Loads code from the internet", f"{where}: {what}{more}", "loader", chain)
        elif st.define and not chain:
            # the jar's own code only: libraries nested in mods (event buses,
            # component APIs, Mixin) generate classes all the time
            where, what = st.define[0]
            more = f" (and {len(st.define) - 1} more classes)" if len(st.define) > 1 else ""
            self.add(INFO, "Defines classes from bytes at runtime", f"{where}: {what}{more}", "loader", chain)
        for j in st.jni[:20]:
            self.row("Runtime code loading", [j.split(" (")[0], "loads a native library: " + j.split(" (")[-1].rstrip(")")])
        # java agent
        agent_attrs = [(k, meta.manifest[k]) for k in R.AGENT_ATTRIBUTES if meta.manifest.get(k)]
        for k, v in agent_attrs:
            self.row("Java agent", [chain or "MANIFEST.MF", k, v])
        for i in st.instrument[:20]:
            self.row("Java agent", [i.split(" (")[0], "Instrumentation", i.split(" (")[-1].rstrip(")")])
        if agent_attrs and not chain:
            # only the jar itself can be a -javaagent (libraries such as
            # kotlinx-coroutines ship debug agents inside mods)
            what = ", ".join(f"{k}: {v}" for k, v in agent_attrs)
            mc_game = sorted((st.mc_refs | st.mc_names) - st.defined)
            if mc_game:
                how = " and rewrites classes with the Instrumentation API" if st.instrument else ""
                self.add(WARNING, "Java agent that targets the game", f"{what}; names Minecraft classes ({mc_game[0]}){how}", "agent", chain)
            else:
                self.add(INFO, "Java agent entry point", what, "agent", chain)
        # minecraft code outside any mod loader
        has_meta = bool(meta.meta.get("sources")) or meta.plugin
        external_mc = st.mc_refs - st.defined
        # top-level only: libraries nested in a mod are loaded by the mod's loader
        if external_mc and not has_meta and not agent_attrs and not chain:
            self.add(INFO, "Minecraft code without mod metadata",
                     f"{len(external_mc)} Minecraft classes used (e.g. {sorted(external_mc)[0]}) but no fabric.mod.json, mods.toml, "
                     "mcmod.info or manifest entry point: loaded some other way (injector, agent, launcher patch)", "structure", chain)
        for where, target in st.reflect[:60]:
            self.row("Reflection into Minecraft", [where, target])
        if st.reflect and not has_meta and not chain:
            self.add(INFO, "Reflection into Minecraft internals",
                     f"{st.reflect[0][0]}: {st.reflect[0][1]} ({len(st.reflect)} references) in a jar without mod metadata",
                     "reflection", chain)
        # mixins
        config_of = st.config_of
        knock = []
        for cls, targets in sorted(st.mixins.items()):
            notes = sorted({"knockback packets" if t in R.KNOCKBACK_TARGETS else "attack and interaction code"
                            for t in targets if t in R.KNOCKBACK_TARGETS or t in R.COMBAT_TARGETS})
            self.row("Mixins", [self.where(chain, cls), config_of.get(cls, ""), ", ".join(targets) or "(none)", ", ".join(notes)])
            knock += [(cls, t) for t in targets if t in R.KNOCKBACK_TARGETS]
        # Supporting evidence only. Mixins into attack / interaction code are
        # common in legit mods (about 1 in 10 popular mods): table only.
        if knock:
            cls, t = knock[0]
            self.add(INFO, "Mixin into knockback packets", f"{cls} targets {t}" + (f" (and {len(knock) - 1} more)" if len(knock) > 1 else "")
                     + ": the hook anti-knockback cheats use (protocol and physics mods use it too)", "mixin", chain)
        # obfuscation
        for needle, display, level, where_kind in R.OBFUSCATORS:
            if needle in meta.manifest_text.lower() and display not in st.obf:
                st.obf[display] = (level, chain or "MANIFEST.MF", needle)
        for display, (level, where, ev) in st.obf.items():
            self.row("Obfuscation", [where, display, ev])
            self.add(level, f"Obfuscated with {display}", f"{where}: '{ev}'", "obfuscation", chain)
        total = st.parsed
        conf, short = st.names.get("confusing", 0), st.names.get("short", 0)
        if total and conf >= R.CONFUSING_MIN and conf / total >= R.CONFUSING_SHARE:
            ex = ", ".join(st.name_examples["confusing"][:3])
            self.row("Obfuscation", [chain or "(this jar)", "confusing class names", f"{conf} of {total} classes, e.g. {ex}"])
            self.add(WARNING, "Heavily obfuscated code", f"{conf} of {total} classes have confusing names (e.g. {ex})", "obfuscation", chain)
        elif total and short >= R.SHORT_MIN and short / total >= R.SHORT_SHARE:
            ex = ", ".join(st.name_examples["short"][:3])
            self.row("Obfuscation", [chain or "(this jar)", "one- or two-letter class names", f"{short} of {total} classes, e.g. {ex}"])
            self.add(INFO, "Obfuscated class names", f"{short} of {total} classes have one- or two-letter names (e.g. {ex})",
                     "obfuscation", chain)
        if len(st.bad_magic) >= R.BAD_CLASS_MIN:
            ex = ", ".join(st.bad_magic[:3])
            self.add(WARNING, "Encrypted or disguised class files",
                     f"{len(st.bad_magic)} entries named .class are not Java classes (e.g. {ex}): code that only a custom "
                     "class loader can decrypt", "structure", chain)
        if st.bad_magic or st.unparsable:
            self.row("Archive structure", [chain or "(this jar)", f"{len(st.bad_magic)} .class entries without the class magic, "
                                           f"{len(st.unparsable)} unparsable classes"])


def _read_mixin_configs(arch: Archive, meta: _Meta, budget: Budget) -> dict[str, str]:
    by_name = {e.name: e for e in arch.entries if not e.is_dir}
    out: dict[str, str] = {}
    for cfg in meta.mixin_configs:
        e = by_name.get(cfg) or by_name.get(cfg.lstrip("/"))
        if e is None:
            continue
        r = read(arch, e, MAX_META_BYTES, budget)
        d = _json_lenient(r.data.decode("utf-8", errors="replace")) if r.data else None
        if not isinstance(d, dict):
            continue
        pkg = (d.get("package") or "").replace(".", "/").strip("/")
        for key in ("mixins", "client", "server"):
            for m in d.get(key) or []:
                if isinstance(m, str):
                    out[f"{pkg}/{m.replace('.', '/')}" if pkg else m.replace(".", "/")] = cfg
    return out


def _family(signal_family: str) -> str:
    return {"name": "names", "policy": "policy"}.get(signal_family, "rules")


def name_findings(meta: dict[str, Any], file_name: str) -> list[DeepFinding]:
    """The mod check's name rules for a file name and the jar's own metadata
    (evaluated per upload, never cached: the file name takes part)."""
    try:
        from .checker import jar_name_signals, parse_jar
    except ImportError:  # pragma: no cover
        return []
    jar = parse_jar({"path": file_name or "upload.jar", "name": file_name or "upload.jar", "meta": meta or {}})
    if jar is None:
        return []
    return [DeepFinding(s.level, s.title, s.reason, _family(s.family)) for s in jar_name_signals(jar) if s.finding]


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def _entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (8.0: random or encrypted)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def analyze_bytes(data: bytes, file_name: str = "", *, limits: Limits | None = None, include_names: bool = False,
                  digests: dict[str, str] | None = None) -> DeepResult:
    """Deep analysis of one jar. ``include_names`` adds the mod check's name
    rules for the file name and the jar's own metadata (off for scans: the
    mods stage already judges names)."""
    t0 = time.monotonic()
    h = digests or hashes(data)
    res = DeepResult(R.DEEP_VERSION, h["sha256"], h["sha512"], h["sha1"], h["md5"], len(data), file_name)
    budget = Budget.new(limits or Limits())
    run = _Run(budget, include_names, file_name)
    try:
        arch = open_archive(data, budget)
    except ZipError as e:
        res.zip_ok = False
        res.error = str(e)
        if "entries" in str(e):
            res.findings.append(DeepFinding(WARNING, "Too many entries to analyse", str(e), "structure"))
        else:
            res.findings.append(DeepFinding(WARNING, "Not a readable jar", f"{e}: a renamed file or a damaged or crafted archive", "structure"))
        res.stats = {"elapsed_ms": int((time.monotonic() - t0) * 1000)}
        return res
    run.archive(arch, "", 0, (h["sha256"],))
    res.meta = run.top_meta
    if budget.stops:
        reasons = {"bytes": "decompressed-bytes budget", "entries": "entry budget", "archives": "nested-archive budget",
                   "time": "time budget"}
        res.findings.append(DeepFinding(INFO, "Analysis stopped early", "Reached the " + ", ".join(reasons.get(s, s) for s in budget.stops)
                                        + "; the rest of the jar was not inspected.", "structure"))
    res.findings = _merge(run.findings + res.findings)
    res.tables = {k: v for k, v in run.tables.items() if v}
    res.stats = {
        "entries": run.stats["entries"],
        "classes": run.stats["classes"],
        "classes_parsed": run.stats["classes_parsed"],
        "nested": run.stats["nested"],
        "natives": run.stats["natives"],
        "decompressed": budget.limits.max_total_bytes - budget.bytes_left,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "stopped": list(budget.stops),
    }
    return res


def _merge(findings: list[DeepFinding]) -> list[DeepFinding]:
    """One finding per (level, title, family, client); details of repeats joined."""
    groups: dict[tuple[str, str, str, str], list[DeepFinding]] = {}
    for f in findings:
        groups.setdefault((f.level, f.title, f.family, f.client), []).append(f)
    out = []
    for (level, title, family, client), fs in groups.items():
        details = list(dict.fromkeys(f.detail for f in fs))
        detail = "\n".join(details[:3]) + (f"\n(and {len(details) - 3} more)" if len(details) > 3 else "")
        out.append(DeepFinding(level, title, detail, family, client))
    out.sort(key=lambda f: -_RANK[f.level])
    return out
