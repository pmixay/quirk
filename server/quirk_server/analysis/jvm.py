"""Game internals: what the JVM probe saw inside each Minecraft process.

The probe asks the JVM itself (JNI/JVMTI) what is loaded, so these checks are
about evidence, not only databases:

* **cheat code loaded** - a loaded package that is a known cheat client's
  (same package list as the jar checks), wherever it came from;
* **signatures** - the memory signatures, matched in the constant pools of
  loaded classes; a hit names the class, its loader and its jar (this replaces
  the raw memory search for processes the probe could inspect);
* **classes defined from memory** - non-JDK classes with no jar behind them,
  defined by a non-standard class loader (how injected clients load);
* **classes added to the boot class path** - non-JDK classes in the bootstrap
  loader (``-Xbootclasspath/a`` or an agent's ``appendToBootstrapClassLoaderSearch``);
* **cheat modules** - several classes named like cheat modules (KillAura,
  TriggerBot...) in one package;
* **Java agents** - an agent attached while the game was running (not on its
  command line) and the class transformers it registered;
* **files outside the game folders** - classes loaded from a jar in
  Downloads, Desktop or a temp folder;
* **hiding and patching** (injected clients that claim to bypass
  screenshare tools) - hooks on the JVM's JNI / JVMTI function tables, game
  classes patched to call classes defined from memory, frames of game code
  that was redefined while running, hidden classes that are not lambdas, and
  classes whose jar was deleted after loading;
* every thread's stack, to show which of the above code is running.
"""

from __future__ import annotations

import re
import unicodedata
from collections import defaultdict
from urllib.parse import unquote

from .. import jvm_signatures as js
from .. import launchers
from .. import signatures as sig
from ..modcheck import rules as modrules
from ..modcheck.names import CHEAT_CLIENT
from ..plan import java_processes, memory_signature_table
from ..report import StageReport
from .common import in_user_dir
from .context import AnalysisContext
from .memory import _looks_like_code
from .names import match_exec_name

_GAME_DIR_HINTS = ("\\.minecraft\\", "\\mods\\", "\\versions\\", "\\libraries\\", "\\instances\\", "\\profiles\\", ".lunarclient",
                   "\\badlion", "\\labymod", "\\.feather", "\\.tlauncher", "\\modrinthapp\\", "\\curseforge\\")


def source_path(location: str) -> str:
    """``file:/C:/Users/x/a.jar`` -> ``C:\\Users\\x\\a.jar`` (other URLs unchanged)."""
    loc = location
    if loc.startswith("jar:"):
        loc = loc[4:].split("!/", 1)[0]
    if loc.startswith("file:"):
        loc = unquote(loc[5:]).lstrip("/")
        if re.match(r"^[A-Za-z]:/", loc):
            return loc.replace("/", "\\")
        return "/" + loc
    return location


def _cheat_packages() -> list[tuple[str, str, bool]]:
    """``(dotted prefix, display, anchored)`` of cheat code packages."""
    out = [(p.prefix.rstrip("/").replace("/", "."), p.display, p.anchored) for p in modrules.PACKAGE_SIGNATURES if p.category == CHEAT_CLIENT]
    for s in sig.MEMORY_SIGNATURES:
        if s.severity == "detect" and re.fullmatch(r"[a-z0-9_]+([/.][a-z0-9_]+)+", s.pattern):
            out.append((s.pattern.replace("/", "."), s.client, False))
    return out


def _in_package(name: str, prefix: str, anchored: bool) -> bool:
    if name == prefix or name.startswith(prefix + "."):
        return True
    return not anchored and ("." + prefix + ".") in ("." + name + ".")


def _generated(name: str) -> bool:
    return any(m in name for m in js.GENERATED_CLASS_MARKERS)


def _trusted_client(name: str, *paths: str | None) -> bool:
    """``name`` (class or package) belongs to a legit client and one of
    ``paths`` (its jar, or its loader's jar) is inside that client's folder."""
    for ns, folders in js.TRUSTED_CLIENTS.items():
        if (name + ".").startswith(ns):
            return any(any(f in (p or "").lower().replace("/", "\\") for f in folders) for p in paths)
    return False


_HIDDEN_NAME = re.compile(r"[./]0x[0-9a-fA-F]{6,}$")
#: Classes Lunar's loader generates into game and mod packages.
_CLIENT_GENERATED = re.compile(r"\$[A-Za-z_]+\$[0-9a-f]{32}$")
#: Unicode categories that never appear in hand-written Java names: controls,
#: format characters, private use, unassigned, spaces and symbols.
_ODD_CATEGORIES = ("Cc", "Cf", "Co", "Cn", "Cs", "Zs", "Zl", "Zp", "Sm", "So", "Sk", "Sc")


def _script(c: str) -> str:
    try:
        return unicodedata.name(c).split(" ", 1)[0]
    except ValueError:
        return "?"


def _obfuscated_name(name: str) -> bool:
    """A class or package name no compiler produces: control, format,
    private-use, unassigned or space characters, symbols, or letters of
    several scripts mixed in one identifier (``o\u0870\u0871g2ycbc``)."""
    for part in re.split(r"[.$/]", name):
        scripts = set()
        for c in part:
            if c.isascii():
                if not (c.isalnum() or c == "_"):
                    return True
                if c.isalpha():
                    scripts.add("LATIN")
                continue
            if unicodedata.category(c) in _ODD_CATEGORIES:
                return True
            if c.isalpha():
                scripts.add(_script(c))
        if len(scripts) > 1:
            return True
    return False


def _trusted_generated(row: list, packages: list[dict]) -> bool:
    """Every memory-defined class of this package and loader is one the
    trusted client generates (``Name$Anonymous$<32 hex>``)."""
    classes = [c for p in packages if (p.get("name") or "") == row[0] and p.get("source") is None for c in p.get("classes") or []]
    return bool(classes) and all(_CLIENT_GENERATED.search(c) for c in classes)


def _build_marker(names: list[str]) -> str | None:
    """Doomsday's obfuscator: every class name of a build is unprintable and
    ends with the same marker of 4 to 6 characters plus 1 or 2 more ("ycbc" in
    one build, "\\x16\\x13\\x0ft\\x0f" in another). The marker is returned
    when at least 90% of 200 or more names share it there."""
    if len(names) < 200:
        return None
    if sum(1 for n in names if _obfuscated_name(n)) < 0.9 * len(names):
        return None
    counts: dict[str, int] = defaultdict(int)
    for n in names:
        seen = set()
        for tail in (1, 2):
            for k in (4, 5, 6):
                end = len(n) - tail
                if end - k >= 1:
                    seen.add(n[end - k:end])
        for m in seen:
            counts[m] += 1
    if not counts:
        return None
    best = max(counts, key=lambda m: (counts[m], len(m)))
    return best if counts[best] >= 0.9 * len(names) else None


def _game_class(name: str) -> bool:
    return any(name.startswith(p) if p else "." not in name for p in js.GAME_PREFIXES)


def _hidden_base(name: str) -> str:
    """``pkg.Name.0x0000000801001000`` (or JDK 8 ``pkg.Name.123``) -> ``pkg.Name``."""
    return re.sub(r"\.(0x[0-9a-fA-F]+|\d+)$", "", name)


_DELETED_RISKY = ("\\temp\\", "\\tmp\\", "\\downloads\\", "\\desktop\\")


def _printable(s: str) -> str:
    """Names with control or invisible characters, shown with escapes."""
    return "".join(c if c.isprintable() and unicodedata.category(c) not in ("Co", "Cn", "Cf") else f"\\u{ord(c):04x}" for c in s or "")


def _module_key(simple: str) -> str | None:
    low = simple.split("$")[-1].lower()
    for suffix in sorted(modrules.MODULE_SUFFIXES, key=len, reverse=True):
        if suffix and low.endswith(suffix) and low[: -len(suffix)] in modrules.MODULE_NAMES:
            return low[: -len(suffix)]
    return low if low in modrules.MODULE_NAMES else None


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("jvm_probe", "Game internals")
    procs = [p for p in raw.get("processes") or [] if isinstance(p, dict)]
    if not raw.get("available", True) and procs:
        rep.add("info", "The game was not inspected from inside", "This scanner build does not include the JVM probe.", "probe")
        return rep
    cmdlines = {p.get("pid"): p.get("cmdline") or "" for p in java_processes(ctx.stage_raw("processes"))}
    sig_table = {wid: idx for wid, idx, _ in memory_signature_table()}
    cheat_pkgs = _cheat_packages()
    inspected = 0
    for p in procs:
        pid = p.get("pid")
        label = f"java (PID {pid})"
        r = p.get("report")
        if not p.get("injected") or not r:
            err = p.get("error") or "unknown error"
            sev = "warning" if "did not finish in time" in err else "info"
            title = "Game inspection did not finish" if sev == "warning" else "Game could not be inspected from inside"
            rep.add(sev, title, f"{label}: {err}", "probe")
            continue
        if not r.get("ok"):
            rep.add("info", "Game could not be inspected from inside", f"{label}: {r.get('error') or 'probe error'}", "probe")
            continue
        inspected += 1
        _process(rep, label, r, cmdlines.get(pid, ""), sig_table, cheat_pkgs)
    rep.stat("Processes inspected", inspected)
    return rep


def _process(rep: StageReport, label: str, r: dict, cmdline: str, sig_table: dict, cheat_pkgs: list) -> None:
    loaders = {l["id"]: l for l in r.get("loaders") or [] if isinstance(l, dict)}
    sources = r.get("sources") or []
    packages = [p for p in r.get("packages") or [] if isinstance(p, dict)]
    props = dict(tuple(x) for x in r.get("properties") or [] if isinstance(x, list | tuple) and len(x) == 2)

    def loader_name(lid) -> str:
        if not lid:
            return "bootstrap"
        l = loaders.get(lid) or {}
        return l.get("class_name") or f"loader {lid}"

    def source_of(idx) -> str:
        return source_path(sources[idx]) if isinstance(idx, int) and 0 <= idx < len(sources) else ""

    def loader_source(lid) -> str:
        return source_of((loaders.get(lid) or {}).get("source"))

    def where(pkg: dict) -> str:
        src = pkg.get("source")
        loc = source_path(sources[src]) if isinstance(src, int) and 0 <= src < len(sources) else "no jar (defined from memory)"
        return f"{loc}, loaded by {loader_name(pkg.get('loader'))}"

    # threads: which classes are executing
    running: dict[str, list[str]] = defaultdict(list)
    for t in r.get("threads") or []:
        if t.get("name") == js.PROBE_THREAD:
            continue
        for f in t.get("frames") or []:
            cls = f.rsplit(".", 1)[0]
            if t.get("name") not in running[cls]:
                running[cls].append(t.get("name") or "?")

    def running_note(pkg_name: str) -> str:
        names = sorted({n for cls, ts in running.items() if cls.startswith(pkg_name + ".") for n in ts})
        return f" Running in thread(s): {', '.join(names[:5])}." if names else ""

    rep.stat("Java", props.get("java.version") or props.get("java.vm.version") or "?")
    rep.stat("Loaded classes", r.get("classes_total") or 0)
    if r.get("truncated"):
        rep.add("info", "Game inspection hit a limit", "; ".join(r.get("warnings") or []) or "a cap was reached", "probe")

    # -- known cheat code loaded ---------------------------------------------
    flagged_pkgs: set[str] = set()
    for pkg in packages:
        name = pkg.get("name") or ""
        for prefix, display, anchored in cheat_pkgs:
            if _in_package(name, prefix, anchored):
                n = len(pkg.get("classes") or [])
                rep.evidence_for(display, f"{label}: package {name} loaded ({n} classes, e.g. {', '.join((pkg.get('classes') or [])[:3])}), "
                                          f"{where(pkg)}.{running_note(name)}")
                flagged_pkgs.add(name)
                break

    # -- signatures in constant pools ------------------------------------------
    seen: set[tuple[int, str]] = set()
    # members of one signature family found in this game's untrusted classes back each other up
    backed = sig.corroborated(
        sig_table[h.get("signature")] for h in r.get("hits") or []
        if h.get("signature") in sig_table
        and not _trusted_client(h.get("class") or "", source_of(h.get("source")), loader_source(h.get("loader"))))
    for h in r.get("hits") or []:
        idx = sig_table.get(h.get("signature"))
        if idx is None:
            continue
        s = sig.MEMORY_SIGNATURES[idx]
        cls = h.get("class") or ""
        pkg = cls.rsplit(".", 1)[0]
        if (idx, pkg) in seen or pkg in flagged_pkgs:
            continue
        seen.add((idx, pkg))
        src = h.get("source")
        jar = source_of(src)
        if _trusted_client(cls, jar, loader_source(h.get("loader"))):
            continue  # a legit client naming cheats in its own code; loaded cheat packages are still detected above
        dotted = s.pattern.replace("/", ".")
        context = h.get("context") or ""
        if cls.startswith(dotted) or ("/" in s.pattern and sig.is_code_path(s.pattern)) or _looks_like_code(context, s.pattern):
            level = s.code_severity or "detect"  # a class or package path: code
        elif not jar:
            level = s.code_severity or s.severity  # cheat word inside a class defined from memory
        else:
            level = s.severity  # a plain word in a string literal, as in the memory scan
        if idx in backed:
            level = "detect"
        if level == "info":
            continue
        loc = jar or "no jar (defined from memory)"
        rep.evidence_for(s.client, f"{label}: {cls} contains '{s.pattern}' ({h.get('context', '')[:120]}), from {loc}, "
                                   f"loaded by {loader_name(h.get('loader'))}.", level)

    # -- classes defined from memory / added to the boot class path -------------
    memory_rows, boot_rows = [], []
    for pkg in packages:
        name, lid = pkg.get("name") or "", pkg.get("loader") or 0
        classes = [c for c in pkg.get("classes") or [] if not _generated(f"{name}.{c}")]
        if not classes or pkg.get("source") is not None or _generated(name + "."):
            continue
        jdk = any((name + ".").startswith(p) for p in js.JDK_PREFIXES)
        if lid == 0:
            if not jdk:
                boot_rows.append([name, len(classes), ", ".join(classes[:6])])
            continue
        lname = loader_name(lid)
        if jdk or lname in ("jdk.internal.reflect.DelegatingClassLoader", "sun.reflect.DelegatingClassLoader"):
            continue
        memory_rows.append([name, len(classes), lname, ", ".join(classes[:6]), "yes" if running_note(name) else "", loader_source(lid)])
    # a trusted client's own loader (Lunar's genesis loader from .lunarclient) generates
    # classes into Minecraft and mod packages: Name$Anonymous$<32 hex>. Only those are
    # trusted; anything else defined into its loader from memory is still reported.
    suspicious_mem = [row for row in memory_rows
                      if not _trusted_client(row[0], row[5]) and row[0] not in flagged_pkgs
                      and not (_trusted_client(row[2], row[5]) and _trusted_generated(row, packages))]
    memory_rows = [row[:5] for row in memory_rows]
    if suspicious_mem:
        total = sum(row[1] for row in suspicious_mem)
        top = ", ".join(f"{_printable(row[0])} ({row[1]})" for row in suspicious_mem[:4])
        sus_names = {row[0] for row in suspicious_mem}
        obf = [f"{p.get('name')}.{c}" for p in packages if (p.get("name") or "") in sus_names and p.get("source") is None
               for c in p.get("classes") or [] if _obfuscated_name(f"{p.get('name')}.{c}")]
        hidden_loaders = sorted({row[2] for row in suspicious_mem if _HIDDEN_NAME.search(row[2])})
        for lname in sorted({row[2] for row in suspicious_mem}):
            names = [c for p in packages if p.get("source") is None and loader_name(p.get("loader")) == lname for c in p.get("classes") or []]
            marker = _build_marker(names)
            if marker and (_HIDDEN_NAME.search(lname) or _obfuscated_name(lname)):
                share = sum(1 for n in names if marker in n[-len(marker) - 2:]) / len(names)
                rep.evidence_for("Doomsday", f"{label}: {len(names)} classes defined from memory by {_printable(lname)}, named by its "
                                             f"obfuscator: {share:.1%} end with the build marker {_printable(marker)!r} and 1 or 2 more "
                                             "characters, and the names are not printable.")
        if hidden_loaders:
            by_hidden = [row for row in suspicious_mem if row[2] in hidden_loaders]
            n_hidden = sum(row[1] for row in by_hidden)
            top_hidden = ", ".join(f"{_printable(row[0])} ({row[1]})" for row in by_hidden[:4])
            rep.add("detect", "Classes defined from memory by a hidden class loader",
                    f"{label}: {n_hidden} classes ({top_hidden}) loaded by {_printable(hidden_loaders[0])}, a class loader that is itself "
                    "a hidden class. Nothing legit hides its class loader; injected clients load their code this way.",
                    "memory_classes")
        elif len(obf) >= 5:
            rep.add("detect", "Classes defined from memory with obfuscated names",
                    f"{label}: {total} classes ({top}), {len(obf)} named with characters no compiler produces, "
                    f"e.g. {', '.join(_printable(n) for n in obf[:3])}. Injected clients load their code this way.", "memory_classes")
        else:
            rep.add("warning", "Classes defined from memory, with no jar behind them",
                    f"{label}: {total} classes in {len(suspicious_mem)} package(s): {top}. Injected clients load this way.", "memory_classes")

    # Doomsday's loader: single-letter classes directly in the package "net.java"
    # (only its subpackages are real libraries, e.g. net.java.games.input)
    dd = [pkg for pkg in packages if pkg.get("name") == "net.java" and pkg.get("classes")]
    if dd:
        rep.evidence_for("Doomsday", f"{label}: its loader's classes {', '.join(sorted({c for p in dd for c in p.get('classes') or []})[:8])} "
                                     f"in package net.java, {where(dd[0])}.")
    if boot_rows:
        rep.add("warning", "Classes added to the boot class path",
                f"{label}: {', '.join(row[0] for row in boot_rows[:5])}. Done with -Xbootclasspath/a or by a Java agent.", "boot_classes")

    # -- cheat module class names ------------------------------------------------
    by_root: dict[str, set[str]] = defaultdict(set)
    all_modules: set[str] = set()
    for pkg in packages:
        if (pkg.get("name") or "") in flagged_pkgs:
            continue  # already reported as cheat code
        root = ".".join((pkg.get("name") or "").split(".")[:3])
        for c in pkg.get("classes") or []:
            key = _module_key(c)
            if key:
                by_root[root].add(key)
                all_modules.add(key)
    strong = {root: mods for root, mods in by_root.items()
              if len(mods) >= modrules.MODULE_MIN_DISTINCT and not any(f.startswith(root) for f in flagged_pkgs)}
    for root, mods in strong.items():
        rep.add("detect", "Cheat modules loaded in the game",
                f"{label}: package {root} has classes named {', '.join(sorted(mods))}.{running_note(root)}", "modules")
    if not strong and len(all_modules) >= modrules.MODULE_MIN_DISTINCT:
        rep.add("warning", "Classes named like cheat modules", f"{label}: {', '.join(sorted(all_modules))} (spread over several packages).", "modules")

    # -- Java agents ---------------------------------------------------------------
    agents = r.get("agents") or {}
    tr_rows = []
    if agents.get("instrumentation_loaded"):
        cmd_agents = re.findall(r"(-javaagent|-agentpath|-agentlib)[:=]?(\"[^\"]+\"|\S+)", cmdline, re.IGNORECASE)
        on_cmdline = bool(cmd_agents)
        allowed = on_cmdline and all(launchers.agent_allowed(t, v, {"cmdline": cmdline}) for t, v in cmd_agents)
        for t in agents.get("transformers") or []:
            src = t.get("source")
            loc = source_path(sources[src]) if isinstance(src, int) and 0 <= src < len(sources) else ""
            cheat_named = any(h.severity == "detect" for h in match_exec_name(loc.rsplit("\\", 1)[-1])) if loc else False
            if not loc or cheat_named:
                rep.add("detect", "Class transformer from an unknown Java agent",
                        f"{label}: {t.get('class')} from {loc or 'no jar (defined from memory)'} rewrites game classes as they load.", "agent")
            tr_rows.append([t.get("class"), loc or "no jar", loader_name(t.get("loader")), "yes" if t.get("can_retransform") else ""])
        if not on_cmdline:
            rep.add("warning", "Java agent attached while the game was running",
                    f"{label}: the Java instrumentation API is active but the launch command has no -javaagent. "
                    f"{len(tr_rows)} class transformer(s).", "agent")
        else:
            what = "Launcher Java agent" if allowed else "Java agent on the launch command"
            rep.add("info", what, f"{label}: {len(tr_rows)} class transformer(s).", "agent")
    rep.table(f"Class transformers, {label}", ["Transformer", "Jar", "Loader", "Retransform"], tr_rows, open=bool(tr_rows))

    # -- hiding and patching ---------------------------------------------------------
    _hiding(rep, label, r, packages, loader_name, loader_source, source_of, cheat_pkgs, cmdline)

    # -- jars outside the game folders --------------------------------------------
    outside = []
    for i, loc in enumerate(sources):
        path = source_path(loc)
        low = path.lower()
        if path[1:3] == ":\\" and in_user_dir(path) and not any(h in low for h in _GAME_DIR_HINTS):
            outside.append(path)
    for path in outside[:5]:
        cheat = any(h.severity == "detect" for h in match_exec_name(path.rsplit("\\", 1)[-1]))
        rep.add("detect" if cheat else "warning", "Game classes loaded from a file outside the game folders", f"{label}: {path}", "outside")

    # -- boot class path changes ----------------------------------------------------
    append = props.get("jdk.boot.class.path.append") or ""
    if append.strip():
        rep.add("warning", "Boot class path extended", f"{label}: jdk.boot.class.path.append = {append[:300]}", "boot_classes")

    # -- tables ------------------------------------------------------------------------
    counts: dict[int | None, int] = defaultdict(int)
    for pkg in packages:
        counts[pkg.get("source")] += len(pkg.get("classes") or [])
    rep.table(f"Jars with loaded classes, {label}", ["Location", "Classes"],
              sorted(([source_path(s), counts.get(i, 0)] for i, s in enumerate(sources)), key=lambda x: -x[1]), cap=400)
    rep.table(f"Classes defined from memory, {label}", ["Package", "Classes", "Loader", "Examples", "Running"], memory_rows,
              open=bool(suspicious_mem))
    rep.table(f"Classes added to the boot class path, {label}", ["Package", "Classes", "Examples"], boot_rows, open=bool(boot_rows))
    rep.table(f"Class loaders, {label}", ["Loader", "Name", "Classes", "Known"],
              [[l.get("class_name") or "bootstrap", l.get("name") or "", l.get("classes") or 0,
                "yes" if not l.get("class_name") or l.get("class_name") in js.KNOWN_LOADERS else ""] for l in loaders.values()])
    rep.table(f"Threads, {label}", ["Thread", "Daemon", "Top frames"],
              [[t.get("name"), "yes" if t.get("daemon") else "", " > ".join((t.get("frames") or [])[:4])]
               for t in r.get("threads") or [] if t.get("name") != js.PROBE_THREAD], cap=300)
    rep.table(f"JVM, {label}", ["Property", "Value"], [[k, v[:300]] for k, v in props.items()])


def _hiding(rep: StageReport, label: str, r: dict, packages: list[dict], loader_name, loader_source, source_of,
            cheat_pkgs: list, cmdline: str) -> None:
    """Evidence of a client that hides inside the game or patches it."""
    # JNI / JVMTI tables redirected out of the JVM: a cheat hiding from tools
    ifc = r.get("interfaces") or {}
    hooks = [h for h in ifc.get("hooks") or [] if isinstance(h, dict)]
    jvm = ifc.get("jvm_module") or "the JVM"
    rows = [[(h.get("table") or "").upper(), h.get("function") or f"slot {h.get('index')}", h.get("kind") or "",
             h.get("target_module") or "memory with no library behind it", hex(int(h.get("target") or 0))] for h in hooks]
    if hooks:
        ex = "; ".join(f"{row[0]} {row[1]} to {row[3]}" for row in rows[:6])
        rep.add("detect", "The JVM's interfaces are hooked inside the game",
                f"{label}: {len(hooks)} JNI/JVMTI function(s) redirected out of {jvm}: {ex}. "
                "Injected clients do this to hide their classes from inspection.", "hooks")
    elif ifc.get("error"):
        rep.add("info", "JVM interfaces were not checked", f"{label}: {ifc['error']}", "hooks")
    for h in [h for h in ifc.get("reserved") or [] if isinstance(h, dict)]:
        target = h.get("target_module") or "memory with no library behind it"
        rows.append([(h.get("table") or "").upper(), f"reserved slot {h.get('index')}", "reserved", target, hex(int(h.get("target") or 0))])
        rep.add("info", "A reserved JVM interface slot holds a pointer",
                f"{label}: {(h.get('table') or '').upper()} reserved slot {h.get('index')} points to {target}. Nothing calls reserved "
                "slots, so this is not a hook; some native code stores data there.", "hooks")
    rep.table(f"JVM interface hooks, {label}", ["Table", "Function", "Kind", "Target", "Address"], rows, open=bool(rows))

    # game classes whose constant pool names a class defined from memory
    mem_loader: dict[str, int] = {}
    for pkg in packages:
        if pkg.get("source") is None and pkg.get("loader"):
            mem_loader.setdefault(pkg.get("name") or "", pkg.get("loader"))
    refs = []
    for h in r.get("hook_refs") or []:
        tgt = h.get("target") or ""
        tl = mem_loader.get(tgt.rsplit(".", 1)[0] if "." in tgt else "")
        if _generated(tgt) or _trusted_client(tgt, loader_source(tl)) or _trusted_client(loader_name(tl), loader_source(tl)):
            continue  # a legit client calling its own code
        refs.append([h.get("class") or "", tgt, loader_name(tl) if tl else "?", source_of(h.get("source")) or ""])
    if refs:
        ex = "; ".join(f"{a} calls {b}" for a, b, _, _ in refs[:4])
        rep.add("detect", "Game code was patched to call classes defined from memory",
                f"{label}: {ex}. {len({row[1] for row in refs})} injected class(es), {len({row[0] for row in refs})} patched game class(es).",
                "hooks")
    rep.table(f"Game classes calling classes defined from memory, {label}", ["Game class", "Injected class", "Its loader", "Game class jar"],
              refs, open=bool(refs))

    # frames of methods whose class was redefined while running
    cmd_agents = re.findall(r"(-javaagent|-agentpath|-agentlib)[:=]?(\"[^\"]+\"|\S+)", cmdline, re.IGNORECASE)
    launcher_agents = bool(cmd_agents) and all(launchers.agent_allowed(t, v, {"cmdline": cmdline}) for t, v in cmd_agents)
    obsolete = [f for f in r.get("obsolete_frames") or [] if isinstance(f, dict) and f.get("thread") != js.PROBE_THREAD]
    if obsolete:
        game = [f for f in obsolete if _game_class((f.get("method") or "").rsplit(".", 1)[0])]
        ex = "; ".join(f"{f.get('method')} in {f.get('thread')}" for f in (game or obsolete)[:4])
        sev = "detect" if game and not launcher_agents else "warning"
        rep.add(sev, "Game code was redefined while it was running",
                f"{label}: {ex}. Only debuggers, Java agents and injected clients redefine loaded classes.", "redefined")

    # hidden classes that are not lambdas or method handles
    # A hidden class lives in the package of the class that defined it. When that
    # package (same loader) has classes from a jar, a mod or client defined it
    # (Lunar's expression classes, Ixeris): the jar itself is scanned. With no jar
    # behind the package it came from injected code.
    jar_pkgs = {(p.get("name") or "", p.get("loader")) for p in packages if p.get("source") is not None}
    loader_classes = {(l.get("class_name") or "") for l in r.get("loaders") or [] if isinstance(l, dict) and l.get("classes")}
    # hidden class loaders are judged with the classes they defined (memory classes)
    all_hidden = [c for c in r.get("hidden_classes") or []
                  if isinstance(c, dict) and not _generated(c.get("name") or "") and (c.get("name") or "") not in loader_classes]
    hidden = [c for c in all_hidden
              if (_hidden_base(c.get("name") or "").rsplit(".", 1)[0] if "." in _hidden_base(c.get("name") or "") else "", c.get("loader"))
              not in jar_pkgs]
    if hidden:
        names = sorted({_hidden_base(c.get("name") or "") for c in hidden})
        cheat = [n for n in names
                 if any(_in_package(n.rsplit(".", 1)[0], p, a) for p, _, a in cheat_pkgs) or _module_key(n.rsplit(".", 1)[-1])]
        rep.add("detect" if cheat else "warning", "Hidden classes that are not lambdas",
                f"{label}: {', '.join(_printable(n) for n in (cheat or names)[:6])}{' and more' if len(names) > 6 else ''}. "
                "Hidden classes cannot be found by name; clients that hide from inspection define their code this way.",
                "hidden_classes")
    rep.table(f"Hidden classes, {label}", ["Class", "Loader", "Defined by a jar's code"],
              [[_printable(c.get("name") or ""), loader_name(c.get("loader")), "" if c in hidden else "yes"] for c in all_hidden], cap=200)

    # jars deleted after their classes were loaded
    for i in r.get("missing_sources") or []:
        path = source_of(i)
        if not path or launchers.is_transient_launcher_file(path):
            continue
        low = path.lower()
        cheat = any(h.severity == "detect" for h in match_exec_name(path.rsplit("\\", 1)[-1]))
        sev = "detect" if cheat or any(t in low for t in _DELETED_RISKY) else "warning"
        rep.add(sev, "Game classes loaded from a jar that was deleted",
                f"{label}: {path} no longer exists but its classes are still loaded. Self-cleaning injectors delete their jar after loading it.",
                "deleted_jar")
