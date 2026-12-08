from __future__ import annotations

import re

from .. import launchers
from .. import signatures as sig
from ..plan import anticheat_client_pids, heap_search_skipped, memory_signature_table
from ..report import StageReport, severity_rank
from .common import in_user_dir, in_windows_dir
from .context import AnalysisContext
from .names import match_exec_name

#: SizeOfImage of injected DLLs named in the 6.0 guide (8.95 / 8.9 / 1.54 /
#: 1.43 / 1.42 MB). Only used together with "no version info" + user folder.
BANNED_MODULE_SIZES = (9_384_755, 9_332_326, 1_613_824, 1_499_136, 1_488_896)
#: Natives that legitimately get extracted to %TEMP% and loaded by Java.
_TEMP_NATIVE_HINTS = ("lwjgl", "jna", "jnidispatch", "glfw", "openal", "jemalloc", "sqlite", "netty", "jinput",
                      "discord", "conscrypt", "zstd", "lz4", "snappy", "brotli", "jansi", "imgui-java")

_IDENT = r"[A-Za-z0-9_$]"


def _looks_like_code(context: str, pattern: str) -> bool:
    """True when the match sits inside a Java package/class path such as
    ``net/wurstclient/hacks`` or ``Lnet.ccbluex.liquidbounce;``."""
    if sig.is_code_path(pattern):
        return True
    low, pat = context.lower(), pattern.lower()
    for m in re.finditer(re.escape(pat), low):
        before = low[max(0, m.start() - 2) : m.start()]
        after = low[m.end() : m.end() + 2]
        if re.match(rf"[/.]{_IDENT}", after) or re.search(rf"{_IDENT}[/.]$", before):
            return True
        if re.match(r"client[/.]", low[m.end() : m.end() + 7]):
            return True
    return False


def _size_matches(size: int) -> bool:
    return any(abs(size - s) <= s * 0.005 for s in BANNED_MODULE_SIZES)


# ---------------------------------------------------------------------------
# JVMTI agent libraries and threads outside modules
# ---------------------------------------------------------------------------

#: JDK libraries that are JVMTI agents: java.lang.instrument (Java agents),
#: the debugger back end, and JDK 8's heap profiler.
JDK_AGENT_LIBRARIES = frozenset({"instrument.dll", "jdwp.dll", "hprof.dll"})
_PROTECT = {0x01: "NA", 0x02: "R", 0x04: "RW", 0x08: "WC", 0x10: "X", 0x20: "RX", 0x40: "RWX", 0x80: "WCX"}
_PROGRAM_DIRS = re.compile(r"^[a-z]:\\(program files|program files \(x86\))\\")
#: Folders in the profile where launchers keep games, runtimes and natives.
_PROFILE_APP_DIR = re.compile(r"^[a-z]:\\users\\[^\\]+\\(appdata\\|\.[^\\]+\\|curseforge\\)")
_JDWP_ON_CMDLINE = re.compile(r"-agentlib:jdwp|-xrunjdwp|-agentpath:[^ ]*jdwp\.dll", re.IGNORECASE)


def _norm(path: str | None) -> str:
    return (path or "").replace("/", "\\").lower().removeprefix("\\\\?\\")


def _parent(path: str) -> str:
    return path.rsplit("\\", 1)[0] if "\\" in path else ""


_SHARED_TOP_DIRS = frozenset({"users", "program files", "program files (x86)", "programdata", "windows"})


def _too_broad(home: str) -> bool:
    """A drive root, a shared top folder (``C:\\Program Files``) or a profile
    root (``C:\\Users\\<name>``) is never taken as a Java runtime folder."""
    parts = home.split("\\")
    if len(parts) < 2 or not parts[1]:
        return True
    return (len(parts) == 2 and parts[1] in _SHARED_TOP_DIRS) or (len(parts) == 3 and parts[1] == "users")


def _runtime_roots(p: dict) -> list[str]:
    """Java runtime folders of the process (with a trailing backslash): the
    home of the java image (``<home>\\bin\\javaw.exe``) and of ``jvm.dll``
    (``<home>\\bin\\server\\jvm.dll``)."""
    dirs = [_parent(_norm(p.get("image_path")))]
    dirs += [_parent(_parent(_norm(m.get("path")))) for m in p.get("modules") or []
             if (m.get("name") or "").lower() == "jvm.dll"]
    roots = []
    for d in dirs:
        home = _parent(d) if d.endswith("\\bin") else d
        if not _too_broad(home) and home + "\\" not in roots:
            roots.append(home + "\\")
    return roots


def _agent_location(path: str, system_drive: str, in_runtime: bool) -> str | None:
    """Where an agent library outside the JDK sits when that place alone is
    damning (user folder, temp, network share, another drive, a folder no
    program or launcher uses); ``None`` for program, system and launcher
    folders."""
    low = _norm(path)
    if in_user_dir(low):
        return "a user folder"
    if "\\temp\\" in low or "\\tmp\\" in low:
        return "a temp folder"
    if low.startswith("\\\\"):
        return "a network share"
    if _PROGRAM_DIRS.match(low) or in_runtime:
        return None
    if not low.startswith(system_drive.lower().rstrip("\\") + "\\"):
        return "another drive"
    if in_windows_dir(low) or low.startswith(system_drive.lower().rstrip("\\") + "\\programdata\\") or _PROFILE_APP_DIR.match(low):
        return None
    return "an unknown folder"


def _agent_findings(rep: StageReport, p: dict, label: str, proc: dict, system_drive: str) -> None:
    roots = _runtime_roots(p)
    rows = []
    for m in p.get("modules") or []:
        exports = [e for e in m.get("agent_exports") or [] if isinstance(e, str)]
        if not exports:
            continue
        path, name = m.get("path") or "", (m.get("name") or "").lower()
        in_runtime = any(_norm(path).startswith(r) for r in roots)
        exp = ", ".join(exports)
        allowed = launchers.agent_allowed("-agentpath", path, proc)
        if in_runtime and name in JDK_AGENT_LIBRARIES:
            note = "JDK"
            if name == "jdwp.dll":
                how = ("enabled on the game's command line" if _JDWP_ON_CMDLINE.search(proc.get("cmdline") or "")
                       else "not on the command line, so it was attached while the game was running")
                rep.add("warning", f"Java debugger agent loaded in {label}",
                        f"jdwp.dll lets another process inspect the game and redefine its classes ({how}): {path}", "injection")
                note = "JDK debugger agent"
        elif allowed:
            note = f"accepted: {allowed}"
        else:
            where = _agent_location(path, system_drive, in_runtime)
            if where:
                sev, place = "detect", where
            else:
                sev, place = "warning", "the Java runtime folder" if in_runtime else "a program or launcher folder"
            rep.add(sev, f"JVMTI agent library in {label}: {m.get('name')}",
                    f"{m.get('name')} exports {exp}, the entry points of a native agent that can rewrite the game's "
                    f"classes, and is loaded from {place}: {path}", "injection")
            note = f"agent in {place}"
        rows.append([m.get("name"), path, exp, note])
    rep.table(f"JVMTI agent libraries, {label}", ["Name", "Path", "Exports", "Note"], rows)


def _thread_findings(rep: StageReport, p: dict, label: str) -> None:
    pe_bases = {int(r.get("base") or 0) for r in p.get("private_pe") or []}
    rows = []
    for t in p.get("foreign_threads") or []:
        if not isinstance(t, dict):
            continue
        kind, tid, start = t.get("kind") or "", t.get("tid"), int(t.get("start") or 0)
        module = t.get("module") or ""
        base, size = int(t.get("region_base") or 0), int(t.get("region_size") or 0)
        prot = _PROTECT.get(int(t.get("protect") or 0) & 0xFF, hex(int(t.get("protect") or 0)))
        region = f"region {hex(base)}, {size} bytes, {prot}"
        if kind == "unbacked":
            what = f"mapped memory of {module}" if module else "private memory"
            pe = (" That memory starts with a PE header (a manually mapped DLL)."
                  if int(t.get("alloc_base") or 0) in pe_bases or base in pe_bases else "")
            rep.add("detect", f"Thread running code from unbacked memory in {label}",
                    f"Thread {tid} starts at {hex(start)} in {what} ({region}), outside every loaded module: "
                    f"shellcode or a manually mapped DLL.{pe}", "injection")
        elif kind == "unlisted_image":
            rep.add("detect" if in_user_dir(module) else "warning", f"Thread running code from a hidden module in {label}",
                    f"Thread {tid} starts at {hex(start)} in {module or 'an image'} ({region}), which is mapped but "
                    "missing from the module list.", "injection")
        elif kind == "load_library":
            rep.add("warning", f"DLL injection thread running in {label}",
                    f"Thread {tid} starts at {t.get('symbol') or 'LoadLibrary'} ({module or 'system DLL'}): another process "
                    "started it to load a DLL into the game, and the load has not finished.", "injection")
        elif kind == "freed":
            gone = f" (inside the unloaded {module})" if module else ""
            rep.add("warning", f"Thread started from freed memory in {label}",
                    f"Thread {tid} starts at {hex(start)}, which is no longer allocated{gone}: the code it started "
                    "from was erased.", "injection")
        else:
            continue
        rows.append([tid, hex(start), kind, hex(base) if base else "", size or "", prot if base else "",
                     t.get("symbol") or module])
    rep.table(f"Threads outside modules, {label}", ["TID", "Start", "Kind", "Region", "Size", "Protect", "Module"], rows)


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("memory_scan", "Memory")
    table = {wid: idx for wid, idx, _ in memory_signature_table()}
    procs = [p for p in raw.get("processes") or [] if isinstance(p, dict)]
    rep.stat("Java processes scanned", sum(1 for p in procs if p.get("opened")))
    rep.stat("Memory scanned", f"{sum(int(p.get('bytes_scanned') or 0) for p in procs) >> 20} MiB")
    threads = sum(max(0, int(p.get("threads_total") or 0) - int(p.get("threads_unreadable") or 0)) for p in procs)
    if threads:
        rep.stat("Threads checked", threads)
    total_hits = 0
    generic_rows: list[list] = []
    proc_info = {p.get("pid"): p for p in (ctx.stage_raw("processes") or {}).get("processes") or [] if isinstance(p, dict)}
    system_drive = (ctx.stage_raw("system_info") or {}).get("system_drive") or "C:"
    anticheat = anticheat_client_pids(ctx) if ctx else set()
    skipped = set(heap_search_skipped(ctx)) if ctx else set()

    for p in procs:
        pid, pname = p.get("pid"), p.get("name") or "java"
        label = f"{pname} (PID {pid})"
        if not p.get("opened"):
            rep.add("warning", f"Could not read memory of {label}", p.get("error") or "", "memory")
            continue
        if pid in skipped:
            rep.add("info", f"Heap of {label} not searched for signatures",
                    "This client keeps lists of cheat names in memory for its own anti-cheat; its loaded classes were "
                    "inspected from inside the game instead (Game internals).", "memory")
        elif p.get("truncated") and int(p.get("bytes_scanned") or 0) > 0:
            rep.add("info", f"Memory scan of {label} hit the size limit", f"{int(p.get('bytes_scanned') or 0) >> 20} MiB scanned")

        # -- signatures -----------------------------------------------------
        agg: dict[int, dict] = {}
        for h in p.get("hits") or []:
            idx = table.get(h.get("sig_id"))
            if idx is None:
                continue
            a = agg.setdefault(idx, {"count": 0, "encodings": set(), "contexts": []})
            a["count"] += int(h.get("count") or 0)
            a["encodings"].add(h.get("encoding") or "")
            a["contexts"].extend(h.get("contexts") or [])
        sig_rows = []
        # members of one signature family that back each other up in this process
        backed = sig.corroborated(idx for idx, a in agg.items() if a["count"] >= sig.MEMORY_SIGNATURES[idx].min_count)
        for idx, a in sorted(agg.items(), key=lambda kv: -kv[1]["count"]):
            s = sig.MEMORY_SIGNATURES[idx]
            total_hits += a["count"]
            code = any(_looks_like_code(c, s.pattern) for c in a["contexts"])
            severity = s.code_severity if (code and s.code_severity) else s.severity
            others = sorted(sig.MEMORY_SIGNATURES[i].pattern for i in backed
                            if i != idx and sig.MEMORY_SIGNATURES[i].group == s.group)
            if idx in backed:
                severity = "detect"
            sample = (a["contexts"][0] if a["contexts"] else "")[:160]
            row = [s.client, s.pattern, a["count"], ", ".join(sorted(a["encodings"])), "yes" if code else "", sample]
            # anti-cheat clients (Lunar, Badlion...) hold blocklists of exactly these strings
            if a["count"] < s.min_count or severity == "info" or pid in anticheat:
                generic_rows.append([label, *row])
                continue
            sig_rows.append(row)
            # exact evidence of a client: Client identification reports it (admins see the signature)
            also = f" Together with {', '.join(repr(o) for o in others)}." if idx in backed and others else ""
            rep.evidence_for(s.client, f"{label}: '{s.pattern}' found {a['count']}×{' in a class/package path' if code else ''}."
                                       f"{also} Context: {sample}", severity)
        rep.table(f"Signature hits, {label}", ["Client", "Pattern", "Hits", "Encoding", "Code context", "Sample"], sig_rows, open=True,
                  private=True)

        # -- loaded / unloaded modules ----------------------------------------
        mod_rows = []
        for m in p.get("modules") or []:
            path, name = m.get("path") or "", (m.get("name") or "").lower()
            reasons: list[tuple[str, str]] = []
            if name in sig.CHEAT_DLL_NAMES:
                reasons.append(("detect", "known cheat DLL name"))
            for h in match_exec_name(name):
                if h.severity == "detect":
                    reasons.append(("detect", f"name matches {h.label}"))
            user = in_user_dir(path) and not any(t in path.lower() for t in _TEMP_NATIVE_HINTS)
            if user and not m.get("has_version_info", True):
                sev = "detect" if _size_matches(int(m.get("size") or 0)) else "warning"
                reasons.append((sev, "DLL without version info loaded from a user folder"))
            elif user:
                reasons.append(("info", "DLL loaded from a user folder"))
            if re.fullmatch(r"c_\d{3,5}\.dll", name):
                reasons.append(("detect", "DLL named like a code page file (C_1251.NLS disguise)"))
            for sev, why in reasons:
                if severity_rank(sev) >= severity_rank("warning"):
                    rep.add(sev, f"Suspicious module in {label}: {m.get('name')}", f"{why}: {path}", "module")
            if reasons:
                mod_rows.append([m.get("name"), path, int(m.get("size") or 0), "yes" if m.get("has_version_info") else "no",
                                 "; ".join(r[1] for r in reasons)])
        rep.table(f"Flagged modules, {label}", ["Name", "Path", "Size", "Version info", "Reasons"], mod_rows)

        unl_rows = []
        for u in p.get("unloaded_modules") or []:
            name = (u.get("name") or "").lower()
            reason = ""
            if name in sig.CHEAT_DLL_NAMES or any(h.severity == "detect" for h in match_exec_name(name)):
                reason = "cheat DLL name"
                rep.add("detect", f"Cheat DLL was loaded and unloaded in {label}", u.get("name") or "", "module")
            elif _size_matches(int(u.get("size") or 0)) and not name.endswith((".nls", ".mui")):
                reason = "size of a known injected DLL"
                rep.add("warning", f"Unloaded DLL with the size of a known cheat in {label}",
                        f"{u.get('name')} ({u.get('size')} bytes)", "module")
            unl_rows.append([u.get("name"), hex(int(u.get("base") or 0)), int(u.get("size") or 0), reason])
        rep.table(f"Recently unloaded DLLs, {label}", ["Name", "Base", "Size", "Note"], unl_rows)

        # -- injection indicators -------------------------------------------
        for r in p.get("private_pe") or []:
            rep.add("detect", f"Manually mapped PE image in {label}",
                    f"Private executable memory at {hex(int(r.get('base') or 0))} ({int(r.get('size') or 0)} bytes) starts with a PE header "
                    " typical for injected DLLs that hide from the module list.", "injection")
        for r in p.get("unlisted_images") or []:
            path = r.get("mapped_path") or "?"
            if in_windows_dir(path) or path.lower().endswith((".mui", ".nls")):
                continue
            sev = "detect" if in_user_dir(path) else "warning"
            rep.add(sev, f"Image mapped but hidden from the module list in {label}", path, "injection")
        for r in p.get("api_regions") or []:
            markers = set(r.get("markers") or [])
            groups = [g for g, apis in sig.INJECTION_API_GROUPS.items() if markers & set(apis)]
            if not groups:
                continue
            sev = max((sig.INJECTION_RISK.get(g, "info") for g in groups), key=severity_rank)
            rep.add(sev, f"Injected code strings in {label}",
                    f"Private executable region {hex(int(r.get('base') or 0))} references {', '.join(sorted(markers))} "
                    f"({', '.join(groups)}).", "injection")
        _agent_findings(rep, p, label, proc_info.get(pid) or {"path": p.get("image_path")}, system_drive)
        _thread_findings(rep, p, label)

        for title in p.get("window_titles") or []:
            for tok in re.split(r"[^a-z0-9]+", title.lower()):
                if tok in {"nursultan", "wexside", "celestial", "akrien", "liquidbounce", "wurst", "meteor", "impact",
                           "expensive", "neverhook", "deadcode", "doomsday", "rusherhack", "thunderhack", "aristois"}:
                    rep.add("detect", f"Cheat client name in the game window title ({label})", title, "window")
                    break
        rep.table(f"Window titles, {label}", ["Title"], [[t] for t in p.get("window_titles") or []])
        rep.table(
            f"Modules, {label}",
            ["Name", "Path", "Size", "Version info"],
            [[m.get("name"), m.get("path"), int(m.get("size") or 0), "yes" if m.get("has_version_info") else "no"]
             for m in p.get("modules") or []],
            cap=400,
        )

    rep.stat("Signature hits", total_hits)
    rep.table("Generic / low-confidence strings (context only)",
              ["Process", "Client", "Pattern", "Hits", "Encoding", "Code context", "Sample"], generic_rows, private=True)
    if not procs:
        rep.add("info", "No Java process was running during the scan")
    return rep
