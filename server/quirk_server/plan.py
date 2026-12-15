"""The scan plan: which tasks the agent runs, in which order, with which specs.

Specs are built lazily when a task is issued, so later tasks can depend on
earlier raw results (memory targets and game directories come from the
process list, path checks come from execution traces, ...). Every field of a
spec must be present: the agent's serde types have no defaults for most of
them.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from . import launchers
from . import signatures as sig
from .analysis.context import AnalysisContext


@dataclass(slots=True, frozen=True)
class Step:
    kind: str
    label: str
    build: Callable[[AnalysisContext], dict[str, Any] | None]
    #: Built again after each result until the builder returns ``None``
    #: (one stored result per kind: the step merges its answers itself).
    repeat: bool = False


# ---------------------------------------------------------------------------
# Helpers shared with analyzers
# ---------------------------------------------------------------------------


def java_processes(processes: dict | None) -> list[dict]:
    if not processes:
        return []
    return [p for p in processes.get("processes", []) if (p.get("name") or "").lower() in sig.JAVA_IMAGE_NAMES]


def looks_like_minecraft(cmdline: str | None) -> bool:
    """A game JVM (not a launcher's own JVM such as TLauncher's UI, whose
    class path also mentions ``.minecraft``)."""
    low = (cmdline or "").lower()
    if not any(m in low for m in sig.MINECRAFT_CMDLINE_MARKERS):
        return False
    return not launchers.is_launcher_ui(cmdline)


#: Shown at the bottom of the scanner window and as a banner in the panel.
NO_GAME_NOTICE = {"code": "no_game", "text": "No game instance detected"}


def no_game_instance(processes: dict | None) -> bool:
    """True when the process list is known and no Minecraft game runs: no
    java/javaw process at all, or only java processes whose command line was
    read and does not look like Minecraft (an unreadable command line counts
    as a possible game)."""
    if not processes:
        return False
    return not any(not p.get("cmdline") or looks_like_minecraft(p.get("cmdline")) for p in java_processes(processes))


def notices(ctx: AnalysisContext) -> list[dict]:
    """Notices the scanner shows to the player (codes plus text)."""
    return [NO_GAME_NOTICE] if no_game_instance(ctx.stage_raw("processes")) else []


def _arg_value(cmdline: str, name: str) -> str | None:
    try:
        parts = shlex.split(cmdline, posix=False)
    except ValueError:
        parts = cmdline.split()
    for i, p in enumerate(parts):
        if p.strip("\"'").lower() == name.lower() and i + 1 < len(parts):
            return parts[i + 1].strip("\"'")
    return None


def _is_abs(path: str) -> bool:
    return bool(re.match(r"^[a-zA-Z]:[\\/]", path)) or path.startswith("\\\\")


def game_dirs(processes: dict | None) -> list[str]:
    """Game directories of running Minecraft instances (``--gameDir`` or cwd)."""
    out: list[str] = []
    for p in java_processes(processes):
        cmd = p.get("cmdline") or ""
        if not looks_like_minecraft(cmd):
            continue
        cwd = (p.get("cwd") or "").rstrip("\\/")
        gd = _arg_value(cmd, "--gameDir")
        if gd:
            path = gd if _is_abs(gd) else (f"{cwd}\\{gd}" if cwd else "")
        else:
            path = cwd
        if path and path.lower() not in {d.lower() for d in out}:
            out.append(path)
    return out


def all_game_dirs(ctx: AnalysisContext) -> list[str]:
    """Default game directories of the common launchers plus the game
    directories of running instances."""
    dirs = list(launchers.DEFAULT_GAME_DIRS)
    for d in game_dirs(ctx.stage_raw("processes")):
        if d.lower() not in {x.lower() for x in dirs}:
            dirs.append(d)
    return dirs


# ---------------------------------------------------------------------------
# Spec builders
# ---------------------------------------------------------------------------


def _vm_check(ctx: AnalysisContext) -> dict:
    from .analysis.vm import build_spec

    return build_spec()


def _system(ctx: AnalysisContext) -> dict:
    return {"kind": "system_info"}


def _processes(ctx: AnalysisContext) -> dict:
    return {
        "kind": "processes",
        "detail_names": list(sig.JAVA_IMAGE_NAMES),
        "max_processes": 4000,
        "cmdline_all": True,
        "max_cmdline_chars": 2048,
    }


def memory_signature_table() -> list[tuple[int, int, bytes]]:
    """``(wire id, signature index, pattern)``; non-exact signatures also get
    a first-letter-case-flipped variant under its own wire id."""
    out: list[tuple[int, int, bytes]] = []
    wid = 1
    for idx, s in enumerate(sig.MEMORY_SIGNATURES):
        pat = s.pattern.encode("latin-1")
        out.append((wid, idx, pat))
        wid += 1
        if not s.exact and pat[:1].isalpha():
            flipped = pat[:1].swapcase() + pat[1:]
            out.append((wid, idx, flipped))
            wid += 1
    return out


def game_pids(ctx: AnalysisContext) -> list[int]:
    """Java processes that run (or may run) Minecraft."""
    return [p["pid"] for p in java_processes(ctx.stage_raw("processes"))
            if not p.get("cmdline") or looks_like_minecraft(p.get("cmdline"))]


def _jvm_probe(ctx: AnalysisContext) -> dict | None:
    import base64

    from .jvm_signatures import GAME_PREFIXES, GENERATED_CLASS_MARKERS, JDK_PREFIXES

    pids = game_pids(ctx)
    if not pids:
        return None
    return {
        "kind": "jvm_probe",
        "pids": pids[:8],
        "request": {
            "signatures": [{"id": wid, "pattern": base64.b64encode(p).decode()} for wid, _, p in memory_signature_table()],
            "jdk_prefixes": list(JDK_PREFIXES),
            "generated_markers": list(GENERATED_CLASS_MARKERS),
            "game_prefixes": list(GAME_PREFIXES),
            "check_interfaces": True,
            "find_hook_refs": True,
            "scan_constant_pools": True,
            "inspect_agents": True,
            "max_hits_per_signature": 20,
            "max_classes": 250_000,
            "stack_depth": 24,
            "max_threads": 400,
            "time_budget_ms": 20_000,
        },
        "timeout_ms": 90_000,
    }


#: Clients that ship their own anti-cheat: their heap holds blocklists of cheat
#: names, packages and domains (seen in Lunar: meteorclient, wurstclient,
#: doomsdayclient.com... side by side), so heap strings are no evidence there.
ANTICHEAT_CLIENTS = frozenset({"lunar", "badlion", "feather", "labymod"})


def anticheat_client_pids(ctx: AnalysisContext) -> set[int]:
    """Game processes of clients with a built-in anti-cheat."""
    return {p["pid"] for p in java_processes(ctx.stage_raw("processes"))
            if (lc := launchers.identify(p)) is not None and lc.key in ANTICHEAT_CLIENTS}


def heap_search_skipped(ctx: AnalysisContext) -> list[int]:
    """Processes whose heap is not searched for signatures: an anti-cheat
    client the probe inspected (the probe judges its classes instead)."""
    probed = {p["pid"] for p in (ctx.stage_raw("jvm_probe") or {}).get("processes") or []
              if isinstance(p, dict) and (p.get("report") or {}).get("ok")}
    return sorted(anticheat_client_pids(ctx) & probed)


def _memory(ctx: AnalysisContext) -> dict | None:
    pids = [p["pid"] for p in java_processes(ctx.stage_raw("processes"))]
    if not pids:
        return None
    import base64

    markers = sorted({m for group in sig.INJECTION_API_GROUPS.values() for m in group})
    return {
        "kind": "memory_scan",
        "pids": pids[:16],
        "signatures": [{"id": wid, "pattern": base64.b64encode(p).decode()} for wid, _, p in memory_signature_table()],
        "utf16": True,
        "flip_first_case": False,
        "api_markers": markers,
        "api_region_max_bytes": 4 * 1024 * 1024,
        # 0: no per-region cap; big committed heap regions are read in chunks
        # (they used to be skipped whole, leaving most of a large heap unread)
        "max_region_bytes": 0,
        "max_bytes_per_process": 6 * 1024 * 1024 * 1024,
        "max_hits_per_signature": 50,
        "context_hits_per_signature": 3,
        "context_bytes": 48,
        "chunk_bytes": 4 * 1024 * 1024,
        "threads": 8,
        # The game's heap is searched even when the probe inspected it (the
        # probe only sees constant pools, while obfuscated clients decrypt
        # their strings at runtime), except in anti-cheat clients, whose heap
        # holds blocklists of cheat strings.
        "skip_signature_pids": heap_search_skipped(ctx),
    }


def _mods(ctx: AnalysisContext) -> dict:
    from .modcheck import build_mod_scan_spec

    return build_mod_scan_spec(game_dirs(ctx.stage_raw("processes")))


def _upload_files(ctx: AnalysisContext) -> dict | None:
    from .modcheck.uploads import build_upload_spec

    return build_upload_spec(ctx)


def _user_roots(depth: int) -> list[dict]:
    return [
        {"path": "%USERPROFILE%\\Downloads", "max_depth": depth},
        {"path": "%USERPROFILE%\\Desktop", "max_depth": depth},
        {"path": "%USERPROFILE%\\Documents", "max_depth": depth},
        {"path": "%USERPROFILE%\\OneDrive\\Desktop", "max_depth": depth},
    ]


def _dlls(ctx: AnalysisContext) -> dict:
    import base64

    roots = _user_roots(6) + [
        {"path": "%APPDATA%", "max_depth": 6},
        {"path": "%LOCALAPPDATA%", "max_depth": 5},
        {"path": "%TEMP%", "max_depth": 4},
        {"path": "%PUBLIC%", "max_depth": 4},
        {"path": "%ProgramData%", "max_depth": 3},
        {"path": "%SystemDrive%\\", "max_depth": 2},
    ]
    return {
        "kind": "dll_scan",
        "roots": roots,
        "allow_names": list(sig.DLL_ALLOW_NAMES),
        "allow_prefixes": list(sig.DLL_ALLOW_PREFIXES),
        "allow_path_hints": list(sig.DLL_ALLOW_PATH_HINTS),
        "signatures": [
            {"id": i + 1, "pattern": base64.b64encode(p.encode("latin-1")).decode()}
            for i, (p, _, _) in enumerate(sig.DLL_SIGNATURES)
        ],
        "read_limit": 512 * 1024,
        "max_files_walked": 400_000,
        "max_reported": 3000,
    }


def _bam(ctx: AnalysisContext) -> dict:
    return {"kind": "bam"}


#: Folders the file-type check does not enter: dependency, version-control and
#: build trees with tens of thousands of files, never where a disguised cheat
#: is kept. Each needs its marker (a path the real tree always has), so an
#: empty folder with one of these names can't be used to hide files.
FILE_CHECK_SKIP_DIRS: tuple[tuple[str, str], ...] = (
    (".git", "HEAD"),
    (".svn", "wc.db"),
    (".hg", "store"),
    ("node_modules", "../package.json"),
    (".venv", "pyvenv.cfg"),
    ("venv", "pyvenv.cfg"),
    ("target", "CACHEDIR.TAG"),
    ("steamapps", "common"),
)
#: The agent reads headers in the order of ``expected``: the classic disguises
#: (a program or jar named like a picture, song or document) first, archives
#: next, real executables last (they can only give warnings, and antivirus
#: scans them on open, which is slow), so a time-limited run checks what
#: matters most.
FILE_CHECK_READ_LAST = (".jar", ".zip", ".exe", ".dll")
FILE_CHECK_TIME_BUDGET_MS = 90_000


def _file_check(ctx: AnalysisContext) -> dict:
    expected = [[ext, list(prefixes)] for ext, prefixes in sig.FILE_EXPECTED_MAGIC.items() if prefixes]
    expected.sort(key=lambda e: FILE_CHECK_READ_LAST.index(e[0]) + 1 if e[0] in FILE_CHECK_READ_LAST else 0)
    return {
        "kind": "file_check",
        # .minecraft first: small, and the folder that matters most if a limit is hit.
        "roots": [{"path": "%APPDATA%\\.minecraft", "max_depth": 3}] + _user_roots(5),
        "expected": expected,
        "max_files": 100_000,
        "max_reported": 2000,
        "skip_dirs": [{"name": n, "marker": m} for n, m in FILE_CHECK_SKIP_DIRS],
        "time_budget_ms": FILE_CHECK_TIME_BUDGET_MS,
        "threads": 6,
    }


def _services(ctx: AnalysisContext) -> dict:
    return {"kind": "services", "names": list(sig.FORENSIC_SERVICES)}


def _event_logs(ctx: AnalysisContext) -> dict:
    return {
        "kind": "event_logs",
        "max_per_query": 200,
        "queries": [
            {"channel": "Security", "event_ids": [1102], "provider": None, "max_age_hours": 24 * 30},
            {"channel": "System", "event_ids": [104], "provider": None, "max_age_hours": 24 * 30},
            {"channel": "System", "event_ids": [7036, 7040], "provider": "Service Control Manager", "max_age_hours": 72},
            {"channel": "System", "event_ids": [6005, 6006], "provider": None, "max_age_hours": 72},
            {"channel": "System", "event_ids": [1], "provider": "Microsoft-Windows-Kernel-General", "max_age_hours": 72},
            {"channel": "Microsoft-Windows-Windows Defender/Operational", "event_ids": [1116, 1117], "provider": None, "max_age_hours": 24 * 14},
            # configuration changes, among them exclusions added or removed;
            # a query of its own so frequent settings changes do not crowd out detections
            {"channel": "Microsoft-Windows-Windows Defender/Operational", "event_ids": [5007], "provider": None, "max_age_hours": 24 * 7},
        ],
    }


PREFETCH_REFERENCE_HINTS = [".jar", ".dll", ".exe", ".png", ".mp3", ".txt", ".bat", ".osz", "\\users\\"]


def _prefetch(ctx: AnalysisContext) -> dict:
    return {
        "kind": "prefetch",
        "max_files": 1024,
        "parse": True,
        "reference_hints": PREFETCH_REFERENCE_HINTS,
        "max_references": 300,
    }


def _recycle(ctx: AnalysisContext) -> dict:
    return {"kind": "recycle_bin", "max_entries": 3000}


def _user_assist(ctx: AnalysisContext) -> dict:
    return {"kind": "user_assist"}


USN_EXTENSIONS = [
    ".jar", ".exe", ".dll", ".pf", ".zip", ".rar", ".7z", ".bat", ".cmd", ".ps1", ".vbs",
    ".celka", ".wex", ".akr", ".crdownload",
]


def _usn(ctx: AnalysisContext) -> dict:
    volumes = ["C:"]
    system = ctx.stage_raw("system_info") or {}
    for v in system.get("volumes") or []:
        drive = (v.get("drive") or "").upper()
        if v.get("drive_type") == "fixed" and v.get("file_system", "").upper() == "NTFS" and drive and drive not in volumes:
            volumes.append(drive)
    return {
        "kind": "usn_journal",
        "volumes": volumes[:6],
        "extensions": USN_EXTENSIONS,
        "name_hints": sorted(sig.EXEC_STRONG_TOKENS),
        "max_age_hours": 24 * 7,
        "max_records": 20_000,
        "max_read_bytes": 384 * 1024 * 1024,
    }


REGISTRY_KEYS = [
    "HKU\\<SID>_Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
    "HKU\\<SID>\\Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store",
    "HKU\\<SID>\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\OpenSavePidlMRU\\dll",
    "HKU\\<SID>\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\OpenSavePidlMRU\\jar",
    "HKU\\<SID>\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\OpenSavePidlMRU\\exe",
    "HKU\\<SID>\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs\\.dll",
    "HKU\\<SID>\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs\\.jar",
    "HKU\\<SID>\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs\\.rar",
    "HKU\\<SID>\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU",
    "HKU\\<SID>\\Software\\WinRAR\\ArcHistory",
    "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions",
    "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters",
]


def _registry(ctx: AnalysisContext) -> dict:
    return {
        "kind": "registry_read",
        "keys": REGISTRY_KEYS,
        "max_depth": 1,
        "max_keys": 200,
        "max_values_per_key": 600,
        "max_value_bytes": 2048,
    }


def read_file_patterns(ctx: AnalysisContext) -> list[tuple[str, int]]:
    """``(pattern, newest N)`` in priority order: the agent stops at the file
    budget, so logs of the running game and the default launchers come
    first, crash reports (often many and old) last."""
    patterns: list[tuple[str, int]] = [
        ("%SystemRoot%\\System32\\drivers\\etc\\hosts", 0),
        ("%SystemRoot%\\appcompat\\pca\\PcaAppLaunchDic.txt", 0),
        ("%SystemRoot%\\appcompat\\pca\\PcaGeneralDb0.txt", 0),
        ("%SystemRoot%\\appcompat\\pca\\PcaGeneralDb1.txt", 0),
    ]
    dirs = all_game_dirs(ctx)
    patterns += [(f"{g}\\logs\\latest.log", 0) for g in dirs]
    patterns += list(launchers.GAME_LOG_PATTERNS)
    patterns += [(f"{g}\\{name}", 0) for g in dirs for name in launchers.GAME_DIR_PROFILE_FILES]
    patterns += list(launchers.CONFIG_PATTERNS)
    patterns += [(f"{g}\\versions\\*\\*.json", 0) for g in dirs]
    patterns += [(f"{g}\\crash-reports\\*.txt", 5) for g in dirs]
    patterns += list(launchers.CRASH_REPORT_PATTERNS)
    seen: set[str] = set()
    return [(p, n) for p, n in patterns if not (p.lower() in seen or seen.add(p.lower()))]


def _read_files(ctx: AnalysisContext) -> dict:
    patterns = read_file_patterns(ctx)
    return {
        "kind": "read_files",
        "patterns": [p for p, _ in patterns],
        "newest_per_pattern": [n for _, n in patterns],
        "max_files": 240,
        "max_bytes_per_file": 1024 * 1024,
        "max_total_bytes": 40 * 1024 * 1024,
    }


def _working_dirs(ctx: AnalysisContext) -> list[str]:
    from .analysis.common import Volumes
    from .analysis.prefetch import java_references

    out: list[str] = []
    for p in (ctx.stage_raw("jvm_probe") or {}).get("processes") or []:
        props = dict(tuple(x) for x in ((p or {}).get("report") or {}).get("properties") or [] if isinstance(x, list | tuple) and len(x) == 2)
        d = (props.get("user.dir") or "").rstrip("\\/")
        if re.match(r"^[A-Za-z]:\\", d):
            out.append(d)
    for ref in java_references(ctx.stage_raw("prefetch"), Volumes(ctx)):
        if ref.lower().endswith(".jar"):
            out.append(ref.rsplit("\\", 1)[0])
    return list(dict.fromkeys(out))[:50]


def _stat_paths(ctx: AnalysisContext) -> dict | None:
    from .analysis.traces import paths_to_stat

    paths: list[str] = []
    for g in all_game_dirs(ctx):
        paths.append(f"{g}\\baritone")
        for marker in sig.GAME_LIBRARY_MARKERS:
            paths.append(f"{g}\\{marker.replace('/', chr(92))}")
        for folder in sig.CLIENT_FOLDERS:
            paths.append(f"{g}\\{folder}")
    # client folders also sit in the working directory: the game's (user.dir,
    # from the probe) or the folder of a jar Java started
    for d in _working_dirs(ctx):
        for folder in sig.CLIENT_FOLDERS:
            paths.append(f"{d}\\{folder}")
    paths += paths_to_stat(ctx)
    seen: set[str] = set()
    unique = [p for p in paths if not (p.lower() in seen or seen.add(p.lower()))]
    return {"kind": "stat_paths", "paths": unique[:2000], "hash_max_bytes": 0}


def skipped_report(kind: str, error: str | None = None):
    """Report stored for a step that was not sent to the agent."""
    from .analysis import STAGE_TITLES
    from .report import StageReport

    rep = StageReport(kind, STAGE_TITLES.get(kind, kind))
    if error:
        rep.error = f"This check could not be prepared on the server: {error}"
    elif kind == "jvm_probe":
        rep.add("info", "Game not inspected from inside", "No Minecraft process was running.", "no_game")
    elif kind == "memory_scan":
        rep.add("warning", "Minecraft was not running during the check",
                "No java/javaw process was found, so game memory could not be inspected. "
                "Ask the player to keep the game open during the check.", "no_game")
    else:
        rep.add("info", "Check skipped", "Nothing to inspect for this step.", "skipped")
    return rep


PLAN: tuple[Step, ...] = (
    Step("vm_check", "Checking for virtual machines", _vm_check),
    Step("system_info", "Collecting system information", _system),
    Step("processes", "Listing processes", _processes),
    Step("jvm_probe", "Inspecting the game from inside", _jvm_probe),
    Step("memory_scan", "Scanning Minecraft memory", _memory),
    Step("mod_scan", "Checking mods", _mods),
    Step("prefetch", "Reading prefetch", _prefetch),
    Step("usn_journal", "Reading file system journal", _usn),
    Step("bam", "Reading execution history", _bam),
    Step("recycle_bin", "Reading recycle bin", _recycle),
    Step("services", "Checking services", _services),
    Step("event_logs", "Reading event logs", _event_logs),
    Step("registry_read", "Reading registry traces", _registry),
    Step("user_assist", "Reading program usage history", _user_assist),
    Step("read_files", "Checking game and system files", _read_files),
    Step("dll_scan", "Scanning DLL files", _dlls),
    Step("file_check", "Checking file types", _file_check),
    Step("stat_paths", "Verifying traced files", _stat_paths),
    # Last: uploads only after every forensic step, and late enough that the
    # mod_scan analysis (Modrinth lookups) normally finished.
    Step("upload_files", "Sending unknown mods for analysis", _upload_files, repeat=True),
)

PLAN_KINDS = tuple(s.kind for s in PLAN)
