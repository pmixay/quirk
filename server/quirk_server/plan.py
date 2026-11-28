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

from . import signatures as sig
from .analysis.context import AnalysisContext


@dataclass(slots=True, frozen=True)
class Step:
    kind: str
    label: str
    build: Callable[[AnalysisContext], dict[str, Any] | None]


# ---------------------------------------------------------------------------
# Helpers shared with analyzers
# ---------------------------------------------------------------------------


def java_processes(processes: dict | None) -> list[dict]:
    if not processes:
        return []
    return [p for p in processes.get("processes", []) if (p.get("name") or "").lower() in sig.JAVA_IMAGE_NAMES]


def looks_like_minecraft(cmdline: str | None) -> bool:
    low = (cmdline or "").lower()
    return any(m in low for m in sig.MINECRAFT_CMDLINE_MARKERS)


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
    dirs = ["%APPDATA%\\.minecraft", "%APPDATA%\\.tlauncher\\legacy\\Minecraft\\game"]
    for d in game_dirs(ctx.stage_raw("processes")):
        if d.lower() not in {x.lower() for x in dirs}:
            dirs.append(d)
    return dirs


# ---------------------------------------------------------------------------
# Spec builders
# ---------------------------------------------------------------------------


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
        "max_region_bytes": 256 * 1024 * 1024,
        "max_bytes_per_process": 6 * 1024 * 1024 * 1024,
        "max_hits_per_signature": 50,
        "context_hits_per_signature": 3,
        "context_bytes": 48,
        "chunk_bytes": 4 * 1024 * 1024,
        "threads": 8,
    }


def _mods(ctx: AnalysisContext) -> dict:
    from .modcheck import build_mod_scan_spec

    return build_mod_scan_spec(game_dirs(ctx.stage_raw("processes")))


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


def _read_files(ctx: AnalysisContext) -> dict:
    patterns = [
        "%SystemRoot%\\System32\\drivers\\etc\\hosts",
        "%SystemRoot%\\appcompat\\pca\\PcaAppLaunchDic.txt",
        "%SystemRoot%\\appcompat\\pca\\PcaGeneralDb0.txt",
        "%SystemRoot%\\appcompat\\pca\\PcaGeneralDb1.txt",
    ]
    for g in all_game_dirs(ctx):
        patterns += [
            f"{g}\\logs\\latest.log",
            f"{g}\\launcher_profiles.json",
            f"{g}\\TlauncherProfiles.json",
            f"{g}\\tlauncher-2.0.properties",
            f"{g}\\versions\\*\\*.json",
            f"{g}\\crash-reports\\*.txt",
        ]
    return {
        "kind": "read_files",
        "patterns": patterns,
        "max_files": 160,
        "max_bytes_per_file": 1024 * 1024,
        "max_total_bytes": 32 * 1024 * 1024,
    }


def _stat_paths(ctx: AnalysisContext) -> dict | None:
    from .analysis.traces import paths_to_stat

    paths: list[str] = []
    for g in all_game_dirs(ctx):
        paths.append(f"{g}\\baritone")
        for marker in sig.GAME_LIBRARY_MARKERS:
            paths.append(f"{g}\\{marker.replace('/', chr(92))}")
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
    elif kind == "memory_scan":
        rep.add("warning", "Minecraft was not running during the check",
                "No java/javaw process was found, so game memory could not be inspected. "
                "Ask the player to keep the game open during the check.", "no_game")
    else:
        rep.add("info", "Check skipped", "Nothing to inspect for this step.", "skipped")
    return rep


PLAN: tuple[Step, ...] = (
    Step("system_info", "Collecting system information", _system),
    Step("processes", "Listing processes", _processes),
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
)

PLAN_KINDS = tuple(s.kind for s in PLAN)
