"""Helpers shared by analyzers: timestamps, paths, scan time anchors."""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime

from .context import AnalysisContext

FILETIME_UNIX_DIFF = 11_644_473_600
DAY = 86_400


def filetime_to_unix(ft: int | None) -> int | None:
    if not ft or ft <= 0:
        return None
    ts = ft // 10_000_000 - FILETIME_UNIX_DIFF
    return ts if 0 < ts < 4_102_444_800 else None


def fmt_ts(ts: int | float | None) -> str:
    if not ts:
        return ""
    try:
        return datetime.fromtimestamp(int(ts), UTC).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return ""


def ago(ts: int | None, ref: int | None = None) -> str:
    if not ts:
        return ""
    delta = (ref or int(time.time())) - ts
    sign = "" if delta >= 0 else "in "
    delta = abs(delta)
    if delta < 120:
        return f"{sign}{delta}s" + (" ago" if not sign else "")
    if delta < 7200:
        return f"{sign}{delta // 60}m" + (" ago" if not sign else "")
    if delta < 2 * DAY:
        return f"{sign}{delta // 3600}h" + (" ago" if not sign else "")
    return f"{sign}{delta // DAY}d" + (" ago" if not sign else "")


#: How recency findings name the window (titles).
RECENT = "shortly before or during the check"
#: Cheat traces older than this many days before the PIN was created are
#: "inactive threats": listed with the detects, marked, scored like a warning.
ACTIVE_DAYS = 7


class Anchors:
    """Time anchors of the current check.

    ``t0`` is when the moderator created the PIN (the player was called).
    ``since`` starts the recency window ``recent_window_minutes`` earlier:
    deleting, cleaning or running something from ``since`` onwards happened
    *around the check* (players often clean up right before they are called)
    and is judged as harshly as during the check itself.
    """

    def __init__(self, ctx: AnalysisContext) -> None:
        row = ctx.db.query_one("SELECT created_at, activated_at FROM pins WHERE id = ?", (ctx.pin_id,))
        self.t0: int = row["created_at"] if row else int(time.time())
        self.window_minutes: int = max(0, int(ctx.settings.recent_window_minutes))
        self.since: int = self.t0 - self.window_minutes * 60
        self.active_from: int = self.t0 - ACTIVE_DAYS * DAY
        self.activated: int | None = row["activated_at"] if row else None
        system = ctx.stage_raw("system_info") or {}
        self.boot: int | None = system.get("boot_time_unix")
        if not self.boot and system.get("uptime_secs") and system.get("local_time_unix"):
            self.boot = int(system["local_time_unix"]) - int(system["uptime_secs"])
        self.install: int | None = system.get("install_date_unix")
        self.java_start: int | None = None
        procs = ctx.stage_raw("processes") or {}
        starts = [
            p.get("start_time_unix")
            for p in procs.get("processes", [])
            if (p.get("name") or "").lower() in ("java.exe", "javaw.exe") and p.get("start_time_unix")
        ]
        if starts:
            self.java_start = min(starts)


    def inactive(self, ts: int | float | None) -> bool:
        """A named-cheat trace that is not active: time unknown, or more than
        ACTIVE_DAYS before the PIN."""
        return not ts or ts < self.active_from

    def stale(self, ts: int | float | None) -> bool:
        """Known to be more than ACTIVE_DAYS before the PIN (generic evidence
        with an unknown time stays active)."""
        return bool(ts) and ts < self.active_from


class Volumes:
    """Maps ``\\Device\\HarddiskVolumeN`` and prefetch ``\\VOLUME{...-SERIAL}``
    prefixes to drive letters using the agent's volume list."""

    _VOL_GUID = re.compile(r"^\\volume\{[0-9a-f]+-([0-9a-f]{8})\}", re.IGNORECASE)
    _DEVICE = re.compile(r"^\\device\\harddiskvolume\d+", re.IGNORECASE)

    def __init__(self, ctx: AnalysisContext) -> None:
        self.by_serial: dict[str, str] = {}
        self.by_device: dict[str, str] = {}
        for v in (ctx.stage_raw("system_info") or {}).get("volumes") or []:
            drive = v.get("drive") or ""
            if v.get("serial"):
                self.by_serial[f"{int(v['serial']):08x}"] = drive
            if v.get("device"):
                self.by_device[v["device"].lower()] = drive

    def normalize(self, path: str) -> str:
        m = self._VOL_GUID.match(path)
        if m:
            drive = self.by_serial.get(m.group(1).lower())
            if drive:
                return drive + path[m.end():]
        m = self._DEVICE.match(path)
        if m:
            drive = self.by_device.get(m.group(0).lower())
            if drive:
                return drive + path[m.end():]
        return path


_USER_DIR_HINTS = ("\\downloads\\", "\\desktop\\", "\\documents\\", "\\appdata\\local\\temp\\", "\\temp\\", "\\pictures\\", "\\videos\\", "\\music\\")


def in_user_dir(path: str) -> bool:
    low = path.lower()
    return "\\users\\" in low and any(h in low for h in _USER_DIR_HINTS)


def in_windows_dir(path: str) -> bool:
    low = path.lower()
    return bool(re.match(r"^([a-z]:)?\\windows\\", low)) or low.startswith("\\systemroot\\")


_SYSTEM_PREFIXES = re.compile(r"^([a-z]:)?\\(windows|program files|program files \(x86\)|programdata|\$windows\.~bt|\$windows\.~ws|windows\.old|system volume information|steamlibrary|recovery)\\")
_GAME_HINTS = ("\\.minecraft", "\\mods\\", "\\versions\\", "\\instances\\", "\\profiles\\", "\\.tlauncher", "\\.lunarclient",
               "\\.feather", "minecraft", "\\badlion", "\\labymod")
_USER_SAVED = ("\\desktop\\", "\\downloads\\", "\\documents\\", "\\pictures\\", "\\videos\\", "\\music\\", "\\onedrive\\")


def relevant_deletion(path: str) -> bool:
    """Whether deleting an executable/archive at ``path`` is something the
    player did, as opposed to an updater or installer cleaning up after
    itself. Counts: user folders (Desktop, Downloads, Documents, ...),
    game and launcher folders, the Recycle Bin (emptying it), the user
    profile root and other drives. Not: Windows, Program Files, ProgramData,
    temp folders and AppData (browsers, Discord and installers delete old
    executables there all the time); cheat-named files are judged separately
    wherever they are."""
    low = path.lower().replace("/", "\\")
    if "\\" not in low:
        # folder unknown (deleted with it): reported separately, as a warning
        return False
    if "\\$recycle.bin\\" in low:
        return True
    if any(h in low for h in _GAME_HINTS):
        return True
    if _SYSTEM_PREFIXES.match(low) or "\\temp\\" in low or "\\tmp\\" in low:
        return False
    m = re.match(r"^([a-z]:)?\\users\\[^\\]+\\(.*)$", low)
    if m:
        rest = m.group(2)
        if rest.startswith("appdata\\"):
            return False
        return "\\" not in rest or any(h in "\\" + rest for h in _USER_SAVED)
    # another drive or a root folder (D:\\cheats\\x.exe)
    return bool(re.match(r"^[a-z]:\\", low)) and not low.startswith("c:\\users\\")


def mods_dir(path: str) -> bool:
    low = path.lower().replace("/", "\\")
    return "\\mods\\" in low or low.endswith("\\mods")
