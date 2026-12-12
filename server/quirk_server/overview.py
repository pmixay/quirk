"""The general facts of a check, shown at the top of its page ("Overview"):
the games that ran, the server the game is on, the PC, and when the Recycle
Bin last changed. Built
from the raw results; a part is ``None`` while its stage has not arrived."""

from __future__ import annotations

import re
from typing import Any

from . import launchers
from .analysis.context import unpack_raw
from .db import Database
from .plan import _arg_value, java_processes, looks_like_minecraft

#: A Minecraft release (``1.8.9``, ``1.21.1``) inside a launcher profile name
#: such as ``fabric-loader-0.16.9-1.21.1`` or ``1.20.1-forge-47.2.0``.
_MC_VERSION = re.compile(r"(?<![\d.])1\.\d{1,2}(?:\.\d{1,2})?(?![\d.])")


def _raw(db: Database, pin_id: int, kind: str) -> dict | None:
    row = db.query_one("SELECT raw FROM results WHERE pin_id = ? AND kind = ?", (pin_id, kind))
    try:
        raw = unpack_raw(row["raw"]) if row else None
    except Exception:  # noqa: BLE001 - a broken result just leaves the part empty
        return None
    return raw if isinstance(raw, dict) else None


def games(processes: dict | None) -> list[dict[str, Any]] | None:
    """Running Minecraft instances: version, launcher, start time. ``[]``
    when none runs; a JVM whose command line could not be read counts as a
    possible game, with no version."""
    if processes is None:
        return None
    out = []
    for p in java_processes(processes):
        cmd = p.get("cmdline") or ""
        if cmd and not looks_like_minecraft(cmd):
            continue
        profile = (_arg_value(cmd, "--version") or "") if cmd else ""
        found = _MC_VERSION.findall(profile)
        version = found[-1] if found else profile
        launcher = launchers.identify(p) if cmd else None
        out.append({
            "pid": p.get("pid"),
            "version": version or None,
            # the launcher's profile name when it says more than the version
            "profile": profile if profile and profile != version else None,
            "client": launcher.name if launcher else None,
            "started_at": p.get("start_time_unix"),
        })
    return out


def system(raw: dict | None) -> dict[str, Any] | None:
    if raw is None:
        return None
    os_name = " ".join(x for x in (raw.get("os_product"), raw.get("os_display_version")) if x)
    boot = raw.get("boot_time_unix")
    if not boot and raw.get("uptime_secs") and raw.get("local_time_unix"):
        boot = int(raw["local_time_unix"]) - int(raw["uptime_secs"])
    return {
        "os": f"{os_name} (build {raw['os_build']})" if os_name and raw.get("os_build") else os_name or None,
        "cpu": raw.get("cpu") or None,
        "ram_gb": int(raw.get("ram_mb") or 0) // 1024 or None,
        "boot_at": boot or None,
    }


def recycle_bin(raw: dict | None) -> dict[str, Any] | None:
    if raw is None:
        return None
    changes = [int(m) for _, m in raw.get("bins") or [] if m]
    deleted = [int(e["deleted_unix"]) for e in raw.get("entries") or [] if isinstance(e, dict) and e.get("deleted_unix")]
    return {
        "changed_at": max(changes) if changes else None,
        "items": len(raw.get("entries") or []),
        "last_deleted_at": max(deleted) if deleted else None,
    }


#: ``Connecting to mc.example.net, 25565`` (vanilla, every version since 1.7).
_CONNECT = re.compile(r"Connecting to ([^\s,]+), ?(\d{1,5})")
#: Leaving a server (logged since 1.20.2; older versions log nothing, so their
#: last server may already be left) or a singleplayer world.
_DISCONNECT = re.compile(r"Client disconnected with reason|Stopping singleplayer server|Stopping server\b")
_SINGLEPLAYER = re.compile(r"Starting integrated minecraft server")
_LINE_TIME = re.compile(r"(\d{2}:\d{2}:\d{2})")
#: A game log written before the game started is from an earlier session.
_LOG_SLACK = 120


def _address(host: str, port: int | None) -> str:
    return host if port in (None, 25565) else f"{host}:{port}"


def server(processes: dict | None, read_files: dict | None) -> dict[str, Any] | None:
    """The server the running game is on, from its log, else the one it was
    launched straight into. ``None`` while unknown (no game running, or the
    stages have not arrived)."""
    running = games(processes)
    if not running:
        return None
    from .analysis.files import _text

    starts = [g["started_at"] for g in running if g.get("started_at")]
    since = min(starts) - _LOG_SLACK if starts and len(starts) == len(running) else None
    logs = []
    for f in (read_files or {}).get("files") or []:
        path = (f.get("path") or "") if isinstance(f, dict) else ""
        low = path.lower()
        if not low.endswith(".log") or "\\crash-reports\\" in low or not f.get("modified_unix"):
            continue
        if since is None or f["modified_unix"] >= since:
            logs.append(f)
    for f in sorted(logs, key=lambda f: f["modified_unix"], reverse=True):
        state = None
        for line in _text(f).splitlines():
            if m := _CONNECT.search(line):
                port = int(m.group(2))
                state = {"state": "connected", "address": _address(m.group(1), port), "line": line}
            elif _SINGLEPLAYER.search(line):
                state = {"state": "singleplayer", "address": None, "line": line}
            elif state and _DISCONNECT.search(line):
                state = {**state, "state": "disconnected", "left": line}
        if state:
            t = _LINE_TIME.search(state.pop("line"))
            left = _LINE_TIME.search(state.pop("left", ""))
            out = {**state, "time": t.group(1) if t else None, "source": f["path"]}
            if out["state"] == "disconnected":
                out["left_at"] = left.group(1) if left else None
            return out
    if read_files is not None and logs:
        out = {"state": "none", "address": None, "time": None, "source": logs[0]["path"]}
    else:
        out = None
    # launched straight into a server (--quickPlayMultiplayer, or --server on old versions)
    for p in java_processes(processes):
        cmd = p.get("cmdline") or ""
        quick = _arg_value(cmd, "--quickPlayMultiplayer")
        host = quick or _arg_value(cmd, "--server")
        if host and looks_like_minecraft(cmd):
            port = _arg_value(cmd, "--port")
            if not quick and port and port.isdigit():
                host = _address(host, int(port))
            return {"state": "launched", "address": host, "time": None, "source": None}
    return out


def overview(db: Database, pin_id: int) -> dict[str, Any]:
    processes = _raw(db, pin_id, "processes")
    return {
        "games": games(processes),
        "server": server(processes, _raw(db, pin_id, "read_files")),
        "system": system(_raw(db, pin_id, "system_info")),
        "recycle_bin": recycle_bin(_raw(db, pin_id, "recycle_bin")),
    }
