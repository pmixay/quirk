"""The general facts of a check, shown at the top of its page ("Overview"):
the games that ran, the PC, and when the Recycle Bin last changed. Built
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


def overview(db: Database, pin_id: int) -> dict[str, Any]:
    return {
        "games": games(_raw(db, pin_id, "processes")),
        "system": system(_raw(db, pin_id, "system_info")),
        "recycle_bin": recycle_bin(_raw(db, pin_id, "recycle_bin")),
    }
