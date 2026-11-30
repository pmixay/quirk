"""The scanner's own traces, removed from every stage before analysis.

Running the scanner leaves traces of its own: its process, its executable in
Downloads (BAM, prefetch, UserAssist, MuiCache, the USN journal...), the JVM
probe library and its folder under ProgramData, and its log. None of that is
evidence about the player, so it is stripped from the raw data of every stage
(and from what one stage reads of another) before any analyzer runs.

Only traces that can be tied to this server count as the scanner:

* the running agent's exact executable path (its PID from the handshake);
* ``quirk-<PIN>.exe`` (also ``quirk-<PIN> (1).exe``) and its prefetch file
  ``QUIRK-<PIN>.EXE-XXXXXXXX.pf`` when this server issued that PIN;
* the probe library names and folders the agent reported in ``jvm_probe``;
* the agent log ``quirk-agent.log``;
* a plain ``quirk.exe`` (a renamed download) only where the trace carries a
  size and it is exactly the size of a scanner build this server served.

A cheat that renames itself to ``quirk-ABCDEF.exe`` with a PIN this server
never issued stays visible.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..db import Database

_EXE = re.compile(r"^quirk-([0-9a-z]{6})(?: ?\(\d+\))?\.exe$")
_PLAIN_EXE = re.compile(r"^quirk(?: ?\(\d+\))?\.exe$")
_PF = re.compile(r"^quirk-([0-9a-z]{6})\.exe-[0-9a-f]{8}\.pf$")
#: Suffixes MuiCache appends to executable paths in value names.
_VALUE_SUFFIXES = (".friendlyappname", ".applicationcompany")
#: Fields that name a file or process in list items of the raw results.
IDENTITY_KEYS = ("path", "name", "file_name", "exe_name", "original_path", "image_path", "module", "full_path")
LOG_NAME = "quirk-agent.log"


def _norm(value: str) -> str:
    return value.strip().strip('"').replace("/", "\\").lower()


def _base(value: str) -> str:
    base = value.rsplit("\\", 1)[-1]
    for suffix in _VALUE_SUFFIXES:
        if base.endswith(suffix):
            base = base[: -len(suffix)]
    return base


class SelfIdentity:
    def __init__(self, db: Database, pin_id: int, processes: dict | None, probe: dict | None, system: dict | None = None) -> None:
        self._db = db
        self._pins: dict[str, bool] = {}
        self.paths: set[str] = set()
        self.names: set[str] = {LOG_NAME}
        self.dirs: set[str] = set()
        #: sizes of every scanner build this server handed out
        self.sizes: set[int] = {r["exe_size"] for r in db.query("SELECT DISTINCT exe_size FROM downloads")}
        row = db.query_one("SELECT agent_pid FROM sessions WHERE pin_id = ? AND agent_pid IS NOT NULL ORDER BY rowid DESC LIMIT 1", (pin_id,))
        pid = row["agent_pid"] if row else None
        for p in (processes or {}).get("processes") or []:
            if isinstance(p, dict) and pid and p.get("pid") == pid and p.get("path"):
                path = _norm(p["path"])
                self.paths.add(path)
                self.names.add(_base(path))
        agent_path = (system or {}).get("agent_path")
        if isinstance(agent_path, str) and agent_path:
            self.paths.add(_norm(agent_path))
            self.names.add(_base(_norm(agent_path)))
        for p in (probe or {}).get("processes") or []:
            name = _norm((p or {}).get("module_name") or "") if isinstance(p, dict) else ""
            if name.startswith("qp") and name.endswith(".dll"):
                self.names.add(name)
                self.dirs.add(f"quirk-{name[2:-4]}")

    def _issued(self, pin: str) -> bool:
        if pin not in self._pins:
            self._pins[pin] = self._db.scalar("SELECT 1 FROM pins WHERE pin = ?", (pin.upper(),)) is not None
        return self._pins[pin]

    def is_self(self, value: Any) -> bool:
        if not isinstance(value, str) or not value:
            return False
        v = _norm(value)
        if v in self.paths:
            return True
        base = _base(v)
        if base in self.names or base in self.dirs:
            return True
        if self.dirs and any(f"\\{d}\\" in v for d in self.dirs):
            return True
        m = _EXE.match(base) or _PF.match(base)
        return bool(m) and self._issued(m.group(1))

    def is_self_item(self, item: dict) -> bool:
        if any(self.is_self(item.get(k)) for k in IDENTITY_KEYS):
            return True
        size = item.get("size")
        if not isinstance(size, int) or size not in self.sizes:
            return False
        return any(isinstance(item.get(k), str) and _PLAIN_EXE.match(_base(_norm(item[k]))) for k in IDENTITY_KEYS)

    def strip(self, obj: Any) -> Any:
        """A copy of ``obj`` without list items that name the scanner."""
        if isinstance(obj, dict):
            return {k: self.strip(v) for k, v in obj.items()}
        if isinstance(obj, list):
            out = []
            for item in obj:
                if isinstance(item, str) and self.is_self(item):
                    continue
                if isinstance(item, dict) and self.is_self_item(item):
                    continue
                out.append(self.strip(item))
            return out
        return obj
