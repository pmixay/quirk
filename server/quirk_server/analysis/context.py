"""What an analyzer gets besides the raw task result."""

from __future__ import annotations

import json
import zlib
from dataclasses import dataclass, field
from typing import Any

import httpx

from ..config import Settings
from ..db import Database


def unpack_raw(blob: bytes | None) -> dict[str, Any] | None:
    """Raw results are stored as zlib-compressed JSON."""
    if not blob:
        return None
    return json.loads(zlib.decompress(blob))


def pack_raw(data: dict[str, Any]) -> bytes:
    return zlib.compress(json.dumps(data, separators=(",", ":")).encode(), 6)


@dataclass(slots=True)
class AnalysisContext:
    db: Database
    settings: Settings
    pin_id: int
    #: Shared HTTP client for outbound lookups (Modrinth); ``None`` = offline.
    http: httpx.Client | None = None
    _cache: dict[str, dict[str, Any] | None] = field(default_factory=dict)

    def stage_raw(self, kind: str) -> dict[str, Any] | None:
        """Raw result of another task of the same scan (e.g. ``processes``)."""
        if kind not in self._cache:
            row = self.db.query_one("SELECT raw FROM results WHERE pin_id = ? AND kind = ?", (self.pin_id, kind))
            self._cache[kind] = unpack_raw(row["raw"]) if row else None
        return self._cache[kind]
