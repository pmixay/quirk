"""Fluddy.Hashes database: MD5 of whole ``.jar`` files, ``normal`` or ``hack``.

Source: https://github.com/IvanAcoola/Fluddy.Hashes (MIT, see
``data/FLUDDY_LICENSE.txt``). About 199k ``normal`` and 225 ``hack`` hashes.

``normal`` means "verified as not a hack client" — it includes utilities that
many servers ban (Freecam, Inventory Profiles Next, Xaero's Minimap, ...), so
policy rules still apply to such jars (see :mod:`.checker`).

Memory: the ``normal`` digests are kept as one sorted ``bytes`` blob of 16-byte
MD5 digests (~3.2 MB) searched by bisection, instead of a ``set`` of ~200k
Python objects (~20 MB). Loaded lazily, once per process.
"""

from __future__ import annotations

import csv
import gzip
import threading
from collections.abc import Iterable
from pathlib import Path

DATA_FILE = Path(__file__).with_name("data") / "fluddy_hashes.csv.gz"

NORMAL = "normal"
HACK = "hack"

_DIGEST = 16


def _digest(md5_hex: str | None) -> bytes | None:
    if not md5_hex or len(md5_hex) != 32:
        return None
    try:
        return bytes.fromhex(md5_hex)
    except ValueError:
        return None


class HashDB:
    """Read-only MD5 lookup. Thread-safe after construction."""

    __slots__ = ("_normal", "_count", "_hack", "source")

    def __init__(self, normal: Iterable[bytes], hack: Iterable[bytes], source: str = "") -> None:
        hack_set = frozenset(hack)
        # A digest listed as both is treated as a hack (none exist in the
        # shipped data; a test checks that).
        digests = sorted(d for d in normal if len(d) == _DIGEST and d not in hack_set)
        buf = bytearray()
        prev = b""
        for d in digests:
            if d != prev:
                buf += d
                prev = d
        del digests
        self._normal = bytes(buf)
        self._count = len(buf) // _DIGEST
        self._hack = hack_set
        self.source = source

    # -- construction -------------------------------------------------------

    @classmethod
    def from_rows(cls, rows: Iterable[tuple[str, str]], source: str = "") -> HashDB:
        """``rows`` of ``(md5_hex, type)``; unknown types and bad hashes are skipped."""
        normal: list[bytes] = []
        hack: list[bytes] = []
        for md5_hex, kind in rows:
            d = _digest((md5_hex or "").strip().lower())
            if d is None:
                continue
            kind = (kind or "").strip().lower()
            if kind == NORMAL:
                normal.append(d)
            elif kind == HACK:
                hack.append(d)
        return cls(normal, hack, source)

    @classmethod
    def load(cls, path: Path | str = DATA_FILE) -> HashDB:
        """Loads the ``id,hash,type`` CSV (optionally gzip-compressed)."""
        path = Path(path)
        with path.open("rb") as fh:
            gz = fh.read(2) == b"\x1f\x8b"
        opener = gzip.open if gz else open
        with opener(path, "rt", encoding="utf-8", errors="replace", newline="") as fh:  # streamed: low peak memory
            rows = ((row[1], row[2]) for row in csv.reader(fh) if len(row) >= 3)
            return cls.from_rows(rows, source=path.name)

    # -- lookup ---------------------------------------------------------------

    def lookup(self, md5_hex: str | None) -> str | None:
        """``"normal"``, ``"hack"`` or ``None`` (unknown / no hash)."""
        d = _digest(md5_hex.lower() if md5_hex else None)
        if d is None:
            return None
        if d in self._hack:
            return HACK
        lo, hi = 0, self._count
        blob = self._normal
        while lo < hi:
            mid = (lo + hi) >> 1
            off = mid * _DIGEST
            v = blob[off : off + _DIGEST]
            if v < d:
                lo = mid + 1
            elif v > d:
                hi = mid
            else:
                return NORMAL
        return None

    @property
    def normal_count(self) -> int:
        return self._count

    @property
    def hack_count(self) -> int:
        return len(self._hack)

    def __len__(self) -> int:
        return self._count + len(self._hack)


_lock = threading.Lock()
_instance: HashDB | None = None


def get_hash_db() -> HashDB:
    """The shipped Fluddy database, loaded on first use (once per process)."""
    global _instance
    if _instance is None:
        with _lock:
            if _instance is None:
                _instance = HashDB.load(DATA_FILE)
    return _instance
