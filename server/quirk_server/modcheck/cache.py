"""Server-side cache of mod analysis results, shared by all scans.

The same jar (same bytes) on another player's PC is not looked up on
Modrinth again and its rules are not re-evaluated. The cache is keyed by
content hash (SHA-512, else MD5/SHA-1) and stores **only content-derived
results**:

* the hash-DB verdict (informational; the in-memory DB is always consulted),
* the Modrinth result: ``found`` is kept, ``not_found`` expires after
  :data:`NEGATIVE_TTL` (mods get published later), errors are never stored,
* the rule results computed from the jar's reported contents (metadata,
  zip entry samples, nested jars), tagged with the ruleset version and a
  fingerprint of the inputs. They are reused only when both match, so a rules
  change invalidates them and an agent reporting different contents for the
  same hash (bug or tampering) cannot poison other scans' results; such
  mismatches are counted in ``fp_conflicts``.

File-name / path heuristics are never cached: they run on every scan.

Bookkeeping: ``first_seen`` / ``last_seen`` / ``seen_count`` (number of
distinct scans, backed by ``modcheck_sightings``).

Moderator overrides (``modcheck_overrides``) mark a hash as ``clean`` or
``cheat`` manually; they take precedence over every other check. Schema and
lookup only — there is no UI yet.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from ..db import Database

NEGATIVE_TTL = 7 * 86_400

FOUND = "found"
NOT_FOUND = "not_found"

SCHEMA = """
CREATE TABLE IF NOT EXISTS modcheck_jars (
    key                 TEXT PRIMARY KEY,
    md5                 TEXT,
    sha1                TEXT,
    sha512              TEXT,
    size                INTEGER,
    mod_id              TEXT,
    meta_name           TEXT,
    meta_version        TEXT,
    file_name           TEXT,
    hashdb              TEXT,
    modrinth_status     TEXT,
    modrinth_json       TEXT,
    modrinth_checked_at INTEGER,
    rules_version       TEXT,
    input_fp            TEXT,
    content_json        TEXT,
    analyzed_at         INTEGER,
    verdict             TEXT,
    first_seen          INTEGER NOT NULL,
    last_seen           INTEGER NOT NULL,
    seen_count          INTEGER NOT NULL DEFAULT 0,
    fp_conflicts        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS modcheck_jars_md5 ON modcheck_jars(md5);
CREATE INDEX IF NOT EXISTS modcheck_jars_sha1 ON modcheck_jars(sha1);
CREATE INDEX IF NOT EXISTS modcheck_jars_verdict ON modcheck_jars(verdict, last_seen);

-- One row per (jar, scan): seen_count and "which scans had this jar".
CREATE TABLE IF NOT EXISTS modcheck_sightings (
    key       TEXT NOT NULL,
    pin_id    INTEGER NOT NULL,
    file_name TEXT,
    path      TEXT,
    seen_at   INTEGER NOT NULL,
    PRIMARY KEY (key, pin_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS modcheck_sightings_pin ON modcheck_sightings(pin_id);

-- Manual verdicts by moderators; hash is lower-case hex (md5, sha1 or sha512).
CREATE TABLE IF NOT EXISTS modcheck_overrides (
    hash       TEXT PRIMARY KEY,
    algo       TEXT NOT NULL,
    verdict    TEXT NOT NULL CHECK (verdict IN ('clean', 'cheat')),
    label      TEXT NOT NULL DEFAULT '',
    note       TEXT NOT NULL DEFAULT '',
    created_by INTEGER,
    created_at INTEGER NOT NULL
);
"""

_ALGO_BY_LEN = {32: "md5", 40: "sha1", 128: "sha512"}


def content_key(md5: str | None, sha1: str | None, sha512: str | None) -> str | None:
    """Cache key for a jar: its SHA-512, else ``md5:``/``sha1:`` prefixed."""
    if sha512:
        return sha512.lower()
    if md5:
        return "md5:" + md5.lower()
    if sha1:
        return "sha1:" + sha1.lower()
    return None


@dataclass(slots=True)
class CacheEntry:
    key: str
    md5: str | None = None
    sha1: str | None = None
    sha512: str | None = None
    mod_id: str | None = None
    meta_name: str | None = None
    hashdb: str | None = None
    modrinth_status: str | None = None
    modrinth: dict[str, Any] | None = None
    modrinth_checked_at: int | None = None
    rules_version: str | None = None
    input_fp: str | None = None
    content: list[dict[str, Any]] | None = None
    verdict: str | None = None
    first_seen: int = 0
    last_seen: int = 0
    seen_count: int = 0
    fp_conflicts: int = 0

    def modrinth_usable(self, now: int, ttl: int = NEGATIVE_TTL) -> bool:
        """A cached Modrinth answer that does not need a new lookup."""
        if self.modrinth_status == FOUND:
            return True
        if self.modrinth_status == NOT_FOUND and self.modrinth_checked_at is not None:
            return now - self.modrinth_checked_at < ttl
        return False

    def content_for(self, rules_version: str, input_fp: str) -> list[dict[str, Any]] | None:
        if self.content is not None and self.rules_version == rules_version and self.input_fp == input_fp:
            return self.content
        return None

    def conflicts_with(self, rules_version: str, input_fp: str) -> bool:
        """Same rules, same file hash, different reported contents."""
        return self.content is not None and self.rules_version == rules_version and self.input_fp not in (None, input_fp)


@dataclass(slots=True)
class Override:
    hash: str
    algo: str
    verdict: str
    label: str = ""
    note: str = ""
    created_by: int | None = None
    created_at: int = 0


@dataclass(slots=True)
class CacheUpdate:
    """What one scan learned about one jar. ``None`` fields keep the stored value."""

    key: str
    md5: str | None = None
    sha1: str | None = None
    sha512: str | None = None
    size: int | None = None
    mod_id: str | None = None
    meta_name: str | None = None
    meta_version: str | None = None
    file_name: str | None = None
    path: str | None = None
    hashdb: str | None = None
    #: Only ``found`` / ``not_found``; ``None`` keeps the stored answer.
    modrinth_status: str | None = None
    modrinth: dict[str, Any] | None = None
    modrinth_checked_at: int | None = None
    rules_version: str | None = None
    input_fp: str | None = None
    content: list[dict[str, Any]] | None = None
    verdict: str | None = None
    fp_conflict: bool = False


@dataclass(slots=True)
class SeenInfo:
    first_seen: int
    #: Number of distinct scans (pins) this exact file was seen in.
    seen_count: int


_UPSERT = """
INSERT INTO modcheck_jars (
    key, md5, sha1, sha512, size, mod_id, meta_name, meta_version, file_name, hashdb,
    modrinth_status, modrinth_json, modrinth_checked_at, rules_version, input_fp, content_json,
    analyzed_at, verdict, first_seen, last_seen, seen_count, fp_conflicts
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(key) DO UPDATE SET
    md5 = COALESCE(excluded.md5, md5),
    sha1 = COALESCE(excluded.sha1, sha1),
    sha512 = COALESCE(excluded.sha512, sha512),
    size = COALESCE(excluded.size, size),
    mod_id = COALESCE(excluded.mod_id, mod_id),
    meta_name = COALESCE(excluded.meta_name, meta_name),
    meta_version = COALESCE(excluded.meta_version, meta_version),
    file_name = COALESCE(excluded.file_name, file_name),
    hashdb = excluded.hashdb,
    modrinth_json = CASE WHEN excluded.modrinth_status IS NULL THEN modrinth_json ELSE excluded.modrinth_json END,
    modrinth_checked_at = CASE WHEN excluded.modrinth_status IS NULL THEN modrinth_checked_at
                               ELSE excluded.modrinth_checked_at END,
    modrinth_status = COALESCE(excluded.modrinth_status, modrinth_status),
    rules_version = CASE WHEN excluded.content_json IS NULL THEN rules_version ELSE excluded.rules_version END,
    input_fp = CASE WHEN excluded.content_json IS NULL THEN input_fp ELSE excluded.input_fp END,
    analyzed_at = CASE WHEN excluded.content_json IS NULL THEN analyzed_at ELSE excluded.analyzed_at END,
    content_json = COALESCE(excluded.content_json, content_json),
    verdict = COALESCE(excluded.verdict, verdict),
    last_seen = MAX(last_seen, excluded.last_seen),
    seen_count = seen_count + excluded.seen_count,
    fp_conflicts = fp_conflicts + excluded.fp_conflicts
"""


class ModCache:
    """Small API over the cache tables. Thread-safe (via :class:`Database`)."""

    def __init__(
        self,
        db: Database,
        *,
        negative_ttl: int = NEGATIVE_TTL,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.db = db
        self.negative_ttl = negative_ttl
        self.clock = clock
        db.executescript(SCHEMA)

    def now(self) -> int:
        return int(self.clock())

    # -- jars -----------------------------------------------------------------

    def get(self, key: str) -> CacheEntry | None:
        return self.get_many([key]).get(key)

    def get_many(self, keys: Iterable[str]) -> dict[str, CacheEntry]:
        keys = sorted({k for k in keys if k})
        out: dict[str, CacheEntry] = {}
        for i in range(0, len(keys), 500):
            chunk = keys[i : i + 500]
            marks = ",".join("?" * len(chunk))
            for r in self.db.query(f"SELECT * FROM modcheck_jars WHERE key IN ({marks})", chunk):
                out[r["key"]] = CacheEntry(
                    key=r["key"],
                    md5=r["md5"],
                    sha1=r["sha1"],
                    sha512=r["sha512"],
                    mod_id=r["mod_id"],
                    meta_name=r["meta_name"],
                    hashdb=r["hashdb"],
                    modrinth_status=r["modrinth_status"],
                    modrinth=_loads(r["modrinth_json"]),
                    modrinth_checked_at=r["modrinth_checked_at"],
                    rules_version=r["rules_version"],
                    input_fp=r["input_fp"],
                    content=_loads(r["content_json"]),
                    verdict=r["verdict"],
                    first_seen=r["first_seen"],
                    last_seen=r["last_seen"],
                    seen_count=r["seen_count"],
                    fp_conflicts=r["fp_conflicts"],
                )
        return out

    def needs_modrinth(self, entry: CacheEntry | None, now: int | None = None) -> bool:
        return entry is None or not entry.modrinth_usable(self.now() if now is None else now, self.negative_ttl)

    def record(self, updates: Iterable[CacheUpdate], pin_id: int | None) -> dict[str, SeenInfo]:
        """Stores what a scan learned (one transaction) and returns, per key,
        the first-seen time and number of distinct scans after the update."""
        now = self.now()
        updates = [u for u in updates if u.key]
        if not updates:
            return {}
        with self.db.tx() as c:
            for u in updates:
                inc = 0
                if pin_id is not None:
                    cur = c.execute(
                        "INSERT OR IGNORE INTO modcheck_sightings (key, pin_id, file_name, path, seen_at) VALUES (?, ?, ?, ?, ?)",
                        (u.key, pin_id, u.file_name, u.path, now),
                    )
                    inc = cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
                content_json = json.dumps(u.content, separators=(",", ":")) if u.content is not None else None
                modrinth_json = json.dumps(u.modrinth, separators=(",", ":")) if u.modrinth is not None else None
                c.execute(
                    _UPSERT,
                    (
                        u.key, u.md5, u.sha1, u.sha512, u.size, u.mod_id, u.meta_name, u.meta_version, u.file_name,
                        u.hashdb, u.modrinth_status, modrinth_json,
                        u.modrinth_checked_at if u.modrinth_status else None,
                        u.rules_version if content_json is not None else None,
                        u.input_fp if content_json is not None else None,
                        content_json, now if content_json is not None else None, u.verdict,
                        now, now, inc, 1 if u.fp_conflict else 0,
                    ),
                )
        out: dict[str, SeenInfo] = {}
        keys = sorted({u.key for u in updates})
        for i in range(0, len(keys), 500):
            chunk = keys[i : i + 500]
            marks = ",".join("?" * len(chunk))
            for r in self.db.query(
                f"SELECT key, first_seen, seen_count FROM modcheck_jars WHERE key IN ({marks})", chunk
            ):
                out[r["key"]] = SeenInfo(r["first_seen"], r["seen_count"])
        return out

    # -- moderator overrides -----------------------------------------------------

    def overrides_for(self, hashes: Iterable[str | None]) -> dict[str, Override]:
        hs = sorted({h.lower() for h in hashes if h})
        out: dict[str, Override] = {}
        for i in range(0, len(hs), 500):
            chunk = hs[i : i + 500]
            marks = ",".join("?" * len(chunk))
            for r in self.db.query(f"SELECT * FROM modcheck_overrides WHERE hash IN ({marks})", chunk):
                out[r["hash"]] = _override(r)
        return out

    def set_override(
        self,
        hash_hex: str,
        verdict: str,
        *,
        label: str = "",
        note: str = "",
        created_by: int | None = None,
    ) -> Override:
        h = hash_hex.strip().lower()
        algo = _ALGO_BY_LEN.get(len(h))
        if algo is None or any(ch not in "0123456789abcdef" for ch in h):
            raise ValueError("hash must be hex md5, sha1 or sha512")
        if verdict not in ("clean", "cheat"):
            raise ValueError("verdict must be 'clean' or 'cheat'")
        now = self.now()
        self.db.execute(
            """INSERT INTO modcheck_overrides (hash, algo, verdict, label, note, created_by, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(hash) DO UPDATE SET verdict = excluded.verdict, label = excluded.label,
                   note = excluded.note, created_by = excluded.created_by, created_at = excluded.created_at""",
            (h, algo, verdict, label, note, created_by, now),
        )
        return Override(h, algo, verdict, label, note, created_by, now)

    def remove_override(self, hash_hex: str) -> bool:
        cur = self.db.execute("DELETE FROM modcheck_overrides WHERE hash = ?", (hash_hex.strip().lower(),))
        return bool(cur.rowcount)

    def list_overrides(self) -> list[Override]:
        return [_override(r) for r in self.db.query("SELECT * FROM modcheck_overrides ORDER BY created_at DESC")]

    # -- maintenance -------------------------------------------------------------

    def stats(self) -> dict[str, int]:
        row = self.db.query_one(
            """SELECT COUNT(*) AS jars,
                      SUM(modrinth_status = 'found') AS modrinth_found,
                      SUM(modrinth_status = 'not_found') AS modrinth_not_found,
                      SUM(hashdb IS NOT NULL) AS hashdb_known
               FROM modcheck_jars"""
        )
        overrides = self.db.scalar("SELECT COUNT(*) FROM modcheck_overrides")
        return {
            "jars": row["jars"] or 0,
            "modrinth_found": row["modrinth_found"] or 0,
            "modrinth_not_found": row["modrinth_not_found"] or 0,
            "hashdb_known": row["hashdb_known"] or 0,
            "overrides": overrides or 0,
        }

    def forget_pin(self, pin_id: int) -> None:
        """Drops a deleted scan's sightings (seen counts are not recomputed)."""
        self.db.execute("DELETE FROM modcheck_sightings WHERE pin_id = ?", (pin_id,))


def _loads(s: str | None) -> Any:
    if not s:
        return None
    try:
        return json.loads(s)
    except ValueError:
        return None


def _override(r: Any) -> Override:
    return Override(r["hash"], r["algo"], r["verdict"], r["label"], r["note"], r["created_by"], r["created_at"])
