"""Thin thread-safe wrapper around one SQLite connection.

The server is small (a handful of moderators, a few concurrent scans), so a
single connection guarded by a lock is simpler and faster than a pool. FastAPI
runs sync endpoints in a thread pool; every access goes through the lock.

Modules that need their own tables (e.g. :mod:`quirk_server.modcheck`) call
:meth:`Database.executescript` with ``CREATE TABLE IF NOT EXISTS`` statements
when they are initialised.
"""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    is_admin      INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf       TEXT NOT NULL,
    ip         TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    remember   INTEGER NOT NULL DEFAULT 0,
    last_seen  INTEGER
);

-- One row per PIN; the PIN's lifecycle *is* the scan's lifecycle.
CREATE TABLE IF NOT EXISTS pins (
    id             INTEGER PRIMARY KEY,
    pin            TEXT NOT NULL UNIQUE,
    note           TEXT NOT NULL DEFAULT '',
    created_by     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at     INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL,
    status         TEXT NOT NULL,
    downloaded_at  INTEGER,
    activated_at   INTEGER,
    finished_at    INTEGER,
    last_seen_at   INTEGER,
    progress_pct   INTEGER NOT NULL DEFAULT 0,
    progress_msg   TEXT NOT NULL DEFAULT '',
    current_task   TEXT,
    client_ip      TEXT,
    agent_version  TEXT,
    hostname       TEXT,
    username       TEXT,
    machine_guid   TEXT,
    verdict        TEXT,
    max_severity   TEXT,
    score          INTEGER NOT NULL DEFAULT 0,
    -- Finding counts per level (for the list) and the in-game nickname.
    n_detect       INTEGER NOT NULL DEFAULT 0,
    n_warning      INTEGER NOT NULL DEFAULT 0,
    n_info         INTEGER NOT NULL DEFAULT 0,
    player_name    TEXT
);
CREATE INDEX IF NOT EXISTS pins_status ON pins(status);
CREATE INDEX IF NOT EXISTS pins_machine ON pins(machine_guid);

-- Every download of the agent for a PIN gets its own token and challenges.
CREATE TABLE IF NOT EXISTS downloads (
    id          INTEGER PRIMARY KEY,
    pin_id      INTEGER NOT NULL REFERENCES pins(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,
    exe_sha256  TEXT NOT NULL,
    exe_size    INTEGER NOT NULL,
    challenges  TEXT NOT NULL,
    ip          TEXT,
    user_agent  TEXT,
    created_at  INTEGER NOT NULL
);

-- Encrypted agent session (one per activated PIN).
CREATE TABLE IF NOT EXISTS sessions (
    id              TEXT PRIMARY KEY,
    pin_id          INTEGER NOT NULL UNIQUE REFERENCES pins(id) ON DELETE CASCADE,
    download_id     INTEGER REFERENCES downloads(id) ON DELETE SET NULL,
    key_c2s         BLOB NOT NULL,
    key_s2c         BLOB NOT NULL,
    last_seq        INTEGER NOT NULL DEFAULT 0,
    -- Identical hello retries get the cached reply (agent resends on network errors).
    hello_hash      BLOB UNIQUE,
    hello_reply     BLOB,
    last_req_hash   BLOB,
    last_response   BLOB,
    ip              TEXT,
    agent_pid       INTEGER,
    challenge       TEXT,
    challenge_state TEXT NOT NULL DEFAULT 'none',
    plan_index      INTEGER NOT NULL DEFAULT 0,
    next_task_id    INTEGER NOT NULL DEFAULT 1,
    task_id         INTEGER,
    task_kind       TEXT,
    task_issued_at  REAL,
    created_at      INTEGER NOT NULL,
    closed          INTEGER NOT NULL DEFAULT 0,
    -- Step weights sent to the agent (JSON list) and the running task's progress (0..1), for the ETA.
    plan_weights    TEXT,
    task_fraction   REAL
);

-- Raw task results and the server's analysis of them.
CREATE TABLE IF NOT EXISTS results (
    id          INTEGER PRIMARY KEY,
    pin_id      INTEGER NOT NULL REFERENCES pins(id) ON DELETE CASCADE,
    task_id     INTEGER NOT NULL,
    kind        TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    elapsed_ms  INTEGER,
    server_ms   INTEGER,
    raw         BLOB,
    error       TEXT,
    analysis    TEXT,
    analyzed_at INTEGER,
    UNIQUE(pin_id, kind)
);

-- Timeline shown to the moderator; level 'integrity' feeds the tamper report.
CREATE TABLE IF NOT EXISTS events (
    id       INTEGER PRIMARY KEY,
    pin_id   INTEGER NOT NULL REFERENCES pins(id) ON DELETE CASCADE,
    ts       INTEGER NOT NULL,
    level    TEXT NOT NULL,
    code     TEXT NOT NULL DEFAULT '',
    severity TEXT,
    message  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_pin ON events(pin_id, id);
"""

#: Columns added after their table was first released: ``(table, column,
#: declaration)``. Older databases get them through ``ALTER TABLE`` on start.
ADDED_COLUMNS: tuple[tuple[str, str, str], ...] = (
    ("sessions", "plan_weights", "TEXT"),
    ("sessions", "task_fraction", "REAL"),
    # why a scan is an error (health.ORDER): failed / partial / unsupported / skipped
    ("pins", "error_kind", "TEXT"),
)


class Database:
    def __init__(self, path: Path | str) -> None:
        self.path = str(path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, timeout=30)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(SCHEMA)
            self._migrate()
            for table, column, decl in ADDED_COLUMNS:
                have = {r[1] for r in self._conn.execute(f"PRAGMA table_info({table})")}
                if column not in have:
                    self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")
        self._depth = 0

    #: Columns added after a table was first created (``CREATE TABLE IF NOT
    #: EXISTS`` does not add them to existing databases).
    _ADDED_COLUMNS = {
        "auth_sessions": {"remember": "INTEGER NOT NULL DEFAULT 0", "last_seen": "INTEGER"},
    }

    def _migrate(self) -> None:
        for table, cols in self._ADDED_COLUMNS.items():
            have = {r[1] for r in self._conn.execute(f"PRAGMA table_info({table})")}
            for name, decl in cols.items():
                if name not in have:
                    self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        """Serialized transaction; nested calls join the outer transaction."""
        with self._lock:
            outer = self._depth == 0
            if outer:
                self._conn.execute("BEGIN IMMEDIATE")
            self._depth += 1
            try:
                yield self._conn
            except BaseException:
                self._depth -= 1
                if outer:
                    self._conn.execute("ROLLBACK")
                raise
            else:
                self._depth -= 1
                if outer:
                    self._conn.execute("COMMIT")

    def execute(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.execute(sql, params)

    def executemany(self, sql: str, rows: Sequence[Sequence[Any]]) -> None:
        with self.tx() as c:
            c.executemany(sql, rows)

    def executescript(self, sql: str) -> None:
        with self._lock:
            self._conn.executescript(sql)

    def query(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def query_one(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(sql, params).fetchone()

    def scalar(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> Any:
        row = self.query_one(sql, params)
        return None if row is None else row[0]
