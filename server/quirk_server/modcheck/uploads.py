"""Uploaded jars: storage by SHA-256, the deep-analysis cache, and the scan's
``upload_files`` step (which jars to ask for, intake, stage report).

Flow during a scan (docs/mod-upload.md):

1. ``mod_scan`` hashes every jar; its analysis resolves most of them (hash
   DB, moderator overrides, Modrinth, the mod cache).
2. Late in the plan, :func:`build_upload_spec` asks the agent for the jars
   nobody could resolve (unknown, unverified, suspicious), deciding from
   the hash DB and the cache only (never waiting for the network), within
   per-file / per-task / per-scan byte caps. Jars whose bytes are already
   stored, or whose deep analysis is current, are never requested again.
   The step repeats (several tasks) until nothing fits or remains.
3. :func:`ingest` verifies each file against the hashes ``mod_scan``
   reported (the server recomputes them), checks that it is a zip, stores
   it under ``data/uploads/<sha256>`` (deduplicated) and keeps only metadata
   in the stored task result.
4. :func:`analyze` (the stage analyzer) runs the deep analysis for every
   unresolved jar of the scan whose bytes the server has (uploaded now or
   earlier, by any scan or the panel) and reports the findings.

Uploaded bytes are never executed or served back; they are deleted
``upload_retention_days`` after their last use, the analysis results stay.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import os
import re
import threading
import time
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..db import Database
from ..report import StageReport
from . import deeprules
from .cache import FOUND, NEGATIVE_TTL, ModCache, content_key
from .deep import PRIVATE_TABLES, TABLES, DeepResult, analyze_bytes, hashes, public_detail
from .zipsafe import is_zip

if TYPE_CHECKING:
    from ..analysis.context import AnalysisContext
    from ..config import Settings

log = logging.getLogger("quirk.uploads")

SCHEMA = """
CREATE TABLE IF NOT EXISTS modcheck_files (
    sha256       TEXT PRIMARY KEY,
    sha512       TEXT NOT NULL,
    sha1         TEXT NOT NULL,
    md5          TEXT NOT NULL,
    size         INTEGER NOT NULL,
    file_name    TEXT NOT NULL DEFAULT '',
    -- 'scan' (uploaded by an agent) or 'panel' (uploaded by a moderator)
    source       TEXT NOT NULL,
    -- 1 while the bytes are on disk (retention deletes them, the analysis stays)
    stored       INTEGER NOT NULL DEFAULT 0,
    first_seen   INTEGER NOT NULL,
    last_used    INTEGER NOT NULL,
    uploaded_by  INTEGER,
    pin_id       INTEGER,
    deep_version TEXT,
    deep_json    TEXT,
    deep_verdict TEXT,
    analyzed_at  INTEGER
);
CREATE INDEX IF NOT EXISTS modcheck_files_sha512 ON modcheck_files(sha512);
CREATE INDEX IF NOT EXISTS modcheck_files_sha1 ON modcheck_files(sha1);
CREATE INDEX IF NOT EXISTS modcheck_files_md5 ON modcheck_files(md5);
CREATE INDEX IF NOT EXISTS modcheck_files_used ON modcheck_files(last_used);
"""

#: Upload tasks per scan at most (each carries up to ``upload_max_task_mb``).
MAX_CHUNKS = 16
#: Files per upload task at most.
MAX_FILES_PER_TASK = 200
#: Never more file data in one task than this: base64 grows it by a third and
#: the agent message cap is 96 MiB of JSON (64 MiB of HTTP body on the server).
HARD_TASK_BYTES = 40 << 20
#: Vanilla client jars (``versions/1.20.1/1.20.1.jar``) are never uploaded.
_VANILLA_ID = re.compile(r"^\d+\.\d+(\.\d+)?(-(pre|rc)\d+)?$|^\d\dw\d\d[a-z]$", re.IGNORECASE)
_HEX = re.compile(r"^[0-9a-f]+$")

def _in_transaction(db: Database) -> bool:
    return bool(getattr(db, "_depth", 0))


def ensure_schema(db: Database) -> None:
    """Creates the table once per database. ``executescript`` commits, so it
    never runs inside the agent's message transaction (the web app creates
    the schema at start-up, see ``web/modscan.py``)."""
    if getattr(db, "_quirk_uploads_schema", False) or _in_transaction(db):
        return
    db.executescript(SCHEMA)
    db._quirk_uploads_schema = True  # type: ignore[attr-defined]


_mod_caches: dict[int, ModCache] = {}


def mod_cache(db: Database) -> ModCache:
    """One :class:`ModCache` per database: its constructor runs the cache
    schema (a commit), which must not happen inside a transaction."""
    mc = _mod_caches.get(id(db))
    if mc is None or mc.db is not db:
        if _in_transaction(db):
            mc = ModCache.__new__(ModCache)  # tables exist: created at start-up
            mc.db, mc.negative_ttl, mc.clock = db, NEGATIVE_TTL, time.time
        else:
            mc = ModCache(db)
        _mod_caches[id(db)] = mc
    return mc


_locks: dict[str, threading.Lock] = {}
_locks_guard = threading.Lock()


def _lock(key: str) -> threading.Lock:
    with _locks_guard:
        if len(_locks) > 1000:
            _locks.clear()
        return _locks.setdefault(key, threading.Lock())


def _hex(v: Any, n: int) -> str | None:
    if isinstance(v, str) and len(v.strip()) == n and _HEX.match(v.strip().lower()):
        return v.strip().lower()
    return None


@dataclass(slots=True)
class FileRecord:
    sha256: str
    sha512: str
    sha1: str
    md5: str
    size: int
    file_name: str
    source: str
    stored: bool
    first_seen: int
    last_used: int
    uploaded_by: int | None = None
    pin_id: int | None = None
    deep_version: str | None = None
    deep_json: str | None = None
    deep_verdict: str | None = None
    analyzed_at: int | None = None

    @property
    def deep_current(self) -> bool:
        return self.deep_version == deeprules.DEEP_VERSION and bool(self.deep_json)

    @classmethod
    def from_row(cls, r: Any) -> FileRecord:
        return cls(r["sha256"], r["sha512"], r["sha1"], r["md5"], r["size"], r["file_name"], r["source"], bool(r["stored"]),
                   r["first_seen"], r["last_used"], r["uploaded_by"], r["pin_id"], r["deep_version"], r["deep_json"],
                   r["deep_verdict"], r["analyzed_at"])


class FileStore:
    """Uploaded jars on disk (``<data>/uploads/<aa>/<sha256>``) plus their rows."""

    def __init__(self, db: Database, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self.root = Path(settings.uploads_dir)
        ensure_schema(db)

    # -- files ------------------------------------------------------------------

    def path(self, sha256: str) -> Path:
        if not _hex(sha256, 64):
            raise ValueError("bad sha256")
        return self.root / sha256[:2] / sha256

    def put(self, data: bytes, *, file_name: str, source: str, user_id: int | None = None, pin_id: int | None = None,
            digests: dict[str, str] | None = None) -> FileRecord:
        h = digests or hashes(data)
        now = int(time.time())
        dest = self.path(h["sha256"])
        if not dest.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_name(f".{h['sha256']}.{os.getpid()}.{threading.get_ident()}.tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                os.replace(tmp, dest)
            finally:
                if tmp.exists():
                    tmp.unlink()
        self.db.execute(
            """INSERT INTO modcheck_files (sha256, sha512, sha1, md5, size, file_name, source, stored, first_seen, last_used,
                   uploaded_by, pin_id) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
               ON CONFLICT(sha256) DO UPDATE SET stored = 1, last_used = excluded.last_used,
                   file_name = CASE WHEN file_name = '' THEN excluded.file_name ELSE file_name END""",
            (h["sha256"], h["sha512"], h["sha1"], h["md5"], len(data), file_name[:255], source, now, now, user_id, pin_id),
        )
        rec = self.get(h["sha256"])
        assert rec is not None
        return rec

    def read(self, sha256: str) -> bytes | None:
        try:
            return self.path(sha256).read_bytes()
        except (OSError, ValueError):
            return None

    # -- rows -------------------------------------------------------------------

    def get(self, sha256: str) -> FileRecord | None:
        r = self.db.query_one("SELECT * FROM modcheck_files WHERE sha256 = ?", (sha256.lower(),))
        return FileRecord.from_row(r) if r else None

    def find(self, sha512: str | None = None, sha1: str | None = None, md5: str | None = None) -> FileRecord | None:
        for col, v in (("sha512", sha512), ("sha1", sha1), ("md5", md5)):
            if v:
                r = self.db.query_one(f"SELECT * FROM modcheck_files WHERE {col} = ? ORDER BY stored DESC LIMIT 1", (v.lower(),))
                if r:
                    return FileRecord.from_row(r)
        return None

    def find_many(self, groups: Iterable[tuple[str | None, str | None, str | None]]) -> dict[tuple, FileRecord]:
        out: dict[tuple, FileRecord] = {}
        for g in groups:
            rec = self.find(*g)
            if rec is not None:
                out[g] = rec
        return out

    def touch(self, sha256: str) -> None:
        self.db.execute("UPDATE modcheck_files SET last_used = ? WHERE sha256 = ?", (int(time.time()), sha256))

    def recent(self, limit: int = 30, user_id: int | None = None) -> list[FileRecord]:
        """Recently analysed files; with ``user_id``, only those this user
        uploaded or that came from a check they created."""
        if user_id is None:
            return [FileRecord.from_row(r) for r in self.db.query(
                "SELECT * FROM modcheck_files WHERE deep_json IS NOT NULL ORDER BY last_used DESC LIMIT ?", (limit,))]
        return [FileRecord.from_row(r) for r in self.db.query(
            "SELECT * FROM modcheck_files WHERE deep_json IS NOT NULL AND (uploaded_by = ? OR pin_id IN "
            "(SELECT id FROM pins WHERE created_by = ?)) ORDER BY last_used DESC LIMIT ?", (user_id, user_id, limit))]

    # -- deep analysis cache --------------------------------------------------------

    def deep(self, rec: FileRecord, data: bytes | None = None) -> DeepResult | None:
        """The current deep result (cached by SHA-256 and rules version);
        computed from the stored bytes when missing or outdated. ``None`` when
        it is outdated and the bytes are gone."""
        if rec.deep_current:
            d = DeepResult.from_dict(json.loads(rec.deep_json or "{}"))
            if d is not None:
                return d
        with _lock(rec.sha256):
            fresh = self.get(rec.sha256)
            if fresh is not None and fresh.deep_current:
                d = DeepResult.from_dict(json.loads(fresh.deep_json or "{}"))
                if d is not None:
                    return d
            data = data if data is not None else self.read(rec.sha256)
            if data is None:
                if rec.deep_json:  # outdated but better than nothing
                    return DeepResult.from_dict(json.loads(rec.deep_json))
                return None
            res = analyze_bytes(data, rec.file_name, include_names=False,
                                digests={"sha256": rec.sha256, "sha512": rec.sha512, "sha1": rec.sha1, "md5": rec.md5})
            self.db.execute(
                "UPDATE modcheck_files SET deep_version = ?, deep_json = ?, deep_verdict = ?, analyzed_at = ? WHERE sha256 = ?",
                (res.version, json.dumps(res.to_dict(), separators=(",", ":"), default=str), res.verdict, int(time.time()), rec.sha256),
            )
            return res

    # -- retention ------------------------------------------------------------------

    def purge(self, retention_days: int, now: int | None = None) -> int:
        """Deletes stored bytes not used for ``retention_days``; keeps the rows."""
        if retention_days <= 0:
            return 0
        cutoff = (now or int(time.time())) - retention_days * 86400
        n = 0
        for r in self.db.query("SELECT sha256 FROM modcheck_files WHERE stored = 1 AND last_used < ?", (cutoff,)):
            try:
                self.path(r["sha256"]).unlink(missing_ok=True)
            except (OSError, ValueError):
                continue
            self.db.execute("UPDATE modcheck_files SET stored = 0 WHERE sha256 = ?", (r["sha256"],))
            n += 1
        return n


_last_purge = 0.0


def maybe_purge(db: Database, settings: Settings) -> None:
    """Called by the server's sweeper; does the work at most hourly."""
    global _last_purge
    if time.time() - _last_purge < 3600:
        return
    _last_purge = time.time()
    try:
        n = FileStore(db, settings).purge(settings.upload_retention_days)
        if n:
            log.info("deleted %d uploaded jar(s) past the retention period", n)
    except Exception:
        log.exception("upload retention failed")


# ---------------------------------------------------------------------------
# Which jars of a scan need their bytes
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Candidate:
    key: str
    md5: str | None
    sha1: str | None
    sha512: str | None
    size: int
    paths: list[str]
    name: str
    client_jar: bool
    #: Verdict the mods stage cached for this exact file (``suspicious``, ``unknown``, ``None``).
    mods_verdict: str | None = None
    record: FileRecord | None = None

    @property
    def hashes(self) -> tuple[str | None, str | None, str | None]:
        return (self.sha512, self.sha1, self.md5)


def _basename(path: str) -> str:
    return re.split(r"[\\/]", path.rstrip("\\/"))[-1]


def _client_version(path: str) -> str | None:
    parts = [p for p in re.split(r"[\\/]", path) if p]
    if len(parts) >= 3 and parts[-3].lower() == "versions":
        stem = parts[-1][:-4] if parts[-1].lower().endswith(".jar") else parts[-1]
        if stem == parts[-2]:
            return stem
    return None


def candidates(db: Database, settings: Settings, mods_raw: dict | None) -> tuple[list[Candidate], Counter]:
    """Top-level jars of a scan that nothing on the server identifies, and
    why the others were left out. Decides from the hash DB, overrides and the
    mod cache only (no network)."""
    skipped: Counter = Counter()
    groups: dict[str, Candidate] = {}
    for d in (mods_raw or {}).get("jars") or []:
        if not isinstance(d, dict) or not isinstance(d.get("path"), str):
            continue
        path = d["path"][:1000]
        md5, sha1, sha512 = _hex(d.get("md5"), 32), _hex(d.get("sha1"), 40), _hex(d.get("sha512"), 128)
        key = content_key(md5, sha1, sha512)
        if key is None:
            skipped["no hash"] += 1
            continue
        if d.get("zip_ok") is False:
            skipped["not a zip"] += 1
            continue
        version = _client_version(path)
        if version is not None and _VANILLA_ID.match(version):
            skipped["vanilla client jar"] += 1
            continue
        size = d.get("size") if isinstance(d.get("size"), int) else 0
        g = groups.get(key)
        if g is None:
            groups[key] = Candidate(key, md5, sha1, sha512, size, [path], str(d.get("name") or _basename(path))[:255],
                                    version is not None)
        elif path not in g.paths:
            g.paths.append(path)
    if not groups:
        return [], skipped
    cache = mod_cache(db)
    entries = cache.get_many(groups)
    overrides = cache.overrides_for(h for g in groups.values() for h in g.hashes)
    try:
        from .hashdb import get_hash_db

        hdb = get_hash_db()
    except Exception:  # noqa: BLE001 - missing data file: decide without it
        hdb = None
    store = FileStore(db, settings)
    out: list[Candidate] = []
    for g in groups.values():
        if any(h and h in overrides for h in g.hashes):
            skipped["moderator override"] += 1
            continue
        if hdb is not None and hdb.lookup(g.md5) is not None:
            skipped["hash DB"] += 1
            continue
        e = entries.get(g.key)
        if e is not None and e.modrinth_status == FOUND:
            skipped["published on Modrinth"] += 1
            continue
        if e is not None and e.verdict in ("cheat", "clean"):
            skipped[f"mod cache ({e.verdict})"] += 1
            continue
        g.mods_verdict = e.verdict if e is not None else None
        g.record = store.find(*g.hashes)
        out.append(g)
    return out, skipped


def _caps(settings: Settings) -> tuple[int, int, int]:
    file_cap = max(1, settings.upload_max_file_mb) << 20
    task_cap = min(max(1, settings.upload_max_task_mb) << 20, HARD_TASK_BYTES)
    task_cap = max(task_cap, min(file_cap, HARD_TASK_BYTES))
    file_cap = min(file_cap, task_cap)
    scan_cap = max(0, settings.upload_max_scan_mb) << 20
    return file_cap, task_cap, scan_cap


def _priority(c: Candidate) -> tuple:
    return (c.mods_verdict != "suspicious", c.client_jar, c.size)


def build_upload_spec(ctx: AnalysisContext) -> dict | None:
    """The next ``upload_files`` task, or ``None`` when nothing (more) is needed."""
    s = ctx.settings
    if not s.uploads_enabled:
        return None
    mods = ctx.stage_raw("mod_scan")
    prior = ctx.stage_raw("upload_files") or {}
    chunks = int(prior.get("chunks") or 0)
    if chunks >= MAX_CHUNKS:
        return None
    cands, _ = candidates(ctx.db, s, mods)
    if not cands:
        return None
    file_cap, task_cap, scan_cap = _caps(s)
    attempted = {str(f.get("path") or "").lower() for f in prior.get("files") or [] if isinstance(f, dict)}
    left = min(task_cap, scan_cap - int(prior.get("bytes") or 0))
    files = []
    for c in sorted(cands, key=_priority):
        if c.record is not None and (c.record.stored or c.record.deep_current):
            continue  # bytes already here (any scan or the panel): never asked again
        if c.size > file_cap or c.size > left:
            continue
        path = next((p for p in c.paths if p.lower() not in attempted), None)
        if path is None:
            continue
        files.append({"path": path, "size": c.size, "sha512": c.sha512, "sha1": c.sha1, "md5": c.md5})
        left -= c.size
        if len(files) >= MAX_FILES_PER_TASK:
            break
    if not files and chunks:
        return None
    # The first task goes out even when empty: the stage then reports the
    # jars analysed earlier.
    return {"kind": "upload_files", "files": files, "max_file_bytes": file_cap, "max_total_bytes": task_cap}


# ---------------------------------------------------------------------------
# Intake (inside the agent message transaction: no deep analysis here)
# ---------------------------------------------------------------------------


def ingest(db: Database, settings: Settings, pin_id: int, result: dict, prior: dict | None, mods_raw: dict | None) -> dict:
    """Stores the files of one ``upload_files`` answer and returns the scan's
    accumulated upload record (no file data) to keep as the task result."""
    store = FileStore(db, settings)
    prior = prior or {}
    merged = {
        "kind": "upload_files",
        "files": [f for f in prior.get("files") or [] if isinstance(f, dict)],
        "chunks": int(prior.get("chunks") or 0) + 1,
        "bytes": int(prior.get("bytes") or 0),
    }
    expected = {}
    for d in (mods_raw or {}).get("jars") or []:
        if isinstance(d, dict) and isinstance(d.get("path"), str):
            expected.setdefault(d["path"].lower(), d)
    for f in (result.get("files") or [])[: MAX_FILES_PER_TASK * 2]:
        if not isinstance(f, dict):
            continue
        path = str(f.get("path") or "")[:1000]
        status = str(f.get("status") or "")[:20]
        entry: dict[str, Any] = {
            "path": path, "status": status,
            "size": f.get("size") if isinstance(f.get("size"), int) else 0,
            "sha256": _hex(f.get("sha256"), 64), "sha512": _hex(f.get("sha512"), 128),
        }
        if f.get("error"):
            entry["error"] = str(f["error"])[:300]
        exp = expected.get(path.lower())
        if exp is not None:
            entry["expected_sha512"] = _hex(exp.get("sha512"), 128)
        if status == "sent":
            try:
                data = base64.b64decode(f.get("data") or "", validate=True)
            except (binascii.Error, ValueError, TypeError):
                data = b""
            if not data:
                entry["status"] = "bad_data"
            else:
                h = hashes(data)
                entry.update(size=len(data), sha256=h["sha256"], sha512=h["sha512"])
                if exp is None:
                    entry["status"] = "unexpected"
                elif (_hex(exp.get("sha512"), 128) or h["sha512"]) != h["sha512"] or (_hex(exp.get("md5"), 32) or h["md5"]) != h["md5"]:
                    entry["status"] = "mismatch"
                elif not is_zip(data):
                    entry["status"] = "not_zip"
                else:
                    store.put(data, file_name=_basename(path), source="scan", pin_id=pin_id, digests=h)
                    entry["stored"] = True
                    merged["bytes"] += len(data)
        merged["files"].append(entry)
    return merged


# ---------------------------------------------------------------------------
# Stage report
# ---------------------------------------------------------------------------

NOT_UPLOADED = {
    "changed": "changed on disk since the mod scan",
    "missing": "gone from disk before the upload",
    "too_large": "larger than the per-file upload cap",
    "over_budget": "did not fit the upload budget",
    "error": "could not be read",
    "cancelled": "upload cancelled",
    "bad_data": "upload damaged",
    "mismatch": "uploaded bytes do not match the mod scan's hashes",
    "not_zip": "not a zip/jar",
    "unexpected": "not requested",
}


def _human(n: int) -> str:
    v = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if v < 1024 or unit == "GB":
            return f"{v:.0f} {unit}" if unit == "B" else f"{v:.1f} {unit}"
        v /= 1024
    return str(n)


def analyze(raw: dict, ctx: AnalysisContext) -> StageReport:
    rep = StageReport("upload_files", "Uploaded mods")
    s = ctx.settings
    store = FileStore(ctx.db, s)
    cands, skipped = candidates(ctx.db, s, ctx.stage_raw("mod_scan"))
    files = [f for f in raw.get("files") or [] if isinstance(f, dict)]
    by_path: dict[str, dict] = {}
    for f in files:
        by_path[str(f.get("path") or "").lower()] = f
    file_cap, _, scan_cap = _caps(s)

    analysed, not_up = [], []
    merged_tables: dict[str, list[list[Any]]] = {}
    n_now = n_before = 0
    for c in sorted(cands, key=lambda c: c.name.lower()):
        rec = c.record or store.find(*c.hashes)
        tried = [by_path[p.lower()] for p in c.paths if p.lower() in by_path]
        if rec is None:
            st = next((t.get("status") for t in tried if t.get("status") != "sent"), None)
            if st:
                reason = NOT_UPLOADED.get(st, st)
            elif c.size > file_cap:
                reason = f"larger than the per-file upload cap ({_human(file_cap)})"
            elif int(raw.get("bytes") or 0) + c.size > scan_cap:
                reason = f"scan upload budget used up ({_human(scan_cap)})"
            else:
                reason = "not uploaded"
            not_up.append([c.name, c.paths[0], _human(c.size), reason])
            continue
        deep = store.deep(rec)
        store.touch(rec.sha256)
        if deep is None:
            not_up.append([c.name, c.paths[0], _human(c.size), "analysis outdated and the bytes are no longer stored"])
            continue
        now = any(t.get("status") == "sent" and t.get("stored") for t in tried)
        n_now += now
        n_before += not now
        label = f"{c.name} ({c.paths[0]})" if len(c.paths) == 1 else f"{c.name} ({c.paths[0]} and {len(c.paths) - 1} more)"
        shown = 0
        for f in deep.findings:
            # the mods stage already reports the same content rules for this file
            if f.family == "policy" or (f.family in ("rules", "names") and c.mods_verdict == "suspicious" and f.level != "detect"):
                continue
            if f.family == "signature":
                pub = rep.add(f.level, f.title, f"{label}: {public_detail(f)}", f.family)
                pub.private_detail = f"{label}: {f.detail}"
            else:
                rep.add(f.level, f.title, f"{label}: {f.detail}", f.family)
            if f.client and f.level in ("warning", "detect"):
                rep.evidence_for(f.client, f"uploaded {label}: {f.title}: {f.detail}", f.level)
            shown += 1
        analysed.append([c.name, c.paths[0], _human(c.size), deep.verdict, "this check" if now else "earlier",
                         shown, rec.sha256])
        for title, rows in deep.tables.items():
            if title == "Packages":
                continue
            bucket = merged_tables.setdefault(title, [])
            for row in rows:
                if len(bucket) < 400:
                    bucket.append([c.name, *row])

    for f in files:
        st, path = f.get("status"), f.get("path") or ""
        if st == "changed":
            rep.add("warning", "Mod file changed during the check",
                    f"{path}: its bytes differ from what the mod scan hashed minutes earlier "
                    f"(SHA-512 {(f.get('expected_sha512') or '?')[:16]}... now {(f.get('sha512') or '?')[:16]}...)", "upload")
        elif st == "mismatch":
            rep.add("warning", "Uploaded file does not match the mod scan",
                    f"{path}: the agent sent bytes with another hash than the mod scan reported", "upload")
        elif st == "unexpected":
            rep.add("warning", "Agent sent a file the server did not ask for", path, "upload")
        elif st == "missing":
            rep.add("info", "Mod file removed during the check", f"{path} existed at the mod scan and was gone before the upload",
                    "upload")

    rep.stat("Unknown mods", len(cands))
    rep.stat("Analysed", len(analysed))
    rep.stat("Uploaded in this check", n_now)
    rep.stat("Analysed earlier", n_before)
    rep.stat("Not uploaded", len(not_up))
    rep.stat("Uploaded data", _human(int(raw.get("bytes") or 0)))
    rep.table("Analysed jars", ["File", "Path", "Size", "Verdict", "Uploaded", "Findings", "SHA-256"], analysed, open=bool(analysed))
    rep.table("Not uploaded", ["File", "Path", "Size", "Reason"], not_up)
    for title in TABLES:
        rows = merged_tables.get(title)
        if rows:
            rep.table(title, ["Jar", *TABLES[title]], rows, private=title in PRIVATE_TABLES)
    if skipped:
        rep.table("Not needed (identified by hash)", ["Reason", "Jars"], [[k, v] for k, v in skipped.most_common()])
    return rep
