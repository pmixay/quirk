"""Panel "Mod scanner": moderators upload jars and get the deep analysis plus
hash lookups (hash DB, moderator overrides, Modrinth, the mod cache).

Uploads go through the same storage and caches as scan uploads
(:mod:`quirk_server.modcheck.uploads`): a later scan with the same file
reuses the analysis and the Modrinth answer, and vice versa.

Security: signed-in moderator plus CSRF header (``current_user``), one file
per request read with a hard size cap (never trusting Content-Length), zip
content only, per-moderator rate limits, at most two analyses at a time.
Uploaded bytes are parsed, never executed, and never served back.
"""

# No ``from __future__ import annotations``: FastAPI must resolve the
# ``user_dep`` annotation from the closure of ``register``.
import re
import threading
import time
from typing import Any
from urllib.parse import unquote

from fastapi import HTTPException, Request
from starlette.concurrency import run_in_threadpool

from ..modcheck.cache import FOUND, NOT_FOUND, CacheUpdate
from ..modcheck.deep import PRIVATE_TABLES, TABLES, DeepFinding, DeepResult, hashes, name_findings, public_detail
from ..modcheck.hashdb import HACK, NORMAL, get_hash_db
from ..modcheck.modrinth import ModrinthVersion, fetch_projects, lookup_hashes
from ..modcheck.uploads import FileRecord, FileStore, mod_cache
from ..modcheck.zipsafe import is_zip
from ..report import SEVERITIES

#: Files a moderator can upload per minute (the page sends at most 10 at once).
PER_MINUTE = 10
PER_HOUR = 120
#: Analyses running at the same time; others wait up to ``WAIT_SECS``.
CONCURRENT = 2
WAIT_SECS = 120
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_RANK = {s: i for i, s in enumerate(SEVERITIES)}


def _file_name(raw: str | None) -> str:
    name = unquote(raw or "").replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(ch for ch in name if ch.isprintable()).strip()
    return name[:200] or "upload.jar"


async def _read_capped(request: Request, limit: int) -> bytes:
    length = request.headers.get("content-length")
    too_big = HTTPException(413, f"File too large: the limit is {limit >> 20} MB.")
    if length and length.isdigit() and int(length) > limit:
        raise too_big
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise too_big
        chunks.append(chunk)
    return b"".join(chunks)


def register(app, core, user_dep) -> None:
    settings = core.settings
    # created here, at start-up: schemas must not be created inside the
    # agent's message transaction later
    store = FileStore(core.db, settings)
    cache = mod_cache(core.db)
    gate = threading.BoundedSemaphore(CONCURRENT)

    def modrinth(rec: FileRecord, deep: DeepResult, network: bool) -> dict[str, Any]:
        entry = cache.get(rec.sha512)
        if entry is not None and not cache.needs_modrinth(entry):
            v = ModrinthVersion.from_dict(entry.modrinth)
            return _modrinth_view(entry.modrinth_status, v, cached=True)
        if not settings.modrinth_enabled:
            return {"status": "disabled"}
        if not network:
            return {"status": "unchecked"}
        http = core.analysis.http
        res = lookup_hashes(http, settings.modrinth_api, [rec.sha512], "sha512", timeout=10)
        if res.error:
            return {"status": "error", "error": res.error}
        v = res.found.get(rec.sha512)
        if v is not None:
            v.project_slug, v.project_title = fetch_projects(http, settings.modrinth_api, [v.project_id], timeout=10).get(v.project_id, ("", ""))
        status = FOUND if v is not None else NOT_FOUND
        meta = deep.meta or {}
        cache.record([CacheUpdate(key=rec.sha512, md5=rec.md5, sha1=rec.sha1, sha512=rec.sha512, size=rec.size,
                                  mod_id=meta.get("mod_id"), meta_name=meta.get("name"), meta_version=meta.get("version"),
                                  file_name=rec.file_name, modrinth_status=status, modrinth=v.to_dict() if v else None,
                                  modrinth_checked_at=int(time.time()))], None)
        return _modrinth_view(status, v, cached=False)

    def card(rec: FileRecord, deep: DeepResult, *, cached: bool, network: bool, file_name: str | None = None,
             is_admin: bool = False) -> dict[str, Any]:
        name = file_name or rec.file_name or deep.file_name
        findings: list[DeepFinding] = list(deep.findings) + name_findings(deep.meta, name)
        lookups: dict[str, Any] = {}
        try:
            hdb = get_hash_db().lookup(rec.md5)
        except Exception:  # noqa: BLE001 - data file missing
            hdb = None
        lookups["hashdb"] = hdb
        ov = cache.overrides_for([rec.sha512, rec.sha1, rec.md5])
        override = next((ov[h] for h in (rec.sha512, rec.sha1, rec.md5) if h in ov), None)
        lookups["override"] = {"verdict": override.verdict, "label": override.label, "note": override.note} if override else None
        lookups["modrinth"] = modrinth(rec, deep, network)
        entry = cache.get(rec.sha512)
        lookups["cache"] = ({"seen_count": entry.seen_count, "first_seen": entry.first_seen, "verdict": entry.verdict}
                            if entry is not None else None)
        if hdb == HACK:
            findings.insert(0, DeepFinding("detect", "Known cheat (hash DB)", f"MD5 {rec.md5} is listed as a hack in the hash database", "hashdb"))
        if override is not None and override.verdict == "cheat":
            findings.insert(0, DeepFinding("detect", "Marked as cheat by a moderator", f"SHA hash marked as cheat{': ' + override.note if override.note else ''}", "override"))
        level = max((f.level for f in findings if f.family != "policy"), key=lambda lv: _RANK[lv], default=None)
        verdict = {None: "clean", "info": "clean", "warning": "suspicious", "detect": "cheat"}[level]
        if override is not None and override.verdict == "clean":
            verdict = "clean"
        known = override is not None or hdb == NORMAL or lookups["modrinth"].get("status") == FOUND
        findings.sort(key=lambda f: -_RANK[f.level])
        return {
            "sha256": rec.sha256, "sha512": rec.sha512, "sha1": rec.sha1, "md5": rec.md5, "size": rec.size,
            "file_name": name, "verdict": verdict, "known": known, "source": rec.source, "first_seen": rec.first_seen,
            "analyzed_at": rec.analyzed_at, "cached": cached, "zip_ok": deep.zip_ok, "error": deep.error,
            "meta": deep.meta, "stats": deep.stats, "lookups": lookups,
            # signatures (patterns, matched text) stay with admins
            "findings": [{"severity": f.level, "title": f.title, "detail": f.detail if is_admin else public_detail(f), "category": f.family}
                         for f in findings],
            "tables": [{"title": t, "columns": TABLES[t], "rows": deep.tables[t][:400],
                        "total": len(deep.tables[t]) if len(deep.tables[t]) > 400 else None, "private": t in PRIVATE_TABLES}
                       for t in TABLES if deep.tables.get(t) and (is_admin or t not in PRIVATE_TABLES)],
        }

    def analyze_upload(body: bytes, name: str, user_id: int, is_admin: bool = False) -> dict[str, Any]:
        if not gate.acquire(timeout=WAIT_SECS):
            raise HTTPException(503, "The mod scanner is busy. Try again in a minute.")
        try:
            h = hashes(body)
            rec = store.put(body, file_name=name, source="panel", user_id=user_id, digests=h)
            cached = rec.deep_current
            deep = store.deep(rec, data=body)
            if deep is None:  # pragma: no cover - bytes were just stored
                raise HTTPException(500, "analysis failed")
            fresh = store.get(rec.sha256) or rec
            return card(fresh, deep, cached=cached, network=True, file_name=name, is_admin=is_admin)
        finally:
            gate.release()

    @app.post("/api/panel/modscan")
    async def modscan_upload(request: Request, user: user_dep) -> dict:
        if not core.limiter.allow(f"modscan:{user.id}", PER_MINUTE, 60) or not core.limiter.allow(f"modscan-h:{user.id}", PER_HOUR, 3600):
            raise HTTPException(429, "Too many uploads. Wait a minute and try again.")
        body = await _read_capped(request, max(1, settings.modscan_max_file_mb) << 20)
        if not body or not is_zip(body):
            raise HTTPException(415, "Only .jar and .zip files can be scanned.")
        return await run_in_threadpool(analyze_upload, body, _file_name(request.headers.get("x-file-name")), user.id, user.is_admin)

    @app.get("/api/panel/modscan/recent")
    def modscan_recent(user: user_dep, limit: int = 30) -> dict:
        rows = store.recent(max(1, min(limit, 100)), None if user.is_admin else user.id)
        return {"files": [{"sha256": r.sha256, "file_name": r.file_name, "size": r.size, "verdict": r.deep_verdict or "",
                           "source": r.source, "last_used": r.last_used, "analyzed_at": r.analyzed_at} for r in rows]}

    @app.get("/api/panel/modscan/{sha256}")
    def modscan_get(sha256: str, user: user_dep) -> dict:
        sha256 = sha256.lower()
        if not _SHA256.match(sha256):
            raise HTTPException(404, "not found")
        rec = store.get(sha256)
        if rec is None:
            raise HTTPException(404, "not found")
        cached = rec.deep_current
        deep = store.deep(rec)
        if deep is None:
            raise HTTPException(410, "The file is no longer stored and its analysis is outdated. Upload it again.")
        return card(store.get(sha256) or rec, deep, cached=cached, network=False, is_admin=user.is_admin)


def _modrinth_view(status: str | None, v: ModrinthVersion | None, *, cached: bool) -> dict[str, Any]:
    out: dict[str, Any] = {"status": status or "unchecked", "cached": cached}
    if v is not None:
        out.update(title=v.project_title or v.project_slug or v.project_id, slug=v.project_slug, version=v.version_number,
                   loaders=v.loaders, url=f"https://modrinth.com/mod/{v.project_slug or v.project_id}")
    return out
