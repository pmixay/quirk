"""HTTP layer: public download page, moderator panel API, agent endpoints."""

from __future__ import annotations

import json
import logging
import threading
import time
from contextlib import asynccontextmanager
from importlib import resources
from typing import Annotated, Any

from fastapi import Body, Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from .. import auth, clients, embed, eta, overview, pins as P, store
from .. import health as scan_health
from ..agent_api import AgentService
from ..analysis import STAGE_TITLES, AnalysisRunner
from ..analysis.context import unpack_raw
from ..config import Settings
from ..db import Database
from ..keys import load_or_create_identity, public_key_b64
from ..modcheck.uploads import maybe_purge as maybe_purge_uploads
from ..plan import PLAN, no_game_instance
from ..ratelimit import RateLimiter
from ..report import normalize_severity, redact

log = logging.getLogger("quirk.web")
MAX_AGENT_BODY = 64 * 1024 * 1024
#: Silence allowed while the agent uploads mods (see Core.sweep).
UPLOAD_SILENCE_SECS = 300
STATIC = resources.files("quirk_server.web") / "static"

INTEGRITY_TITLES = {
    "exe_hash": "Modified agent binary",
    "challenge_failed": "Binary integrity challenge failed",
    "challenge_skipped": "Binary integrity challenge skipped",
    "challenge_unexpected": "Unexpected challenge answer",
    "foreign_token": "Agent copy belongs to another PIN",
    "reactivation": "Second activation attempt",
    "unpatched_agent": "Agent not downloaded through this server",
    "clock_skew": "Player clock is off",
    "sequence": "Replayed / out-of-order message",
    "bad_message": "Message failed authentication",
    "ip_change": "Agent IP changed during the scan",
    "unexpected_result": "Result for a task that was not issued",
    "wrong_result_kind": "Result of the wrong type",
    "host_mismatch": "Hostname changed during the scan",
    "pid_mismatch": "Agent PID changed during the scan",
    "debugger": "Debugger attached to the agent",
    "agent_not_listed": "Agent missing from its own process list",
    "few_processes": "Implausibly short process list",
    "memory_pids_missing": "Memory scan skipped Java processes",
    "memory_too_fast": "Implausibly fast memory scan",
    "elapsed": "Implausible task duration",
    "next_while_busy": "Task order violated",
    "agent_abort": "Scan interrupted on the player's PC",
    "unknown_type": "Unknown message type",
}


class Core:
    def __init__(self, settings: Settings) -> None:
        settings.ensure_dirs()
        self.settings = settings
        self.db = Database(settings.db_path)
        self.identity = load_or_create_identity(settings.key_path)
        self.public_key = public_key_b64(self.identity)
        self.agent_binary = embed.AgentBinary(settings.agent_exe)
        self.limiter = RateLimiter()
        self.analysis = AnalysisRunner(self.db, settings)
        self.agent = AgentService(self)
        self._stop = threading.Event()
        self._sweeper: threading.Thread | None = None

    def start(self) -> None:
        self._sweeper = threading.Thread(target=self._sweep_loop, name="sweeper", daemon=True)
        self._sweeper.start()

    def stop(self) -> None:
        self._stop.set()
        self.analysis.close()

    def _sweep_loop(self) -> None:
        while not self._stop.wait(10):
            try:
                self.sweep()
            except Exception:
                log.exception("sweeper failed")

    def sweep(self) -> None:
        now = store.now()
        s = self.settings
        for row in self.db.query("SELECT id FROM pins WHERE status IN ('created','downloaded') AND expires_at < ?", (now,)):
            self.db.execute("UPDATE pins SET status = 'expired' WHERE id = ?", (row["id"],))
            store.add_event(self.db, row["id"], "info", "PIN expired before the agent connected.")
        # An upload holds the agent's session for the whole transfer (no
        # heartbeats meanwhile), so it gets a longer silence allowance.
        for row in self.db.query("SELECT id, last_seen_at FROM pins WHERE status = 'in_progress' AND last_seen_at < ? "
                                 "AND (current_task IS NOT 'upload_files' OR last_seen_at < ?)",
                                 (now - s.lost_after_secs, now - max(s.lost_after_secs, UPLOAD_SILENCE_SECS))):
            self.db.execute("UPDATE pins SET status = 'lost' WHERE id = ?", (row["id"],))
            store.add_event(self.db, row["id"], "error",
                            f"No contact from the agent for {now - row['last_seen_at']} s, it may have crashed or been closed. "
                            "Partial results are kept.")
        for row in self.db.query("SELECT id FROM pins WHERE status IN ('in_progress','lost') AND expires_at < ?", (now,)):
            self.db.execute("UPDATE pins SET status = 'failed', finished_at = ?, current_task = NULL WHERE id = ?", (now, row["id"]))
            self.db.execute("UPDATE sessions SET closed = 1 WHERE pin_id = ?", (row["id"],))
            store.add_event(self.db, row["id"], "error", "Time limit reached: the scan did not finish in time (partial results are kept).")
            store.recompute_verdict(self.db, row["id"])
        maybe_purge_uploads(self.db, s)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def client_ip(request: Request, settings: Settings) -> str:
    if settings.trust_proxy:
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            return fwd.split(",")[-1].strip()[:64]
    return request.client.host if request.client else "?"


async def read_body(request: Request, limit: int) -> bytes:
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > limit:
        raise HTTPException(413, "payload too large")
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise HTTPException(413, "payload too large")
        chunks.append(chunk)
    return b"".join(chunks)


def pin_summary(row: Any) -> dict[str, Any]:
    status = row["status"]
    verdict = row["verdict"]
    return {
        "pin": row["pin"],
        "note": row["note"],
        "status": status,
        "status_label": P.STATUS_LABELS.get(status, status),
        # why an error scan is incomplete: failed / partial / unsupported / skipped
        "error_kind": row["error_kind"] if status == P.ERROR else None,
        "error_label": scan_health.LABELS.get(row["error_kind"]) if status == P.ERROR else None,
        "created_at": row["created_at"],
        "expires_at": row["expires_at"],
        "activated_at": row["activated_at"],
        "finished_at": row["finished_at"],
        "last_seen_at": row["last_seen_at"],
        "progress_pct": row["progress_pct"],
        "progress_msg": row["progress_msg"],
        "player": row["player_name"],
        "counts": {"detect": row["n_detect"], "warning": row["n_warning"], "info": row["n_info"]},
        "verdict": verdict,
        "verdict_label": store.VERDICT_LABELS.get(verdict, verdict),
        "score": row["score"],
    }


def debug_info(row: Any) -> dict[str, Any]:
    """Technical details shown to admins only."""
    return {
        "hostname": row["hostname"],
        "username": row["username"],
        "client_ip": row["client_ip"],
        "agent_version": row["agent_version"],
        "machine_guid": row["machine_guid"],
        "created_by": row["created_by_name"] if "created_by_name" in row.keys() else None,
        "downloaded_at": row["downloaded_at"],
        "activated_at": row["activated_at"],
        "finished_at": row["finished_at"],
        "last_seen_at": row["last_seen_at"],
        "score": row["score"],
    }


# ---------------------------------------------------------------------------
# auth dependencies (module level so FastAPI can resolve the annotations)
# ---------------------------------------------------------------------------


def session_policy(settings: Settings) -> auth.SessionPolicy:
    return auth.SessionPolicy(idle_secs=settings.session_hours * 3600, remember_secs=settings.remember_days * 86400,
                              max_secs=max(settings.session_max_days, 1) * 86400)


def set_session_cookie(resp: Response, settings: Settings, token: str, remember: bool, expires_at: int) -> None:
    """Remembered sessions get a persistent cookie that lives as long as the
    session; others a browser-session cookie."""
    max_age = max(0, expires_at - int(time.time())) if remember else None
    resp.set_cookie(auth.COOKIE_NAME, token, max_age=max_age, httponly=True, samesite="lax",
                    secure=settings.secure_cookies, path="/")


def current_user(request: Request, response: Response) -> auth.User:
    core: Core = request.app.state.core
    token = request.cookies.get(auth.COOKIE_NAME)
    sess = auth.load_session(core.db, token, session_policy(core.settings))
    if sess is None:
        raise HTTPException(401, "not logged in")
    if request.method not in ("GET", "HEAD") and not auth.csrf_ok(sess.user, request.headers.get("x-csrf-token")):
        raise HTTPException(403, "bad CSRF token")
    if sess.renewed and sess.remember and token:
        set_session_cookie(response, core.settings, token, True, sess.expires_at)
    return sess.user


def admin_user(user: Annotated[auth.User, Depends(current_user)]) -> auth.User:
    if not user.is_admin:
        raise HTTPException(403, "admin only")
    return user


User = Annotated[auth.User, Depends(current_user)]
Admin = Annotated[auth.User, Depends(admin_user)]
JsonBody = Annotated[dict, Body()]


# ---------------------------------------------------------------------------
# app factory
# ---------------------------------------------------------------------------


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    core = Core(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        core.start()
        yield
        core.stop()

    app = FastAPI(title="quirk", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.core = core
    app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def page(name: str) -> HTMLResponse:
        return HTMLResponse((STATIC / name).read_text(encoding="utf-8"))

    # -- public --------------------------------------------------------------

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        return page("index.html")

    def _check_pin(pin_raw: str | None, ip: str) -> Any:
        if not core.limiter.allow(f"pin:{ip}", 20, 600):
            raise HTTPException(429, "Too many attempts. Wait a few minutes and try again.")
        pin = P.normalize(pin_raw)
        if pin is None:
            raise HTTPException(400, "A PIN is 6 characters: digits and capital letters.")
        row = core.db.query_one("SELECT * FROM pins WHERE pin = ?", (pin,))
        now = store.now()
        if row is None:
            raise HTTPException(404, "PIN not found. Check it with your moderator.")
        if row["status"] in P.ACTIVATABLE and row["expires_at"] < now:
            raise HTTPException(410, "This PIN has expired. Ask your moderator for a new one.")
        if row["status"] not in P.ACTIVATABLE:
            msg = {
                P.REVOKED: "This PIN was revoked.",
                P.EXPIRED: "This PIN has expired. Ask your moderator for a new one.",
            }.get(row["status"], "This PIN was already used.")
            raise HTTPException(410, msg)
        return row

    @app.post("/api/public/verify")
    def verify(request: Request, body: JsonBody) -> dict:
        row = _check_pin(str(body.get("pin", ""))[:16], client_ip(request, settings))
        if not core.agent_binary.available():
            raise HTTPException(503, "The scanner is not available right now. Tell your moderator.")
        return {"ok": True, "pin": row["pin"], "filename": P.download_filename(row["pin"]),
                "expires_in": max(0, row["expires_at"] - store.now())}

    @app.get("/api/download/{pin}")
    def download(pin: str, request: Request) -> Response:
        ip = client_ip(request, settings)
        row = _check_pin(pin, ip)
        try:
            patched = core.agent_binary.patch(row["pin"], settings.api_url, core.public_key)
        except (OSError, embed.EmbedError) as e:
            log.error("agent patch failed: %s", e)
            raise HTTPException(503, "The scanner is not available right now. Tell your moderator.") from e
        now = store.now()
        with core.db.tx() as c:
            c.execute(
                "INSERT INTO downloads (pin_id, token_hash, exe_sha256, exe_size, challenges, ip, user_agent, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (row["id"], embed.token_hash(patched.token), patched.sha256, len(patched.data),
                 json.dumps([ch.to_json() for ch in patched.challenges]), ip,
                 (request.headers.get("user-agent") or "")[:300], now),
            )
            c.execute("UPDATE pins SET status = 'downloaded', downloaded_at = COALESCE(downloaded_at, ?) "
                      "WHERE id = ? AND status IN ('created','downloaded')", (now, row["id"]))
        store.add_event(core.db, row["id"], "info", "Scanner downloaded.")
        name = P.download_filename(row["pin"])
        return Response(
            patched.data,
            media_type="application/vnd.microsoft.portable-executable",
            headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"},
        )

    # -- agent ---------------------------------------------------------------

    def _agent_response(reply) -> Response:
        if reply.text:
            return Response(reply.body, status_code=reply.status, media_type="text/plain")
        return Response(reply.body, status_code=reply.status, media_type="application/octet-stream")

    @app.get("/api/agent/pubkey")
    def agent_pubkey() -> Response:
        """Server public key for agents that were not downloaded through the
        site (the normal path pins the key in the patched binary)."""
        return Response(core.public_key, media_type="text/plain")

    @app.post("/api/agent/hello")
    async def agent_hello(request: Request) -> Response:
        body = await read_body(request, 256 * 1024)
        return _agent_response(await run_in_threadpool(core.agent.hello, body, client_ip(request, settings)))

    @app.post("/api/agent/msg")
    async def agent_msg(request: Request) -> Response:
        body = await read_body(request, MAX_AGENT_BODY)
        return _agent_response(await run_in_threadpool(core.agent.message, body, client_ip(request, settings)))

    # -- moderator auth --------------------------------------------------------

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request) -> Response:
        # already signed in: straight to the panel
        if auth.session_user(core.db, request.cookies.get(auth.COOKIE_NAME)) is not None:
            return RedirectResponse("/panel", status_code=303)
        return page("login.html")

    @app.post("/api/auth/login")
    def login(request: Request, body: JsonBody) -> JSONResponse:
        ip = client_ip(request, settings)
        username = str(body.get("username", ""))[:64]
        if not core.limiter.allow(f"login:{ip}", 10, 600) or not core.limiter.allow(f"login-user:{username.lower()}", 10, 600):
            raise HTTPException(429, "Too many login attempts. Try again later.")
        uid = auth.verify_login(core.db, username, str(body.get("password", ""))[:256])
        if uid is None:
            raise HTTPException(401, "Wrong username or password.")
        remember = body.get("remember", True) is not False
        token, expires = auth.create_session(core.db, uid, ip, session_policy(settings), remember)
        resp = JSONResponse({"ok": True})
        set_session_cookie(resp, settings, token, remember, expires)
        return resp

    @app.post("/api/auth/logout")
    def logout(request: Request) -> JSONResponse:
        auth.destroy_session(core.db, request.cookies.get(auth.COOKIE_NAME))
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(auth.COOKIE_NAME, path="/", httponly=True, samesite="lax", secure=settings.secure_cookies)
        return resp

    # -- panel -----------------------------------------------------------------

    @app.get("/panel", response_class=HTMLResponse)
    def panel_page(request: Request) -> Response:
        token = request.cookies.get(auth.COOKIE_NAME)
        sess = auth.load_session(core.db, token, session_policy(settings))
        if sess is None:
            return RedirectResponse("/login", status_code=303)
        resp = page("panel.html")
        if sess.renewed and sess.remember and token:
            set_session_cookie(resp, settings, token, True, sess.expires_at)
        return resp

    @app.get("/api/panel/me")
    def me(user: User) -> dict:
        return {
            "username": user.username, "is_admin": user.is_admin, "csrf": user.csrf,
            "pin_ttl_minutes": settings.pin_ttl_minutes, "scan_extension_minutes": settings.scan_extension_minutes,
            "public_url": settings.public_url, "modscan_max_mb": settings.modscan_max_file_mb,
        }

    @app.get("/api/panel/pins")
    def list_pins(user: User, status: str = "", q: str = "", limit: int = 200) -> dict:
        sql = ("SELECT p.*, u.username AS created_by_name FROM pins p LEFT JOIN users u ON u.id = p.created_by WHERE 1=1")
        params: list[Any] = []
        if not user.is_admin:  # moderators see only the checks they created
            sql += " AND p.created_by = ?"
            params.append(user.id)
        if status:
            sql += " AND p.status = ?"
            params.append(status)
        if q:
            sql += " AND (p.pin LIKE ? OR p.note LIKE ? OR p.player_name LIKE ?)"
            params += [f"%{q[:64]}%"] * 3
        sql += " ORDER BY p.id DESC LIMIT ?"
        params.append(max(1, min(limit, 1000)))
        return {"pins": [pin_summary(r) for r in core.db.query(sql, params)], "now": store.now()}

    @app.post("/api/panel/pins")
    def create_pin(user: User, body: JsonBody) -> dict:
        ttl = settings.pin_ttl_minutes
        note = str(body.get("note", "")).strip()[:200]
        now = store.now()
        for _ in range(20):
            pin = P.generate()
            try:
                core.db.execute(
                    "INSERT INTO pins (pin, note, created_by, created_at, expires_at, status) VALUES (?, ?, ?, ?, ?, ?)",
                    (pin, note, user.id, now, now + ttl * 60, P.CREATED),
                )
                break
            except Exception:
                continue
        else:
            raise HTTPException(500, "could not allocate a PIN")
        pid = core.db.scalar("SELECT id FROM pins WHERE pin = ?", (pin,))
        store.add_event(core.db, pid, "info", f"PIN created by {user.username}.")
        return {"pin": pin, "expires_at": now + ttl * 60}

    def _pin_row(pin: str, user: Any) -> Any:
        """The PIN's row, if this user may see it: admins see every check,
        moderators only their own (others answer "not found", like a PIN that
        does not exist)."""
        p = P.normalize(pin)
        row = core.db.query_one(
            "SELECT p.*, u.username AS created_by_name FROM pins p LEFT JOIN users u ON u.id = p.created_by WHERE p.pin = ?",
            (p or "",),
        )
        if row is None or (not user.is_admin and row["created_by"] != user.id):
            raise HTTPException(404, "PIN not found")
        return row

    @app.get("/api/panel/pins/{pin}")
    def pin_detail(pin: str, user: User) -> dict:
        row = _pin_row(pin, user)
        pid = row["id"]
        results = {r["kind"]: r for r in core.db.query(
            "SELECT kind, task_id, received_at, elapsed_ms, server_ms, error, analysis, analyzed_at FROM results WHERE pin_id = ?",
            (pid,))}
        sess = core.db.query_one(
            "SELECT task_kind, challenge_state, plan_index, plan_weights, task_fraction, task_issued_at FROM sessions WHERE pin_id = ?",
            (pid,))
        stages = []
        for step in PLAN:
            r = results.get(step.kind)
            if r is None:
                state = "running" if sess and sess["task_kind"] == step.kind else "pending"
                stages.append({"kind": step.kind, "title": STAGE_TITLES.get(step.kind, step.kind), "state": state})
                continue
            entry = {"kind": step.kind, "title": STAGE_TITLES.get(step.kind, step.kind),
                     "received_at": r["received_at"], "elapsed_ms": r["elapsed_ms"]}
            if r["analysis"]:
                entry["state"] = "error" if r["error"] else "done"
                rep = json.loads(r["analysis"])
                entry["report"] = rep if user.is_admin else redact(rep)
            else:
                entry["state"] = "analyzing"
            stages.append(entry)
        # which clients the evidence of every stage points to (first, above the stages)
        client_rep = clients.report(core.db, pid, STAGE_TITLES)
        if client_rep:
            stages.insert(0, {"kind": clients.KIND, "title": clients.TITLE, "state": "done",
                              "report": client_rep if user.is_admin else redact(client_rep)})
        events = [dict(e) for e in core.db.query(
            "SELECT ts, level, code, severity, message FROM events WHERE pin_id = ? ORDER BY id", (pid,))]
        integrity = []
        for e in events:
            if e["level"] != "integrity":
                continue
            code = (e["code"] or "").split(":")[0]
            integrity.append({"severity": normalize_severity(e["severity"]) or "info",
                              "title": INTEGRITY_TITLES.get(code, code.replace("_", " ").capitalize()),
                              "detail": e["message"], "category": "integrity"})
        integrity.sort(key=lambda f: -["info", "warning", "detect"].index(f["severity"]))
        counts = {"info": 0, "warning": 0, "detect": 0}
        for s in stages:
            for f in (s.get("report") or {}).get("findings") or []:
                counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        for f in integrity:
            counts[f["severity"]] += 1
        proc = core.db.query_one("SELECT raw FROM results WHERE pin_id = ? AND kind = 'processes'", (pid,))
        now = store.now()
        running = row["status"] in (P.IN_PROGRESS, P.LOST)
        out = {
            **pin_summary(row),
            "counts": counts,
            "integrity": integrity,
            "no_game": bool(proc and proc["raw"] and no_game_instance(unpack_raw(proc["raw"]))),
            "stages": stages,
            # general facts, shown in place of the old timeline
            "overview": overview.overview(core.db, pid),
            # critical checks that broke (why the scan is an error); the
            # technical reason is for admins only
            "failures": [f if user.is_admin else {k: f[k] for k in ("kind", "title", "type")}
                         for f in scan_health.failures(core.db, pid)],
            "events": [{"ts": e["ts"], "level": e["level"], "message": e["message"]} for e in events if e["level"] != "integrity"],
            # Remaining seconds at `now` from the same model as the agent's ETA.
            "eta": eta.scan_eta(core.db, row, sess, [s.kind for s in PLAN], now) if running else None,
            "now": now,
        }
        if user.is_admin:
            out["debug"] = {**debug_info(row), "challenge": sess["challenge_state"] if sess else None}
        return out

    @app.post("/api/panel/pins/{pin}/revoke")
    def revoke(pin: str, user: User) -> dict:
        row = _pin_row(pin, user)
        if row["status"] in P.FINAL:
            raise HTTPException(409, "PIN is already final")
        core.db.execute("UPDATE pins SET status = 'revoked', finished_at = ? WHERE id = ?", (store.now(), row["id"]))
        store.add_event(core.db, row["id"], "info", f"Revoked by {user.username}.")
        return {"ok": True}

    @app.post("/api/panel/pins/{pin}/reanalyze")
    def reanalyze(pin: str, user: User) -> dict:
        row = _pin_row(pin, user)
        kinds = [r["kind"] for r in core.db.query("SELECT kind FROM results WHERE pin_id = ?", (row["id"],))]
        for k in kinds:
            core.analysis.submit(row["id"], k)
        return {"ok": True, "queued": len(kinds)}

    @app.get("/api/panel/pins/{pin}/export")
    def export(pin: str, user: Admin) -> Response:
        """Full raw dump: every check's raw data, analysis and events (admins, "Export scan" button)."""
        row = _pin_row(pin, user)
        data = {"pin": pin_summary(row), "results": {}, "events": []}
        for r in core.db.query("SELECT * FROM results WHERE pin_id = ?", (row["id"],)):
            data["results"][r["kind"]] = {
                "raw": unpack_raw(r["raw"]), "error": r["error"],
                "analysis": json.loads(r["analysis"]) if r["analysis"] else None,
            }
        data["events"] = [dict(e) for e in core.db.query("SELECT * FROM events WHERE pin_id = ? ORDER BY id", (row["id"],))]
        data["clients"] = clients.report(core.db, row["id"], STAGE_TITLES)
        return Response(json.dumps(data, indent=1, default=str), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="quirk-{row["pin"]}-report.json"'})

    # -- users -----------------------------------------------------------------

    @app.get("/api/panel/users")
    def users(user: Admin) -> dict:
        return {"users": [dict(r) for r in core.db.query("SELECT id, username, is_admin, created_at FROM users ORDER BY id")]}

    @app.post("/api/panel/users")
    def add_user(user: Admin, body: JsonBody) -> dict:
        try:
            uid = auth.create_user(core.db, str(body.get("username", "")).strip(), str(body.get("password", "")),
                                   bool(body.get("is_admin")))
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        return {"id": uid}

    @app.delete("/api/panel/users/{uid}")
    def del_user(uid: int, user: Admin) -> dict:
        if uid == user.id:
            raise HTTPException(400, "you cannot delete yourself")
        core.db.execute("DELETE FROM users WHERE id = ?", (uid,))
        return {"ok": True}

    @app.post("/api/panel/password")
    def change_password(user: User, body: JsonBody) -> dict:
        if auth.verify_login(core.db, user.username, str(body.get("current", ""))) is None:
            raise HTTPException(403, "current password is wrong")
        try:
            auth.set_password(core.db, user.id, str(body.get("new", "")))
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        return {"ok": True}

    @app.get("/healthz")
    def health() -> dict:
        return {"ok": True, "time": time.time()}

    from .modscan import register as register_mod_scanner

    register_mod_scanner(app, core, User)
    return app

