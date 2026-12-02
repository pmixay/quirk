"""Moderator sessions: "Keep me signed in", sliding expiry, cookie attributes."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from quirk_server import auth
from quirk_server.config import Settings
from quirk_server.db import Database
from quirk_server.web.app import create_app


@pytest.fixture()
def app(tmp_path: Path):
    settings = Settings(data_dir=tmp_path / "data", public_url="http://testserver", agent_exe=tmp_path / "none.exe", modrinth_enabled=False)
    app = create_app(settings)
    auth.create_user(app.state.core.db, "mod", "long-password-1", is_admin=False)
    return app


def login(client: TestClient, remember=None):
    body = {"username": "mod", "password": "long-password-1"}
    if remember is not None:
        body["remember"] = remember
    r = client.post("/api/auth/login", json=body)
    assert r.status_code == 200
    return r.headers["set-cookie"]


def test_remembered_session_cookie(app):
    with TestClient(app) as client:
        cookie = login(client).lower()
        assert "max-age=" in cookie and "httponly" in cookie and "samesite=lax" in cookie
        max_age = int(cookie.split("max-age=")[1].split(";")[0])
        assert 29 * 86400 < max_age <= 30 * 86400
        assert client.get("/api/panel/me").status_code == 200
        # already signed in: /login goes straight to the panel
        r = client.get("/login", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/panel"


def test_session_cookie_without_remember(app):
    with TestClient(app) as client:
        cookie = login(client, remember=False).lower()
        assert "max-age=" not in cookie and "expires=" not in cookie  # ends with the browser session
        assert client.get("/api/panel/me").status_code == 200


def test_sliding_expiry_and_absolute_cap(app):
    db = app.state.core.db
    with TestClient(app) as client:
        login(client)
        token = client.cookies.get(auth.COOKIE_NAME)
        th = auth._token_hash(token)
        # 20 days later (simulated): the session is still valid and gets extended
        now = int(time.time())
        db.execute("UPDATE auth_sessions SET created_at = ?, last_seen = ?, expires_at = ? WHERE token_hash = ?",
                   (now - 20 * 86400, now - 20 * 86400, now + 10 * 86400, th))
        r = client.get("/api/panel/me")
        assert r.status_code == 200 and "max-age=" in r.headers.get("set-cookie", "").lower()
        exp = db.scalar("SELECT expires_at FROM auth_sessions WHERE token_hash = ?", (th,))
        assert exp >= now + 29 * 86400
        # 89 days after sign-in it can only reach the 90-day cap
        db.execute("UPDATE auth_sessions SET created_at = ?, last_seen = ?, expires_at = ? WHERE token_hash = ?",
                   (now - 89 * 86400, now - 86400, now + 3600, th))
        assert client.get("/api/panel/me").status_code == 200
        exp = db.scalar("SELECT expires_at FROM auth_sessions WHERE token_hash = ?", (th,))
        assert exp <= now - 89 * 86400 + 90 * 86400 + 5
        # expired: signed out
        db.execute("UPDATE auth_sessions SET expires_at = ? WHERE token_hash = ?", (now - 1, th))
        assert client.get("/api/panel/me").status_code == 401
        assert client.get("/panel", follow_redirects=False).headers["location"] == "/login"


def test_writes_are_throttled(app):
    db = app.state.core.db
    with TestClient(app) as client:
        login(client)
        th = auth._token_hash(client.cookies.get(auth.COOKIE_NAME))
        before = db.scalar("SELECT last_seen FROM auth_sessions WHERE token_hash = ?", (th,))
        r = client.get("/api/panel/me")
        assert "set-cookie" not in r.headers  # renewed at most every few minutes
        assert db.scalar("SELECT last_seen FROM auth_sessions WHERE token_hash = ?", (th,)) == before


def test_logout_ends_the_session(app):
    with TestClient(app) as client:
        login(client)
        csrf = client.get("/api/panel/me").json()["csrf"]
        assert client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
        assert client.get("/api/panel/me").status_code == 401


def test_secure_cookie_follows_https(tmp_path):
    assert Settings(public_url="https://check.arbuz.lol").secure_cookies is True
    assert Settings(public_url="http://127.0.0.1:8080").secure_cookies is False
    assert Settings(public_url="http://x", secure_cookies_env="1").secure_cookies is True


def test_old_database_is_migrated(tmp_path):
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE auth_sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, csrf TEXT NOT NULL, "
                "ip TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)")
    con.commit()
    con.close()
    db = Database(path)
    cols = {r[1] for r in db.query("PRAGMA table_info(auth_sessions)")}
    assert {"remember", "last_seen"} <= cols
