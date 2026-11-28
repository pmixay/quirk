"""Moderator accounts and browser sessions.

* Passwords: Argon2id (argon2-cffi defaults).
* Sessions: random 256-bit token in an ``HttpOnly; SameSite=Strict`` cookie;
  only its SHA-256 is stored.
* CSRF: every state-changing panel request must echo the per-session token in
  the ``X-CSRF-Token`` header (the panel JS reads it from ``/api/panel/me``).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import time
from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from .db import Database

COOKIE_NAME = "quirk_session"
_hasher = PasswordHasher()
# Verified against when the user does not exist, so timing doesn't reveal it.
_DUMMY_HASH = _hasher.hash(secrets.token_hex(16))


@dataclass(slots=True, frozen=True)
class User:
    id: int
    username: str
    is_admin: bool
    csrf: str


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def validate_new_password(password: str) -> str | None:
    if len(password) < 10:
        return "password must be at least 10 characters"
    if len(password) > 256:
        return "password too long"
    return None


def validate_username(username: str) -> str | None:
    if not (2 <= len(username) <= 32) or not all(c.isalnum() or c in "._-" for c in username):
        return "username must be 2-32 characters: letters, digits, . _ -"
    return None


def create_user(db: Database, username: str, password: str, is_admin: bool = False) -> int:
    for err in (validate_username(username), validate_new_password(password)):
        if err:
            raise ValueError(err)
    try:
        cur = db.execute(
            "INSERT INTO users (username, password_hash, is_admin, created_at) VALUES (?, ?, ?, ?)",
            (username, hash_password(password), int(is_admin), int(time.time())),
        )
    except sqlite3.IntegrityError as e:
        raise ValueError("username already exists") from e
    return int(cur.lastrowid)


def set_password(db: Database, user_id: int, password: str) -> None:
    err = validate_new_password(password)
    if err:
        raise ValueError(err)
    with db.tx() as c:
        c.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(password), user_id))
        c.execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))


def verify_login(db: Database, username: str, password: str) -> int | None:
    row = db.query_one("SELECT id, password_hash FROM users WHERE username = ?", (username,))
    stored = row["password_hash"] if row else _DUMMY_HASH
    try:
        _hasher.verify(stored, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return None
    if row is None:
        return None
    if _hasher.check_needs_rehash(stored):
        db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(password), row["id"]))
    return int(row["id"])


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(db: Database, user_id: int, ip: str, hours: int) -> str:
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    db.execute(
        "INSERT INTO auth_sessions (token_hash, user_id, csrf, ip, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
        (_token_hash(token), user_id, secrets.token_urlsafe(24), ip, now, now + hours * 3600),
    )
    db.execute("DELETE FROM auth_sessions WHERE expires_at < ?", (now,))
    return token


def session_user(db: Database, token: str | None) -> User | None:
    if not token or len(token) > 128:
        return None
    row = db.query_one(
        "SELECT u.id, u.username, u.is_admin, s.csrf, s.expires_at FROM auth_sessions s "
        "JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
        (_token_hash(token),),
    )
    if row is None or row["expires_at"] < time.time():
        return None
    return User(row["id"], row["username"], bool(row["is_admin"]), row["csrf"])


def destroy_session(db: Database, token: str | None) -> None:
    if token:
        db.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (_token_hash(token),))


def csrf_ok(user: User, header_value: str | None) -> bool:
    return bool(header_value) and hmac.compare_digest(user.csrf, header_value)
