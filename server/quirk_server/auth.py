"""Moderator accounts and browser sessions.

* Passwords: Argon2id (argon2-cffi defaults).
* Sessions: random 256-bit token in an ``HttpOnly; SameSite=Lax`` cookie
  (``Secure`` behind HTTPS); only its SHA-256 is stored. "Keep me signed in"
  sessions slide: every use extends them by ``remember_days`` up to
  ``session_max_days`` after the sign-in; others expire after
  ``session_hours`` idle and use a browser-session cookie. Changing the
  password ends every session of that account.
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


#: A session's expiry is written back at most this often (not on every request).
RENEW_EVERY_SECS = 300


@dataclass(slots=True, frozen=True)
class SessionPolicy:
    idle_secs: int
    remember_secs: int
    max_secs: int

    def ttl(self, remember: bool) -> int:
        return self.remember_secs if remember else self.idle_secs


@dataclass(slots=True)
class Session:
    user: User
    remember: bool
    created_at: int
    expires_at: int
    #: Set when this request extended the session (the cookie is re-sent).
    renewed: bool = False


def create_session(db: Database, user_id: int, ip: str, policy: SessionPolicy, remember: bool) -> tuple[str, int]:
    """New session token and its expiry."""
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    expires = now + min(policy.ttl(remember), policy.max_secs)
    db.execute(
        "INSERT INTO auth_sessions (token_hash, user_id, csrf, ip, created_at, expires_at, remember, last_seen) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (_token_hash(token), user_id, secrets.token_urlsafe(24), ip, now, expires, int(remember), now),
    )
    db.execute("DELETE FROM auth_sessions WHERE expires_at < ?", (now,))
    return token, expires


def load_session(db: Database, token: str | None, policy: SessionPolicy | None = None) -> Session | None:
    """The session for ``token``; with ``policy`` an active session is also
    extended (sliding expiry, capped at ``max_secs`` after the sign-in)."""
    if not token or len(token) > 128:
        return None
    th = _token_hash(token)
    row = db.query_one(
        "SELECT u.id, u.username, u.is_admin, s.csrf, s.expires_at, s.created_at, s.remember, s.last_seen FROM auth_sessions s "
        "JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
        (th,),
    )
    now = int(time.time())
    if row is None or row["expires_at"] < now:
        return None
    sess = Session(User(row["id"], row["username"], bool(row["is_admin"]), row["csrf"]), bool(row["remember"]),
                   row["created_at"], row["expires_at"])
    if policy is not None and now - (row["last_seen"] or 0) >= RENEW_EVERY_SECS:
        new_exp = min(now + policy.ttl(sess.remember), row["created_at"] + policy.max_secs)
        db.execute("UPDATE auth_sessions SET last_seen = ?, expires_at = MAX(expires_at, ?) WHERE token_hash = ?", (now, new_exp, th))
        if new_exp > sess.expires_at:
            sess.expires_at, sess.renewed = new_exp, True
    return sess


def session_user(db: Database, token: str | None) -> User | None:
    sess = load_session(db, token)
    return sess.user if sess else None


def destroy_session(db: Database, token: str | None) -> None:
    if token:
        db.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (_token_hash(token),))


def csrf_ok(user: User, header_value: str | None) -> bool:
    return bool(header_value) and hmac.compare_digest(user.csrf, header_value)
