"""Server settings, read from environment variables (``QUIRK_*``) and CLI flags."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env(name: str, default: str) -> str:
    return os.environ.get(f"QUIRK_{name}", default)


def _env_bool(name: str, default: bool) -> bool:
    v = os.environ.get(f"QUIRK_{name}")
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    v = os.environ.get(f"QUIRK_{name}")
    return int(v) if v else default


@dataclass(slots=True)
class Settings:
    #: Address to listen on.
    host: str = field(default_factory=lambda: _env("HOST", "0.0.0.0"))
    port: int = field(default_factory=lambda: _env_int("PORT", 8080))
    #: Directory for the database, the server key and caches.
    data_dir: Path = field(default_factory=lambda: Path(_env("DATA_DIR", "./data")))
    #: Base URL players and agents use to reach this server; patched into
    #: every downloaded agent (e.g. ``https://quirk.example.com``).
    public_url: str = field(default_factory=lambda: _env("PUBLIC_URL", "http://127.0.0.1:8080"))
    #: Release build of the agent (``quirk.exe`` from CI) that is patched per download.
    agent_exe: Path = field(default_factory=lambda: Path(_env("AGENT_EXE", "./dist/quirk.exe")))
    #: Default minutes a fresh PIN stays valid for download/activation.
    pin_ttl_minutes: int = field(default_factory=lambda: _env_int("PIN_TTL_MINUTES", 30))
    #: Maximum minutes a PIN may be configured to live.
    pin_ttl_max_minutes: int = field(default_factory=lambda: _env_int("PIN_TTL_MAX_MINUTES", 24 * 60))
    #: Agent heartbeat interval announced in the handshake.
    heartbeat_secs: int = field(default_factory=lambda: _env_int("HEARTBEAT_SECS", 10))
    #: An in-progress scan with no message for this long becomes ``lost``.
    lost_after_secs: int = field(default_factory=lambda: _env_int("LOST_AFTER_SECS", 90))
    #: Hard limit for a whole scan.
    max_scan_minutes: int = field(default_factory=lambda: _env_int("MAX_SCAN_MINUTES", 120))
    #: Moderator session lifetime.
    session_hours: int = field(default_factory=lambda: _env_int("SESSION_HOURS", 12))
    #: Mark auth cookies ``Secure`` (enable behind HTTPS).
    secure_cookies: bool = field(default_factory=lambda: _env_bool("SECURE_COOKIES", False))
    #: Trust ``X-Forwarded-For`` (only behind a reverse proxy you control).
    trust_proxy: bool = field(default_factory=lambda: _env_bool("TRUST_PROXY", False))
    #: Accept agents that were not downloaded through this server (dev only).
    allow_unpatched_agents: bool = field(default_factory=lambda: _env_bool("ALLOW_UNPATCHED_AGENTS", False))
    #: Query the Modrinth API for mods that are not in the local hash databases.
    modrinth_enabled: bool = field(default_factory=lambda: _env_bool("MODRINTH", True))
    modrinth_api: str = field(default_factory=lambda: _env("MODRINTH_API", "https://api.modrinth.com/v2"))

    @property
    def db_path(self) -> Path:
        return self.data_dir / "quirk.db"

    @property
    def key_path(self) -> Path:
        return self.data_dir / "server_key"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
