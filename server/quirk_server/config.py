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
    #: Base URL of the site players open (public page, panel).
    public_url: str = field(default_factory=lambda: _env("PUBLIC_URL", "https://check.arbuz.lol"))
    #: Base URL of the API (agents, panel/public JSON, downloads). Defaults to
    #: ``<public_url>/api``; patched into every downloaded agent.
    api_url_override: str = field(default_factory=lambda: _env("API_URL", ""))
    #: Release build of the agent (``quirk.exe`` from CI) that is patched per download.
    agent_exe: Path = field(default_factory=lambda: Path(_env("AGENT_EXE", "./dist/quirk.exe")))
    #: A PIN is valid this many minutes after creation...
    pin_ttl_minutes: int = field(default_factory=lambda: _env_int("PIN_TTL_MINUTES", 15))
    #: ...plus this many more once the scan has started; a scan still running
    #: at the deadline is stopped (partial results are kept).
    scan_extension_minutes: int = field(default_factory=lambda: _env_int("SCAN_EXTENSION_MINUTES", 15))
    #: Recency window: traces of deleting / cleaning / running from this many
    #: minutes before the PIN was created onwards count as "around the check".
    recent_window_minutes: int = field(default_factory=lambda: _env_int("RECENT_WINDOW_MINUTES", 30))
    #: Agent heartbeat interval announced in the handshake.
    heartbeat_secs: int = field(default_factory=lambda: _env_int("HEARTBEAT_SECS", 10))
    #: An in-progress scan with no message for this long becomes ``lost``.
    lost_after_secs: int = field(default_factory=lambda: _env_int("LOST_AFTER_SECS", 90))
    #: Moderator sign-in without "Keep me signed in": a browser-session cookie
    #: that expires after this many idle hours.
    session_hours: int = field(default_factory=lambda: _env_int("SESSION_HOURS", 12))
    #: With "Keep me signed in": idle days before signing in again; every use
    #: of the panel extends it...
    remember_days: int = field(default_factory=lambda: _env_int("REMEMBER_DAYS", 30))
    #: ...but never beyond this many days after the sign-in.
    session_max_days: int = field(default_factory=lambda: _env_int("SESSION_MAX_DAYS", 90))
    #: ``Secure`` auth cookies: "1"/"0", or empty to follow the site URL (https).
    secure_cookies_env: str = field(default_factory=lambda: _env("SECURE_COOKIES", ""))
    #: Trust ``X-Forwarded-For`` (only behind a reverse proxy you control).
    trust_proxy: bool = field(default_factory=lambda: _env_bool("TRUST_PROXY", False))
    #: Accept agents that were not downloaded through this server (dev only).
    allow_unpatched_agents: bool = field(default_factory=lambda: _env_bool("ALLOW_UNPATCHED_AGENTS", False))
    #: Query the Modrinth API for mods that are not in the local hash databases.
    modrinth_enabled: bool = field(default_factory=lambda: _env_bool("MODRINTH", True))
    modrinth_api: str = field(default_factory=lambda: _env("MODRINTH_API", "https://api.modrinth.com/v2"))
    #: Upload mods the server cannot identify by hash during a scan, for deep
    #: analysis of their bytes (docs/mod-upload.md).
    uploads_enabled: bool = field(default_factory=lambda: _env_bool("UPLOADS", True))
    #: Largest jar a scan uploads, and the total per scan.
    upload_max_file_mb: int = field(default_factory=lambda: _env_int("UPLOAD_MAX_FILE_MB", 32))
    upload_max_scan_mb: int = field(default_factory=lambda: _env_int("UPLOAD_MAX_SCAN_MB", 256))
    #: File data per upload task (several tasks when needed); clamped below the
    #: agent message cap.
    upload_max_task_mb: int = field(default_factory=lambda: _env_int("UPLOAD_MAX_TASK_MB", 32))
    #: Uploaded bytes are deleted this many days after their last use (the
    #: analysis results are kept).
    upload_retention_days: int = field(default_factory=lambda: _env_int("UPLOAD_RETENTION_DAYS", 30))
    #: Panel mod scanner: largest file a moderator can upload.
    modscan_max_file_mb: int = field(default_factory=lambda: _env_int("MODSCAN_MAX_FILE_MB", 50))

    @property
    def uploads_dir(self) -> Path:
        return self.data_dir / "uploads"

    @property
    def secure_cookies(self) -> bool:
        v = self.secure_cookies_env.strip().lower()
        if v:
            return v in {"1", "true", "yes", "on"}
        return self.public_url.lower().startswith("https://")

    @property
    def api_url(self) -> str:
        return (self.api_url_override or self.public_url.rstrip("/") + "/api").rstrip("/")

    @property
    def db_path(self) -> Path:
        return self.data_dir / "quirk.db"

    @property
    def key_path(self) -> Path:
        return self.data_dir / "server_key"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
