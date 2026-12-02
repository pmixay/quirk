"""Server static X25519 identity, generated on first start."""

from __future__ import annotations

import base64
import os
from pathlib import Path

from .protocol import ServerIdentity


def load_or_create_identity(path: Path) -> ServerIdentity:
    if path.exists():
        raw = path.read_bytes().strip()
        try:
            secret = base64.b64decode(raw, validate=True)
        except ValueError as e:
            raise SystemExit(f"{path}: invalid server key file") from e
        if len(secret) != 32:
            raise SystemExit(f"{path}: server key must be 32 bytes")
        return ServerIdentity(secret)

    identity = ServerIdentity.generate()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(base64.b64encode(identity.secret_bytes()) + b"\n")
    return identity


def public_key_b64(identity: ServerIdentity) -> str:
    return base64.b64encode(identity.public).decode()
