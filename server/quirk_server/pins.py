"""PIN format and lifecycle.

A PIN is exactly six characters from ``0-9A-Z`` (e.g. ``A8SJ3X``). Generated
PINs skip the look-alike characters ``0 O 1 I``; validation accepts all 36.

Lifecycle (``pins.status``)::

    created ──download──▶ downloaded ──agent connects──▶ in_progress ──▶ finished
       │                      │                              │  ▲
       └──── expires_at ──────┴──▶ expired                   ▼  │ (agent resumes)
                                                            lost ──▶ failed (timeout)
    any non-final state ──moderator──▶ revoked
    in_progress ──agent abort / protocol violation──▶ failed
"""

from __future__ import annotations

import re
import secrets

PIN_LEN = 6
PIN_GEN_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
_PIN_RE = re.compile(r"^[0-9A-Z]{6}$")

CREATED = "created"
DOWNLOADED = "downloaded"
IN_PROGRESS = "in_progress"
FINISHED = "finished"
LOST = "lost"
FAILED = "failed"
EXPIRED = "expired"
REVOKED = "revoked"

STATUS_LABELS = {
    CREATED: "Not activated",
    DOWNLOADED: "Downloaded",
    IN_PROGRESS: "In progress",
    FINISHED: "Finished",
    LOST: "Connection lost",
    FAILED: "Failed",
    EXPIRED: "Expired",
    REVOKED: "Revoked",
}

#: States in which the player may still download the agent and activate it.
ACTIVATABLE = frozenset({CREATED, DOWNLOADED})
#: States with an agent session that may still send data.
LIVE = frozenset({IN_PROGRESS, LOST})
#: States that never change again.
FINAL = frozenset({FINISHED, FAILED, EXPIRED, REVOKED})


def is_valid(pin: str) -> bool:
    return bool(_PIN_RE.match(pin))


def normalize(value: str | None) -> str | None:
    if not value:
        return None
    s = value.strip().replace(" ", "").replace("-", "").upper()
    return s if is_valid(s) else None


def generate() -> str:
    return "".join(secrets.choice(PIN_GEN_ALPHABET) for _ in range(PIN_LEN))


def download_filename(pin: str) -> str:
    return f"quirk-{pin}.exe"
