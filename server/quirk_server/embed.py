"""Per-download patching of the agent binary.

Mirrors ``crates/proto/src/embed.rs``: the release ``quirk.exe`` contains a
1024-byte slot that starts with :data:`MARKER`. For every download we write
``len (u16 LE) | JSON payload`` after the marker. The payload binds the copy
to one PIN (``pin`` + random ``token``) and tells the agent where to connect
(``url`` + server public key ``pk``).

At download time we also precompute a few *binary challenges*: random byte
ranges of the exact file we served, hashed with a nonce. During the session the
agent must hash the same ranges of its own executable; a patched or rebuilt
agent fails unless it carries a pristine copy around.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import struct
import threading
from dataclasses import dataclass
from pathlib import Path

MARKER = b"\x00QUIRK-EMBED-SLOT-v1\x7f\x13\x37\xc4\x9e\x05\x6b\xd2\x81\x2a\xf0\x5a"
MARKER_LEN = 32
SLOT_SIZE = 1024
HEADER_LEN = MARKER_LEN + 2
MAX_PAYLOAD = SLOT_SIZE - HEADER_LEN

assert len(MARKER) == MARKER_LEN


class EmbedError(Exception):
    pass


def find_slot(exe: bytes) -> int:
    first = exe.find(MARKER)
    if first < 0:
        raise EmbedError("embed marker not found in agent binary")
    if exe.find(MARKER, first + 1) >= 0:
        raise EmbedError("embed marker found more than once in agent binary")
    if first + SLOT_SIZE > len(exe):
        raise EmbedError("embed slot truncated")
    return first


def encode_slot(payload: dict) -> bytes:
    data = json.dumps(payload, separators=(",", ":")).encode()
    if len(data) > MAX_PAYLOAD:
        raise EmbedError(f"embed payload too large ({len(data)} bytes)")
    slot = MARKER + struct.pack("<H", len(data)) + data
    return slot + b"\x00" * (SLOT_SIZE - len(slot))


def decode_slot(slot: bytes) -> dict | None:
    (length,) = struct.unpack("<H", slot[MARKER_LEN:HEADER_LEN])
    if length == 0:
        return None
    return json.loads(slot[HEADER_LEN : HEADER_LEN + length])


@dataclass(slots=True, frozen=True)
class Challenge:
    nonce: bytes
    ranges: list[tuple[int, int]]
    expected_hex: str

    def to_json(self) -> dict:
        return {"nonce": base64.b64encode(self.nonce).decode(), "ranges": self.ranges, "expected": self.expected_hex}

    @classmethod
    def from_json(cls, d: dict) -> Challenge:
        return cls(base64.b64decode(d["nonce"]), [tuple(r) for r in d["ranges"]], d["expected"])

    def wire(self) -> dict:
        """The part sent to the agent (no expected answer)."""
        return {"nonce": base64.b64encode(self.nonce).decode(), "ranges": [list(r) for r in self.ranges]}


def challenge_digest(exe: bytes, nonce: bytes, ranges: list[tuple[int, int]]) -> str:
    h = hashlib.sha256(nonce)
    for off, length in ranges:
        h.update(exe[off : off + length])
    return h.hexdigest()


def make_challenges(exe: bytes, slot_offset: int, count: int = 4, ranges_per: int = 8) -> list[Challenge]:
    out = []
    size = len(exe)
    for _ in range(count):
        ranges: list[tuple[int, int]] = []
        # Always cover the slot so the token is part of the proof.
        ranges.append((slot_offset, SLOT_SIZE))
        for _ in range(ranges_per - 1):
            length = secrets.randbelow(60 * 1024) + 4096
            off = secrets.randbelow(max(1, size - length))
            ranges.append((off, length))
        secrets.SystemRandom().shuffle(ranges)
        nonce = os.urandom(16)
        out.append(Challenge(nonce, ranges, challenge_digest(exe, nonce, ranges)))
    return out


@dataclass(slots=True)
class PatchedAgent:
    data: bytes
    sha256: str
    token: str
    challenges: list[Challenge]


class AgentBinary:
    """Caches the release binary and re-reads it when the file changes."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._sig: tuple[int, int] | None = None
        self._data = b""
        self._offset = 0

    def _load(self) -> tuple[bytes, int]:
        st = self.path.stat()
        sig = (st.st_mtime_ns, st.st_size)
        with self._lock:
            if sig != self._sig:
                data = self.path.read_bytes()
                offset = find_slot(data)
                if decode_slot(data[offset : offset + SLOT_SIZE]) is not None:
                    raise EmbedError("agent binary is already patched; use the unmodified CI build")
                self._data, self._offset, self._sig = data, offset, sig
            return self._data, self._offset

    def available(self) -> bool:
        try:
            self._load()
            return True
        except (OSError, EmbedError):
            return False

    def status(self) -> str:
        try:
            data, _ = self._load()
            return f"ok ({len(data) // 1024} KiB, sha256 {hashlib.sha256(data).hexdigest()[:16]}…)"
        except FileNotFoundError:
            return f"missing: {self.path}"
        except (OSError, EmbedError) as e:
            return f"error: {e}"

    def patch(self, pin: str, public_url: str, server_pk_b64: str) -> PatchedAgent:
        base, offset = self._load()
        token = base64.b64encode(os.urandom(32)).decode()
        slot = encode_slot({"v": 1, "pin": pin, "token": token, "url": public_url.rstrip("/"), "pk": server_pk_b64})
        data = base[:offset] + slot + base[offset + SLOT_SIZE :]
        return PatchedAgent(data, hashlib.sha256(data).hexdigest(), token, make_challenges(data, offset))


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
