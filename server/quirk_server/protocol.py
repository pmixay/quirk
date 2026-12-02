"""Wire protocol shared with the Rust agent (``crates/proto``).

This module must stay byte-for-byte compatible with
``crates/proto/src/crypto.rs`` and ``crates/proto/src/msg.rs``:

* handshake: X25519 (agent ephemeral x server static), HKDF-SHA256,
  ChaCha20-Poly1305; the reply adds a server ephemeral key for forward secrecy;
* session messages: ``sid(16) | seq(u64 BE) | AEAD`` bound to direction,
  session id and sequence number;
* payloads: JSON compressed with raw DEFLATE.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import zlib
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL_VERSION = 1
HS_MAGIC = b"QRK1"
SESSION_ID_LEN = 16
SESSION_HEADER_LEN = SESSION_ID_LEN + 8
TAG_LEN = 16
MAX_MESSAGE_BYTES = 96 * 1024 * 1024


class ProtocolError(Exception):
    """Malformed, unauthenticated or oversized message."""


# ---------------------------------------------------------------------------
# Payload encoding
# ---------------------------------------------------------------------------


def encode(value: Any) -> bytes:
    raw = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()
    c = zlib.compressobj(6, zlib.DEFLATED, -15)
    return c.compress(raw) + c.flush()


def decode(data: bytes, limit: int = MAX_MESSAGE_BYTES) -> Any:
    d = zlib.decompressobj(-15)
    try:
        out = d.decompress(data, limit + 1)
    except zlib.error as e:
        raise ProtocolError(f"decompress: {e}") from e
    if len(out) > limit or d.unconsumed_tail:
        raise ProtocolError("message too large")
    try:
        return json.loads(out)
    except ValueError as e:
        raise ProtocolError(f"parse: {e}") from e


# ---------------------------------------------------------------------------
# Primitives
# ---------------------------------------------------------------------------


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _hkdf32(salt: bytes, ikm: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def _nonce(seq: int) -> bytes:
    return b"\x00\x00\x00\x00" + struct.pack(">Q", seq)


def _seal(key: bytes, seq: int, aad: bytes, plaintext: bytes) -> bytes:
    return ChaCha20Poly1305(key).encrypt(_nonce(seq), plaintext, aad)


def _open(key: bytes, seq: int, aad: bytes, ciphertext: bytes) -> bytes:
    try:
        return ChaCha20Poly1305(key).decrypt(_nonce(seq), ciphertext, aad)
    except Exception as e:  # InvalidTag
        raise ProtocolError("decryption failed") from e


def _pub_bytes(key: X25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _dh(secret: X25519PrivateKey, public: bytes) -> bytes:
    try:
        shared = secret.exchange(X25519PublicKey.from_public_bytes(public))
    except ValueError as e:  # low-order point / all-zero shared secret
        raise ProtocolError("weak key exchange") from e
    if shared == b"\x00" * 32:
        raise ProtocolError("weak key exchange")
    return shared


# ---------------------------------------------------------------------------
# Server identity
# ---------------------------------------------------------------------------


class ServerIdentity:
    def __init__(self, secret: bytes) -> None:
        self._secret = X25519PrivateKey.from_private_bytes(secret)
        self.public = _pub_bytes(self._secret.public_key())

    @classmethod
    def generate(cls) -> ServerIdentity:
        return cls(os.urandom(32))

    def secret_bytes(self) -> bytes:
        return self._secret.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )


@dataclass(slots=True, frozen=True)
class SessionKeys:
    c2s: bytes
    s2c: bytes


def _handshake_key(dh_es: bytes, e_pub: bytes, s_pub: bytes) -> bytes:
    salt = sha256(b"quirk-v1-hs" + e_pub + s_pub)
    return _hkdf32(salt, dh_es, b"quirk-v1 handshake")


def _session_keys(dh_es: bytes, dh_ee: bytes, e_pub: bytes, s_pub: bytes, f_pub: bytes, hello: bytes) -> SessionKeys:
    th = sha256(b"quirk-v1-th" + e_pub + s_pub + f_pub + sha256(hello))
    ikm = dh_es + dh_ee
    return SessionKeys(_hkdf32(th, ikm, b"quirk-v1 c2s"), _hkdf32(th, ikm, b"quirk-v1 s2c"))


class ServerHandshake:
    """Server half of the handshake: open the hello, then reply once."""

    def __init__(self, identity: ServerIdentity, body: bytes) -> None:
        if len(body) < 4 + 32 + TAG_LEN:
            raise ProtocolError("handshake too short")
        if body[:4] != HS_MAGIC:
            raise ProtocolError("bad handshake magic")
        self._e_pub = body[4:36]
        self._s_pub = identity.public
        self._dh_es = _dh(identity._secret, self._e_pub)
        self._k_hs = _handshake_key(self._dh_es, self._e_pub, self._s_pub)
        self._hello = bytes(body)
        self.plaintext = _open(self._k_hs, 0, body[:36], body[36:])

    def reply(self, plaintext: bytes) -> tuple[SessionKeys, bytes]:
        f = X25519PrivateKey.generate()
        f_pub = _pub_bytes(f.public_key())
        dh_ee = _dh(f, self._e_pub)
        keys = _session_keys(self._dh_es, dh_ee, self._e_pub, self._s_pub, f_pub, self._hello)
        ct = _seal(self._k_hs, 1, HS_MAGIC + self._e_pub + f_pub, plaintext)
        return keys, f_pub + ct


class ClientHandshake:
    """Agent half — used by tests to simulate an agent."""

    def __init__(self, server_public: bytes, hello_plaintext: bytes) -> None:
        self._e = X25519PrivateKey.generate()
        self._e_pub = _pub_bytes(self._e.public_key())
        self._s_pub = server_public
        self._dh_es = _dh(self._e, server_public)
        self._k_hs = _handshake_key(self._dh_es, self._e_pub, server_public)
        aad = HS_MAGIC + self._e_pub
        self.body = aad + _seal(self._k_hs, 0, aad, hello_plaintext)

    def finish(self, reply: bytes) -> tuple[SessionKeys, bytes]:
        if len(reply) < 32 + TAG_LEN:
            raise ProtocolError("reply too short")
        f_pub = reply[:32]
        pt = _open(self._k_hs, 1, HS_MAGIC + self._e_pub + f_pub, reply[32:])
        dh_ee = _dh(self._e, f_pub)
        return _session_keys(self._dh_es, dh_ee, self._e_pub, self._s_pub, f_pub, self.body), pt


# ---------------------------------------------------------------------------
# Session messages
# ---------------------------------------------------------------------------


def _aad(direction: bytes, sid: bytes, seq: int) -> bytes:
    return direction + sid + struct.pack(">Q", seq)


def parse_request(body: bytes) -> tuple[bytes, int, bytes]:
    if len(body) < SESSION_HEADER_LEN + TAG_LEN:
        raise ProtocolError("message too short")
    sid = bytes(body[:SESSION_ID_LEN])
    (seq,) = struct.unpack(">Q", body[SESSION_ID_LEN:SESSION_HEADER_LEN])
    return sid, seq, bytes(body[SESSION_HEADER_LEN:])


def open_request(keys: SessionKeys, sid: bytes, seq: int, ct: bytes) -> bytes:
    return _open(keys.c2s, seq, _aad(b"c2s", sid, seq), ct)


def seal_response(keys: SessionKeys, sid: bytes, seq: int, plaintext: bytes) -> bytes:
    return _seal(keys.s2c, seq, _aad(b"s2c", sid, seq), plaintext)


def seal_request(keys: SessionKeys, sid: bytes, seq: int, plaintext: bytes) -> bytes:
    """Agent side (tests)."""
    return sid + struct.pack(">Q", seq) + _seal(keys.c2s, seq, _aad(b"c2s", sid, seq), plaintext)


def open_response(keys: SessionKeys, sid: bytes, seq: int, ct: bytes) -> bytes:
    """Agent side (tests)."""
    return _open(keys.s2c, seq, _aad(b"s2c", sid, seq), ct)
