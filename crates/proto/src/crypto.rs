//! Application-layer encryption between agent and server.
//!
//! The channel is encrypted end to end independently of TLS, so a proxy,
//! TLS-intercepting antivirus or a player-controlled MITM can neither read nor
//! alter scan data. The agent knows the server's static X25519 public key
//! (patched into the binary at download time).
//!
//! Handshake:
//! 1. Agent: ephemeral key `e`, `dh_es = DH(e, S)`, `k_hs = HKDF(dh_es)`.
//!    Sends `"QRK1" | e_pub | AEAD(k_hs, n=0, hello)`.
//! 2. Server: decrypts with `S`, creates ephemeral `f`, `dh_ee = DH(f, e)`.
//!    Session keys `c2s`, `s2c` = HKDF(dh_es || dh_ee, transcript hash).
//!    Replies `f_pub | AEAD(k_hs, n=1, server_hello)`.
//!
//! Only the holder of the server's static secret can produce a valid reply,
//! which authenticates the server to the agent. Session messages carry a
//! 16-byte session id and a strictly increasing 64-bit sequence number which
//! is bound into the nonce and the AEAD associated data, so captured messages
//! can't be replayed, reordered or moved to another session.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

pub const HS_MAGIC: &[u8; 4] = b"QRK1";
pub const SESSION_ID_LEN: usize = 16;
pub const SESSION_HEADER_LEN: usize = SESSION_ID_LEN + 8;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("message too short")]
    Truncated,
    #[error("bad handshake magic")]
    BadMagic,
    #[error("weak or invalid key exchange")]
    WeakKey,
    #[error("decryption failed")]
    Decrypt,
}

pub type SessionId = [u8; SESSION_ID_LEN];

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    fill_random(&mut b);
    b
}

/// Fills `buf` from the operating system's CSPRNG.
pub fn fill_random(buf: &mut [u8]) {
    getrandom::fill(buf).expect("operating system random number generator unavailable");
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// The server's long-term identity.
pub struct ServerIdentity {
    secret: StaticSecret,
    public: PublicKey,
}

impl ServerIdentity {
    pub fn generate() -> Self {
        Self::from_secret(random_bytes::<32>())
    }

    pub fn from_secret(bytes: [u8; 32]) -> Self {
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    pub fn secret_bytes(&self) -> [u8; 32] {
        self.secret.to_bytes()
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        *self.public.as_bytes()
    }
}

#[derive(Clone)]
pub struct SessionKeys {
    pub c2s: [u8; 32],
    pub s2c: [u8; 32],
}

fn hkdf32(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out).expect("32 bytes is a valid HKDF length");
    out
}

fn handshake_key(dh_es: &[u8; 32], e_pub: &[u8; 32], s_pub: &[u8; 32]) -> [u8; 32] {
    let mut salt = Sha256::new();
    salt.update(b"quirk-v1-hs");
    salt.update(e_pub);
    salt.update(s_pub);
    hkdf32(&salt.finalize(), dh_es, b"quirk-v1 handshake")
}

fn session_keys(
    dh_es: &[u8; 32],
    dh_ee: &[u8; 32],
    e_pub: &[u8; 32],
    s_pub: &[u8; 32],
    f_pub: &[u8; 32],
    hello_body: &[u8],
) -> SessionKeys {
    let mut th = Sha256::new();
    th.update(b"quirk-v1-th");
    th.update(e_pub);
    th.update(s_pub);
    th.update(f_pub);
    th.update(Sha256::digest(hello_body));
    let th = th.finalize();
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(dh_es);
    ikm[32..].copy_from_slice(dh_ee);
    SessionKeys {
        c2s: hkdf32(&th, &ikm, b"quirk-v1 c2s"),
        s2c: hkdf32(&th, &ikm, b"quirk-v1 s2c"),
    }
}

fn nonce(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&seq.to_be_bytes());
    n
}

fn seal(key: &[u8; 32], seq: u64, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(&nonce(seq).into(), Payload { msg: plaintext, aad })
        .expect("chacha20poly1305 encryption cannot fail for in-memory buffers")
}

fn open(key: &[u8; 32], seq: u64, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(&nonce(seq).into(), Payload { msg: ciphertext, aad })
        .map_err(|_| CryptoError::Decrypt)
}

fn dh(secret: &StaticSecret, public: &PublicKey) -> Result<[u8; 32], CryptoError> {
    let shared = secret.diffie_hellman(public);
    if !shared.was_contributory() {
        return Err(CryptoError::WeakKey);
    }
    Ok(*shared.as_bytes())
}

// ---------------------------------------------------------------------------
// Client side
// ---------------------------------------------------------------------------

pub struct ClientHandshake {
    e: StaticSecret,
    e_pub: [u8; 32],
    s_pub: [u8; 32],
    dh_es: [u8; 32],
    k_hs: [u8; 32],
    hello_body: Vec<u8>,
}

impl ClientHandshake {
    /// Starts a handshake and returns the request body for the hello message.
    pub fn start(server_public: [u8; 32], hello_plaintext: &[u8]) -> Result<(Self, Vec<u8>), CryptoError> {
        Self::start_with(random_bytes::<32>(), server_public, hello_plaintext)
    }

    /// Deterministic variant (fixed ephemeral secret) for known-answer tests.
    fn start_with(ephemeral: [u8; 32], server_public: [u8; 32], hello_plaintext: &[u8]) -> Result<(Self, Vec<u8>), CryptoError> {
        let e = StaticSecret::from(ephemeral);
        let e_pub = *PublicKey::from(&e).as_bytes();
        let dh_es = dh(&e, &PublicKey::from(server_public))?;
        let k_hs = handshake_key(&dh_es, &e_pub, &server_public);

        let mut aad = Vec::with_capacity(36);
        aad.extend_from_slice(HS_MAGIC);
        aad.extend_from_slice(&e_pub);
        let ct = seal(&k_hs, 0, &aad, hello_plaintext);

        let mut body = Vec::with_capacity(36 + ct.len());
        body.extend_from_slice(HS_MAGIC);
        body.extend_from_slice(&e_pub);
        body.extend_from_slice(&ct);

        let hs = Self { e, e_pub, s_pub: server_public, dh_es, k_hs, hello_body: body.clone() };
        Ok((hs, body))
    }

    /// Verifies and decrypts the server reply, returning the session keys and
    /// the reply plaintext.
    pub fn finish(self, reply: &[u8]) -> Result<(SessionKeys, Vec<u8>), CryptoError> {
        if reply.len() < 32 + 16 {
            return Err(CryptoError::Truncated);
        }
        let f_pub: [u8; 32] = reply[..32].try_into().unwrap();
        let mut aad = Vec::with_capacity(68);
        aad.extend_from_slice(HS_MAGIC);
        aad.extend_from_slice(&self.e_pub);
        aad.extend_from_slice(&f_pub);
        let pt = open(&self.k_hs, 1, &aad, &reply[32..])?;
        let dh_ee = dh(&self.e, &PublicKey::from(f_pub))?;
        let keys = session_keys(&self.dh_es, &dh_ee, &self.e_pub, &self.s_pub, &f_pub, &self.hello_body);
        Ok((keys, pt))
    }
}

// ---------------------------------------------------------------------------
// Server side
// ---------------------------------------------------------------------------

pub struct ServerHandshake {
    e_pub: [u8; 32],
    s_pub: [u8; 32],
    dh_es: [u8; 32],
    k_hs: [u8; 32],
    hello_hash_src: Vec<u8>,
}

impl ServerHandshake {
    /// Decrypts a hello request body.
    pub fn open_hello(identity: &ServerIdentity, body: &[u8]) -> Result<(Self, Vec<u8>), CryptoError> {
        if body.len() < 4 + 32 + 16 {
            return Err(CryptoError::Truncated);
        }
        if &body[..4] != HS_MAGIC {
            return Err(CryptoError::BadMagic);
        }
        let e_pub: [u8; 32] = body[4..36].try_into().unwrap();
        let dh_es = dh(&identity.secret, &PublicKey::from(e_pub))?;
        let s_pub = identity.public_bytes();
        let k_hs = handshake_key(&dh_es, &e_pub, &s_pub);
        let pt = open(&k_hs, 0, &body[..36], &body[36..])?;
        Ok((Self { e_pub, s_pub, dh_es, k_hs, hello_hash_src: body.to_vec() }, pt))
    }

    /// Produces the reply body and the session keys.
    pub fn reply(self, plaintext: &[u8]) -> Result<(SessionKeys, Vec<u8>), CryptoError> {
        self.reply_with(random_bytes::<32>(), plaintext)
    }

    /// Deterministic variant (fixed ephemeral secret) for known-answer tests.
    fn reply_with(self, ephemeral: [u8; 32], plaintext: &[u8]) -> Result<(SessionKeys, Vec<u8>), CryptoError> {
        let f = StaticSecret::from(ephemeral);
        let f_pub = *PublicKey::from(&f).as_bytes();
        let dh_ee = dh(&f, &PublicKey::from(self.e_pub))?;
        let keys = session_keys(&self.dh_es, &dh_ee, &self.e_pub, &self.s_pub, &f_pub, &self.hello_hash_src);

        let mut aad = Vec::with_capacity(68);
        aad.extend_from_slice(HS_MAGIC);
        aad.extend_from_slice(&self.e_pub);
        aad.extend_from_slice(&f_pub);
        let ct = seal(&self.k_hs, 1, &aad, plaintext);
        let mut body = Vec::with_capacity(32 + ct.len());
        body.extend_from_slice(&f_pub);
        body.extend_from_slice(&ct);
        Ok((keys, body))
    }

    /// Encrypts a rejection that the agent can authenticate (no session).
    pub fn reject(self, plaintext: &[u8]) -> Vec<u8> {
        // A rejection still runs the full reply so the agent can verify it.
        match self.reply(plaintext) {
            Ok((_, body)) => body,
            Err(_) => Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Session messages
// ---------------------------------------------------------------------------

fn session_aad(dir: &[u8; 3], sid: &SessionId, seq: u64) -> [u8; 3 + SESSION_HEADER_LEN] {
    let mut aad = [0u8; 3 + SESSION_HEADER_LEN];
    aad[..3].copy_from_slice(dir);
    aad[3..3 + SESSION_ID_LEN].copy_from_slice(sid);
    aad[3 + SESSION_ID_LEN..].copy_from_slice(&seq.to_be_bytes());
    aad
}

/// Agent -> server request body: `sid | seq | AEAD(c2s, seq, plaintext)`.
pub fn seal_request(keys: &SessionKeys, sid: &SessionId, seq: u64, plaintext: &[u8]) -> Vec<u8> {
    let ct = seal(&keys.c2s, seq, &session_aad(b"c2s", sid, seq), plaintext);
    let mut body = Vec::with_capacity(SESSION_HEADER_LEN + ct.len());
    body.extend_from_slice(sid);
    body.extend_from_slice(&seq.to_be_bytes());
    body.extend_from_slice(&ct);
    body
}

/// Splits a request body into `(session id, seq, ciphertext)` so the server
/// can look up the session keys before decrypting.
pub fn parse_request(body: &[u8]) -> Result<(SessionId, u64, &[u8]), CryptoError> {
    if body.len() < SESSION_HEADER_LEN + 16 {
        return Err(CryptoError::Truncated);
    }
    let sid: SessionId = body[..SESSION_ID_LEN].try_into().unwrap();
    let seq = u64::from_be_bytes(body[SESSION_ID_LEN..SESSION_HEADER_LEN].try_into().unwrap());
    Ok((sid, seq, &body[SESSION_HEADER_LEN..]))
}

pub fn open_request(keys: &SessionKeys, sid: &SessionId, seq: u64, ct: &[u8]) -> Result<Vec<u8>, CryptoError> {
    open(&keys.c2s, seq, &session_aad(b"c2s", sid, seq), ct)
}

/// Server -> agent response body (bound to the request's seq).
pub fn seal_response(keys: &SessionKeys, sid: &SessionId, seq: u64, plaintext: &[u8]) -> Vec<u8> {
    seal(&keys.s2c, seq, &session_aad(b"s2c", sid, seq), plaintext)
}

pub fn open_response(keys: &SessionKeys, sid: &SessionId, seq: u64, ct: &[u8]) -> Result<Vec<u8>, CryptoError> {
    open(&keys.s2c, seq, &session_aad(b"s2c", sid, seq), ct)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_exchange() {
        let server = ServerIdentity::generate();
        let (client, hello) = ClientHandshake::start(server.public_bytes(), b"hello").unwrap();
        let (hs, pt) = ServerHandshake::open_hello(&server, &hello).unwrap();
        assert_eq!(pt, b"hello");
        let (skeys, reply) = hs.reply(b"welcome").unwrap();
        let (ckeys, pt) = client.finish(&reply).unwrap();
        assert_eq!(pt, b"welcome");
        assert_eq!(skeys.c2s, ckeys.c2s);
        assert_eq!(skeys.s2c, ckeys.s2c);
        assert_ne!(skeys.c2s, skeys.s2c);

        let sid = random_bytes::<16>();
        let req = seal_request(&ckeys, &sid, 7, b"result");
        let (rsid, seq, ct) = parse_request(&req).unwrap();
        assert_eq!((rsid, seq), (sid, 7));
        assert_eq!(open_request(&skeys, &sid, seq, ct).unwrap(), b"result");
        // Replaying under a different seq or session must fail.
        assert!(open_request(&skeys, &sid, 8, ct).is_err());
        assert!(open_request(&skeys, &random_bytes::<16>(), 7, ct).is_err());

        let resp = seal_response(&skeys, &sid, 7, b"next");
        assert_eq!(open_response(&ckeys, &sid, 7, &resp).unwrap(), b"next");
        assert!(open_response(&ckeys, &sid, 6, &resp).is_err());
    }

    /// Known-answer vector shared with the Python server
    /// (`server/quirk_server/protocol.py` yields the same bytes for the same
    /// fixed secrets). A crypto-crate upgrade must not change any of these.
    #[test]
    fn known_answer_vector() {
        let server = ServerIdentity::from_secret([0x11; 32]);
        assert_eq!(hex::encode(server.public_bytes()), "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13");
        let (client, hello) = ClientHandshake::start_with([0x22; 32], server.public_bytes(), b"hello").unwrap();
        assert_eq!(
            hex::encode(&hello),
            "51524b310faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20ad60c346f2c9c59000e4c49c113d6cce98935a1112"
        );
        let (hs, pt) = ServerHandshake::open_hello(&server, &hello).unwrap();
        assert_eq!(pt, b"hello");
        let (keys, reply) = hs.reply_with([0x33; 32], b"welcome").unwrap();
        assert_eq!(
            hex::encode(&reply),
            "7b0d47d93427f8311160781c7c733fd89f88970aef490d8aa0ee19a4cb8a1b14d6fb08a0a74dac95a302e020be147ebc30c263e096e333"
        );
        assert_eq!(hex::encode(keys.c2s), "fa3f7b74d53ee916924b3dbb97ccedf4f9d67722d2ff028202bb77905bc1c1d0");
        assert_eq!(hex::encode(keys.s2c), "12b76f274c5a68e4d29b8af5aa70f89342dce309e7c8197a8a1269d52c3bcfa1");
        let (ckeys, welcome) = client.finish(&reply).unwrap();
        assert_eq!(welcome, b"welcome");
        assert_eq!((ckeys.c2s, ckeys.s2c), (keys.c2s, keys.s2c));
        let sid = [0x44u8; 16];
        assert_eq!(
            hex::encode(seal_request(&keys, &sid, 7, b"result")),
            "444444444444444444444444444444440000000000000007c9856ff510e7f9be9ac81d2c123c2c1365d3f0c7ef03"
        );
        assert_eq!(hex::encode(seal_response(&keys, &sid, 7, b"next")), "f36fbe3d0e932862421c9d57564b3ad35cc2d1fa");
        assert_eq!(crate::b64::encode(&[0xfb, 0xff, 0x00, 0x10]), "+/8AEA==");
        assert_eq!(crate::b64::decode("+/8AEA=="), Some(vec![0xfb, 0xff, 0x00, 0x10]));
    }

    #[test]
    fn wrong_server_key_rejected() {
        let server = ServerIdentity::generate();
        let other = ServerIdentity::generate();
        let (_c, hello) = ClientHandshake::start(other.public_bytes(), b"hello").unwrap();
        assert_eq!(ServerHandshake::open_hello(&server, &hello).err(), Some(CryptoError::Decrypt));
    }

    #[test]
    fn tampered_hello_rejected() {
        let server = ServerIdentity::generate();
        let (_c, mut hello) = ClientHandshake::start(server.public_bytes(), b"hello").unwrap();
        let last = hello.len() - 1;
        hello[last] ^= 1;
        assert!(ServerHandshake::open_hello(&server, &hello).is_err());
    }
}
