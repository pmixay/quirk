//! Shared wire protocol for quirk.
//!
//! * [`pin`] – PIN format (6 chars, `0-9A-Z`).
//! * [`embed`] – the configuration slot the server patches into each
//!   downloaded agent binary (PIN, per-download token, server URL and key).
//! * [`crypto`] – X25519 / HKDF-SHA256 / ChaCha20-Poly1305 channel used for
//!   every agent <-> server message, independent of TLS.
//! * [`msg`] – handshake, task and result messages.
//! * [`probe`] – exchange with the JVM probe injected into the game process.
//! * [`vm`] – raw evidence of the virtual machine check.

pub mod b64;
pub mod crypto;
#[cfg(feature = "embed")]
pub mod embed;
pub mod msg;
pub mod pin;
pub mod probe;
pub mod vm;

/// Bumped whenever the wire format changes incompatibly.
pub const PROTOCOL_VERSION: u32 = 1;

/// Product name used in user-agent strings, file names and labels.
pub const PRODUCT: &str = "quirk";
