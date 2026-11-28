//! Per-download configuration slot.
//!
//! The agent binary contains one fixed-size static region that starts with
//! [`MARKER`] followed by zeros. When a player downloads the agent with a valid
//! PIN, the server copies the release binary, finds the marker and writes a
//! small JSON payload right after it:
//!
//! ```text
//! | MARKER (32 bytes) | len: u16 LE | payload (len bytes) | zero padding |
//! ```
//!
//! The payload carries the PIN, a random per-download token, the server URL
//! and the server's static X25519 public key, so the agent needs no
//! configuration and every download is bound to exactly one PIN.

use serde::{Deserialize, Serialize};

/// Total size of the slot including the marker.
pub const SLOT_SIZE: usize = 1024;
pub const MARKER_LEN: usize = 32;
const HEADER_LEN: usize = MARKER_LEN + 2;
pub const MAX_PAYLOAD: usize = SLOT_SIZE - HEADER_LEN;

/// Unique byte string that identifies the slot inside the executable.
pub const MARKER: [u8; MARKER_LEN] = *b"\x00QUIRK-EMBED-SLOT-v1\x7f\x13\x37\xc4\x9e\x05\x6b\xd2\x81\x2a\xf0\x5a";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EmbedPayload {
    /// Format version of the payload.
    pub v: u32,
    pub pin: String,
    /// Random per-download token (base64, 32 bytes).
    pub token: String,
    /// Server base URL, e.g. `https://quirk.example.com`.
    pub url: String,
    /// Server static X25519 public key (base64, 32 bytes).
    pub pk: String,
}

#[derive(Debug, thiserror::Error)]
pub enum EmbedError {
    #[error("embed marker not found in agent binary")]
    MarkerNotFound,
    #[error("embed marker found {0} times in agent binary (expected exactly once)")]
    MarkerNotUnique(usize),
    #[error("embed payload too large ({0} bytes)")]
    TooLarge(usize),
    #[error("embed slot truncated")]
    Truncated,
}

/// Serializes `payload` into a full slot image (marker included).
pub fn encode_slot(payload: &EmbedPayload) -> Result<Vec<u8>, EmbedError> {
    let json = serde_json::to_vec(payload).expect("payload serializes");
    if json.len() > MAX_PAYLOAD {
        return Err(EmbedError::TooLarge(json.len()));
    }
    let mut slot = vec![0u8; SLOT_SIZE];
    slot[..MARKER_LEN].copy_from_slice(&MARKER);
    slot[MARKER_LEN..HEADER_LEN].copy_from_slice(&(json.len() as u16).to_le_bytes());
    slot[HEADER_LEN..HEADER_LEN + json.len()].copy_from_slice(&json);
    Ok(slot)
}

/// Parses a slot image. Returns `Ok(None)` for an unpatched (all zero) slot.
pub fn decode_slot(slot: &[u8]) -> Result<Option<EmbedPayload>, EmbedError> {
    if slot.len() < HEADER_LEN {
        return Err(EmbedError::Truncated);
    }
    let len = u16::from_le_bytes([slot[MARKER_LEN], slot[MARKER_LEN + 1]]) as usize;
    if len == 0 {
        return Ok(None);
    }
    if len > MAX_PAYLOAD || HEADER_LEN + len > slot.len() {
        return Err(EmbedError::Truncated);
    }
    Ok(serde_json::from_slice(&slot[HEADER_LEN..HEADER_LEN + len]).ok())
}

/// Finds the unique offset of the slot inside an executable image.
pub fn find_slot(exe: &[u8]) -> Result<usize, EmbedError> {
    let mut found = None;
    let mut count = 0usize;
    let mut start = 0usize;
    while let Some(pos) = find(&exe[start..], &MARKER) {
        let abs = start + pos;
        count += 1;
        found.get_or_insert(abs);
        start = abs + 1;
    }
    match (found, count) {
        (None, _) => Err(EmbedError::MarkerNotFound),
        (Some(off), 1) => {
            if off + SLOT_SIZE > exe.len() {
                Err(EmbedError::Truncated)
            } else {
                Ok(off)
            }
        }
        (_, n) => Err(EmbedError::MarkerNotUnique(n)),
    }
}

/// Returns a copy of `exe` with the slot at `offset` replaced by `slot`.
pub fn patch(exe: &[u8], offset: usize, slot: &[u8]) -> Vec<u8> {
    let mut out = exe.to_vec();
    out[offset..offset + slot.len()].copy_from_slice(slot);
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        match hay[i..hay.len() - needle.len() + 1].iter().position(|&b| b == first) {
            None => return None,
            Some(p) => {
                i += p;
                if &hay[i..i + needle.len()] == needle {
                    return Some(i);
                }
                i += 1;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> EmbedPayload {
        EmbedPayload {
            v: 1,
            pin: "A8SJ3X".into(),
            token: "dG9rZW4=".into(),
            url: "https://quirk.example.com".into(),
            pk: "cGs=".into(),
        }
    }

    #[test]
    fn roundtrip_patch() {
        let mut exe = vec![0xAAu8; 5000];
        exe[1234..1234 + MARKER_LEN].copy_from_slice(&MARKER);
        for b in &mut exe[1234 + MARKER_LEN..1234 + SLOT_SIZE] {
            *b = 0;
        }
        let off = find_slot(&exe).unwrap();
        assert_eq!(off, 1234);
        assert_eq!(decode_slot(&exe[off..off + SLOT_SIZE]).unwrap(), None);
        let patched = patch(&exe, off, &encode_slot(&sample()).unwrap());
        assert_eq!(patched.len(), exe.len());
        let off2 = find_slot(&patched).unwrap();
        assert_eq!(decode_slot(&patched[off2..off2 + SLOT_SIZE]).unwrap(), Some(sample()));
    }

    #[test]
    fn duplicate_marker_rejected() {
        let mut exe = vec![0u8; 4 * SLOT_SIZE];
        exe[10..10 + MARKER_LEN].copy_from_slice(&MARKER);
        exe[2000..2000 + MARKER_LEN].copy_from_slice(&MARKER);
        assert!(matches!(find_slot(&exe), Err(EmbedError::MarkerNotUnique(2))));
    }
}
