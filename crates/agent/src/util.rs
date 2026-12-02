//! Small portable helpers: time conversion, text sanitizing, hashing.

use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds between 1601-01-01 and 1970-01-01.
pub const FILETIME_UNIX_DIFF: i64 = 11_644_473_600;

pub fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Converts a Windows FILETIME (100ns ticks since 1601) to Unix seconds.
pub fn filetime_to_unix(ft: u64) -> Option<i64> {
    if ft == 0 {
        return None;
    }
    let secs = (ft / 10_000_000) as i64 - FILETIME_UNIX_DIFF;
    // Reject garbage (before 1990 or after 2200).
    if !(631_152_000..=7_258_118_400).contains(&secs) {
        return None;
    }
    Some(secs)
}

pub fn unix_to_filetime(secs: i64) -> u64 {
    ((secs + FILETIME_UNIX_DIFF).max(0) as u64) * 10_000_000
}

pub fn system_time_unix(t: std::io::Result<SystemTime>) -> Option<i64> {
    let t = t.ok()?;
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => Some(d.as_secs() as i64),
        Err(e) => Some(-(e.duration().as_secs() as i64)),
    }
}

/// Lower-case path string with `\` separators, used for substring matching
/// against server-provided Windows-style patterns on every platform.
pub fn norm_path(p: &Path) -> String {
    p.to_string_lossy().replace('/', "\\").to_lowercase()
}

pub fn path_string(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// Maps bytes to printable ASCII, replacing everything else with `.`.
pub fn printable_ascii(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' })
        .collect()
}

/// Decodes UTF-16 code units, replacing control characters with `.`.
pub fn printable_utf16(units: impl Iterator<Item = u16>) -> String {
    char::decode_utf16(units)
        .map(|r| match r {
            Ok(c) if !c.is_control() => c,
            _ => '.',
        })
        .collect()
}

/// Decodes a NUL-terminated (or full-length) UTF-16LE byte buffer.
pub fn utf16le_z(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

pub fn truncate_chars(s: &str, max: usize) -> String {
    if max == 0 || s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect()
    }
}

pub fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

pub fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

pub fn read_u64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

/// Reads at most `limit` bytes from the start of a file.
pub fn read_head(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    let f = std::fs::File::open(path)?;
    let mut buf = Vec::with_capacity(limit.min(1 << 20));
    f.take(limit as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

/// SHA-256 of a whole file (lowercase hex).
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Parses an ISO-8601 UTC timestamp like `2024-05-01T12:34:56.1234567Z`.
pub fn parse_iso8601_utc(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date, time) = s.split_once('T')?;
    let mut d = date.split('-');
    let y: i64 = d.next()?.parse().ok()?;
    let m: i64 = d.next()?.parse().ok()?;
    let day: i64 = d.next()?.parse().ok()?;
    let time = time.trim_end_matches('Z');
    let time = time.split(['+']).next()?;
    let mut t = time.split(':');
    let hh: i64 = t.next()?.parse().ok()?;
    let mm: i64 = t.next()?.parse().ok()?;
    let ss: f64 = t.next().unwrap_or("0").parse().ok()?;
    Some(days_from_civil(y, m, day) * 86_400 + hh * 3600 + mm * 60 + ss as i64)
}

/// Days since 1970-01-01 for a proleptic Gregorian date (H. Hinnant).
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Replaces the value following secret-bearing launcher arguments with `***`.
pub fn redact_cmdline(cmd: &str) -> String {
    const SECRET_FLAGS: [&str; 5] = ["--accesstoken", "--session", "--uuid", "--xuid", "--clientid"];
    let mut out = String::with_capacity(cmd.len());
    let mut redact_next = false;
    let mut rest = cmd;
    while !rest.is_empty() {
        // Copy leading whitespace.
        let ws = rest.len() - rest.trim_start().len();
        out.push_str(&rest[..ws]);
        rest = &rest[ws..];
        if rest.is_empty() {
            break;
        }
        // Next token, honouring double quotes.
        let mut end = 0;
        let mut in_quotes = false;
        for (i, c) in rest.char_indices() {
            if c == '"' {
                in_quotes = !in_quotes;
            } else if c.is_whitespace() && !in_quotes {
                end = i;
                break;
            }
            end = i + c.len_utf8();
        }
        let token = &rest[..end];
        rest = &rest[end..];
        if redact_next {
            out.push_str("***");
            redact_next = false;
            continue;
        }
        let bare = token.trim_matches('"');
        let lower = bare.to_ascii_lowercase();
        if let Some((flag, _value)) = lower.split_once('=') {
            if SECRET_FLAGS.contains(&flag) {
                let flag_len = flag.len();
                let start = token.find(&bare[..flag_len]).unwrap_or(0);
                out.push_str(&token[..start + flag_len]);
                out.push_str("=***");
                continue;
            }
        }
        if SECRET_FLAGS.contains(&lower.as_str()) {
            redact_next = true;
        }
        out.push_str(token);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_conversion() {
        // 2024-01-01T00:00:00Z
        let ft = unix_to_filetime(1_704_067_200);
        assert_eq!(filetime_to_unix(ft), Some(1_704_067_200));
        assert_eq!(filetime_to_unix(0), None);
    }

    #[test]
    fn iso_parse() {
        assert_eq!(parse_iso8601_utc("2024-01-01T00:00:00.0000000Z"), Some(1_704_067_200));
        assert_eq!(parse_iso8601_utc("1970-01-02T00:00:01Z"), Some(86_401));
    }

    #[test]
    fn redaction() {
        let c = r#""C:\java\javaw.exe" -Xmx2G net.minecraft.client.main.Main --username Steve --accessToken eyJhbGc.secret --uuid 1234-abcd --version 1.20.1 --xuid=999"#;
        let r = redact_cmdline(c);
        assert!(!r.contains("eyJhbGc"));
        assert!(!r.contains("1234-abcd"));
        assert!(!r.contains("999"));
        assert!(r.contains("--accessToken ***"));
        assert!(r.contains("--uuid ***"));
        assert!(r.contains("--xuid=***"));
        assert!(r.contains("--username Steve"));
        assert!(r.contains("--version 1.20.1"));
        assert!(r.starts_with(r#""C:\java\javaw.exe""#));
    }

    #[test]
    fn printable() {
        assert_eq!(printable_ascii(b"ab\x00c\xff"), "ab.c.");
        assert_eq!(utf16le_z(b"h\0i\0\0\0x\0"), "hi");
    }
}
