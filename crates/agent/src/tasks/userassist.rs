//! UserAssist: GUI program launches recorded by Explorer (ROT13 names).

use quirk_proto::msg::UserAssistResult;

use crate::progress::TaskCtx;

pub fn collect(ctx: &TaskCtx) -> Result<UserAssistResult, String> {
    ctx.set(10, "reading UserAssist");
    imp::collect()
}

pub fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            _ => c,
        })
        .collect()
}

/// `(run_count, focus_ms, last_run_filetime)` from a UserAssist value.
pub fn parse_value(data: &[u8]) -> Option<(u32, u32, u64)> {
    use crate::util::{read_u32, read_u64};
    if data.len() >= 68 {
        // Windows 7+: 72-byte record.
        Some((read_u32(data, 4)?, read_u32(data, 12)?, read_u64(data, 60)?))
    } else if data.len() >= 16 {
        // XP-era 16-byte record: count starts at 5.
        Some((read_u32(data, 4)?.saturating_sub(5), 0, read_u64(data, 8)?))
    } else {
        None
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::win::{privilege, registry::Key};
    use quirk_proto::msg::UserAssistEntry;

    pub fn collect() -> Result<UserAssistResult, String> {
        let mut res = UserAssistResult::default();
        let Some(sid) = privilege::interactive_user_sid() else {
            res.error = Some("interactive user SID not found".into());
            return Ok(res);
        };
        let base = format!(r"HKU\{sid}\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist");
        let key = match Key::open_path(&base) {
            Ok(k) => k,
            Err(e) => {
                res.error = Some(format!("{base}: {}", e.code()));
                return Ok(res);
            }
        };
        for guid in key.subkeys() {
            let Ok(count) = key.subkey(&format!(r"{guid}\Count")) else { continue };
            for v in count.values() {
                let Some((run_count, focus_ms, ft)) = parse_value(&v.data) else { continue };
                res.entries.push(UserAssistEntry {
                    sid: sid.clone(),
                    name: rot13(&v.name),
                    run_count,
                    focus_ms,
                    last_run_filetime: ft,
                });
                if res.entries.len() >= 5000 {
                    return Ok(res);
                }
            }
        }
        Ok(res)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn collect() -> Result<UserAssistResult, String> {
        Err(crate::tasks::UNSUPPORTED.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rot13_and_parse() {
        assert_eq!(rot13("P:\\Hfref\\grfg.rkr"), "C:\\Users\\test.exe");
        let mut v = vec![0u8; 72];
        v[4..8].copy_from_slice(&7u32.to_le_bytes());
        v[12..16].copy_from_slice(&1500u32.to_le_bytes());
        v[60..68].copy_from_slice(&133_000_000_000_000_000u64.to_le_bytes());
        assert_eq!(parse_value(&v), Some((7, 1500, 133_000_000_000_000_000)));
    }
}
