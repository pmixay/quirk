//! Background Activity Moderator: per-user executable paths with last-run time.

use quirk_proto::msg::BamResult;

use crate::progress::TaskCtx;

pub fn collect(ctx: &TaskCtx) -> Result<BamResult, String> {
    ctx.set(10, "reading BAM");
    imp::collect()
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::win::{device, registry::{Key, REG_BINARY}};
    use quirk_proto::msg::BamEntry;

    const KEYS: [&str; 2] = [
        r"HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
        r"HKLM\SYSTEM\CurrentControlSet\Services\bam\UserSettings",
    ];

    pub fn collect() -> Result<BamResult, String> {
        let mut res = BamResult::default();
        let mut opened = false;
        let mut last_err = String::new();
        for path in KEYS {
            let key = match Key::open_path(path) {
                Ok(k) => k,
                Err(e) => {
                    last_err = format!("{path}: {}", e.code());
                    continue;
                }
            };
            opened = true;
            for sid in key.subkeys() {
                let Ok(sk) = key.subkey(&sid) else { continue };
                for v in sk.values() {
                    if v.kind != REG_BINARY || v.data.len() < 8 {
                        continue;
                    }
                    let ft = u64::from_le_bytes(v.data[..8].try_into().unwrap());
                    res.entries.push(BamEntry { sid: sid.clone(), path: device::to_dos_path(&v.name), filetime: ft });
                    if res.entries.len() >= 20_000 {
                        return Ok(res);
                    }
                }
            }
            if !res.entries.is_empty() {
                break;
            }
        }
        if !opened {
            res.error = Some(last_err);
        }
        Ok(res)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn collect() -> Result<BamResult, String> {
        Err(crate::tasks::UNSUPPORTED.into())
    }
}
