//! Recycle Bin `$I` metadata files: original path, size, deletion time.

use quirk_proto::msg::{RecycleBinResult, RecycleBinSpec};

use crate::progress::TaskCtx;
use crate::util;

pub fn collect(spec: &RecycleBinSpec, ctx: &TaskCtx) -> Result<RecycleBinResult, String> {
    ctx.set(10, "reading recycle bin");
    imp::collect(spec, ctx)
}

/// Parses a `$I` file (v1: Vista–8.1 fixed 520-byte path, v2: Windows 10+
/// length-prefixed path). Returns `(original_path, size, deleted_filetime)`.
pub fn parse_i_file(b: &[u8]) -> Option<(String, u64, u64)> {
    let version = util::read_u64(b, 0)?;
    let size = util::read_u64(b, 8)?;
    let ft = util::read_u64(b, 16)?;
    let path = match version {
        1 => util::utf16le_z(b.get(24..(24 + 520).min(b.len()))?),
        2 => {
            let chars = util::read_u32(b, 24)? as usize;
            let end = (28 + chars * 2).min(b.len());
            util::utf16le_z(b.get(28..end)?)
        }
        _ => return None,
    };
    if path.is_empty() {
        return None;
    }
    Some((path, size, ft))
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::win::device;
    use quirk_proto::msg::RecycledFile;

    pub fn collect(spec: &RecycleBinSpec, ctx: &TaskCtx) -> Result<RecycleBinResult, String> {
        let max = if spec.max_entries == 0 { usize::MAX } else { spec.max_entries as usize };
        let mut res = RecycleBinResult::default();
        for d in device::drives().iter().filter(|d| d.drive_type == 3 || d.drive_type == 2) {
            if ctx.cancelled() {
                break;
            }
            let bin = std::path::PathBuf::from(format!("{}\\$Recycle.Bin", d.letter));
            let Ok(rd) = std::fs::read_dir(&bin) else { continue };
            for sid_dir in rd.flatten() {
                let sid = sid_dir.file_name().to_string_lossy().into_owned();
                let path = sid_dir.path();
                let mtime = std::fs::metadata(&path).ok().and_then(|m| util::system_time_unix(m.modified()));
                res.bins.push((util::path_string(&path), mtime));
                let Ok(files) = std::fs::read_dir(&path) else {
                    res.errors.push(format!("{}: cannot list", path.display()));
                    continue;
                };
                for f in files.flatten() {
                    let name = f.file_name().to_string_lossy().into_owned();
                    if !name.starts_with("$I") {
                        continue;
                    }
                    if res.entries.len() >= max {
                        res.truncated = true;
                        return Ok(res);
                    }
                    let Ok(data) = util::read_head(&f.path(), 4096) else { continue };
                    if let Some((original_path, size, ft)) = parse_i_file(&data) {
                        res.entries.push(RecycledFile {
                            sid: sid.clone(),
                            original_path,
                            size,
                            deleted_unix: util::filetime_to_unix(ft),
                        });
                    }
                }
            }
        }
        Ok(res)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn collect(_spec: &RecycleBinSpec, _ctx: &TaskCtx) -> Result<RecycleBinResult, String> {
        Err(crate::tasks::UNSUPPORTED.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    #[test]
    fn i_file_versions() {
        let path = r"C:\Users\x\Downloads\cheat.jar";
        let mut v2 = Vec::new();
        v2.extend(2u64.to_le_bytes());
        v2.extend(12345u64.to_le_bytes());
        v2.extend(133_500_000_000_000_000u64.to_le_bytes());
        v2.extend(((path.len() + 1) as u32).to_le_bytes());
        v2.extend(utf16(path));
        v2.extend([0, 0]);
        assert_eq!(parse_i_file(&v2), Some((path.to_string(), 12345, 133_500_000_000_000_000)));

        let mut v1 = vec![0u8; 24 + 520];
        v1[0..8].copy_from_slice(&1u64.to_le_bytes());
        v1[8..16].copy_from_slice(&7u64.to_le_bytes());
        let p = utf16(path);
        v1[24..24 + p.len()].copy_from_slice(&p);
        assert_eq!(parse_i_file(&v1).map(|x| x.0), Some(path.to_string()));
        assert_eq!(parse_i_file(&[0u8; 10]), None);
    }
}
