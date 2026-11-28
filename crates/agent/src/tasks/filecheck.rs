//! Reports files whose header does not match their extension (e.g. a jar
//! renamed to `.png`, an exe renamed to `.pdf`).

use std::collections::{HashMap, HashSet};

use quirk_proto::msg::{FileCheckResult, FileCheckSpec, FileMagic};

use crate::fswalk::{self, Flow};
use crate::progress::TaskCtx;
use crate::util;

pub fn collect(spec: &FileCheckSpec, ctx: &TaskCtx) -> Result<FileCheckResult, String> {
    let expected: HashMap<String, Vec<Vec<u8>>> = spec
        .expected
        .iter()
        .map(|(ext, prefixes)| {
            let e = if ext.starts_with('.') { ext.to_lowercase() } else { format!(".{}", ext.to_lowercase()) };
            (e, prefixes.iter().filter_map(|h| hex::decode(h.replace(' ', "")).ok()).filter(|p| !p.is_empty()).collect())
        })
        .collect();
    let head_len = expected.values().flatten().map(Vec::len).max().unwrap_or(8).max(8);
    let max_files = if spec.max_files == 0 { u32::MAX } else { spec.max_files };
    let max_rep = if spec.max_reported == 0 { usize::MAX } else { spec.max_reported as usize };

    let mut res = FileCheckResult::default();
    let mut seen = HashSet::new();
    let n = spec.roots.len().max(1);
    'outer: for (ri, root) in spec.roots.iter().enumerate() {
        for dir in fswalk::expand_root(&root.path) {
            if ctx.cancelled() {
                break 'outer;
            }
            ctx.set(((ri * 100) / n) as u32, format!("checking files in {}", dir.display()));
            fswalk::walk(&dir, root.max_depth, ctx, |_, _| false, |p, meta| {
                let ext = fswalk::extension_lower(p);
                let Some(prefixes) = expected.get(&ext) else { return Flow::Continue };
                if meta.len() == 0 || !seen.insert(util::norm_path(p)) {
                    return Flow::Continue;
                }
                if res.scanned >= max_files {
                    res.truncated = true;
                    return Flow::Stop;
                }
                res.scanned += 1;
                let Ok(head) = util::read_head(p, head_len) else { return Flow::Continue };
                if prefixes.iter().any(|pre| head.starts_with(pre)) {
                    return Flow::Continue;
                }
                if res.mismatches.len() >= max_rep {
                    res.truncated = true;
                    return Flow::Continue;
                }
                res.mismatches.push(FileMagic {
                    path: util::path_string(p),
                    ext,
                    size: meta.len(),
                    magic_hex: hex::encode(&head[..head.len().min(8)]),
                });
                Flow::Continue
            });
        }
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use quirk_proto::msg::ScanRoot;

    #[test]
    fn mismatch_reported() {
        let tmp = std::env::temp_dir().join(format!("quirk-fc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("ok.png"), b"\x89PNG\r\n\x1a\nxxxx").unwrap();
        std::fs::write(tmp.join("bad.png"), b"PK\x03\x04xxxxxxxx").unwrap();
        std::fs::write(tmp.join("other.txt"), b"hello").unwrap();
        let spec = FileCheckSpec {
            roots: vec![ScanRoot { path: tmp.display().to_string(), max_depth: 1 }],
            expected: vec![(".png".into(), vec!["89504e47".into()])],
            max_files: 100,
            max_reported: 100,
        };
        let r = collect(&spec, &TaskCtx::new()).unwrap();
        assert_eq!(r.scanned, 2);
        assert_eq!(r.mismatches.len(), 1);
        assert_eq!(r.mismatches[0].magic_hex, "504b030478787878");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
