//! Walks the requested roots for DLLs outside the server's allowlist and
//! reports their header and which server signatures occur in them.

use std::collections::HashSet;

use quirk_proto::msg::{DllInfo, DllScanResult, DllScanSpec};

use crate::fswalk::{self, Flow};
use crate::progress::TaskCtx;
use crate::tasks::ByteMatcher;
use crate::util;

pub fn collect(spec: &DllScanSpec, ctx: &TaskCtx) -> Result<DllScanResult, String> {
    let allow_names: HashSet<String> = spec.allow_names.iter().map(|s| s.to_lowercase()).collect();
    let allow_prefixes: Vec<String> = spec.allow_prefixes.iter().map(|s| s.to_lowercase()).collect();
    let allow_hints: Vec<String> = spec.allow_path_hints.iter().map(|s| s.replace('/', "\\").to_lowercase()).collect();
    let pats: Vec<&[u8]> = spec.signatures.iter().map(|s| s.pattern.as_slice()).collect();
    let matcher = ByteMatcher::new(&pats);
    let max_walk = if spec.max_files_walked == 0 { u32::MAX } else { spec.max_files_walked };
    let max_rep = if spec.max_reported == 0 { usize::MAX } else { spec.max_reported as usize };
    let read_limit = spec.read_limit.clamp(2, 16 << 20) as usize;

    let mut res = DllScanResult::default();
    let mut walked = 0u32;
    let mut seen_dirs = HashSet::new();
    let mut seen_files = HashSet::new();
    let nroots = spec.roots.len().max(1) as f64;
    'outer: for (ri, root) in spec.roots.iter().enumerate() {
        for dir in fswalk::expand_root(&root.path) {
            if ctx.cancelled() || walked >= max_walk {
                break 'outer;
            }
            if !seen_dirs.insert(util::norm_path(&dir)) {
                continue;
            }
            // Progress within the root from the walk's tree estimate.
            let label = format!("checking DLLs in {}", dir.display());
            ctx.set_progress(ri as f64 / nroots, || label.clone());
            let progress = |frac: f64| ctx.set_progress((ri as f64 + frac) / nroots, || label.clone());
            fswalk::walk_tree(&dir, root.max_depth, ctx, |_| true, |e| {
                let Some(meta) = e.metadata() else { return Flow::Continue };
                let p = &e.path();
                walked += 1;
                if walked >= max_walk {
                    res.truncated = true;
                    return Flow::Stop;
                }
                if fswalk::extension_lower(p) != ".dll" {
                    return Flow::Continue;
                }
                let full = util::norm_path(p);
                if !seen_files.insert(full.clone()) {
                    return Flow::Continue;
                }
                res.total_dlls += 1;
                let name = p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
                if allow_names.contains(&name)
                    || allow_prefixes.iter().any(|x| name.starts_with(x.as_str()))
                    || allow_hints.iter().any(|h| full.contains(h.as_str()))
                {
                    res.allowlisted += 1;
                    return Flow::Continue;
                }
                if res.reported.len() >= max_rep {
                    res.truncated = true;
                    return Flow::Continue;
                }
                let head = util::read_head(p, read_limit).unwrap_or_default();
                let mut sig_ids: Vec<u32> = match &matcher {
                    Some(m) => m.distinct(&head).into_iter().map(|i| spec.signatures[i].id).collect(),
                    None => vec![],
                };
                sig_ids.sort_unstable();
                sig_ids.dedup();
                res.reported.push(DllInfo {
                    path: util::path_string(p),
                    size: meta.len(),
                    mz: head.starts_with(b"MZ"),
                    sig_ids,
                    modified_unix: util::system_time_unix(meta.modified()),
                });
                Flow::Continue
            }, progress);
        }
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use quirk_proto::msg::{ByteSig, ScanRoot};

    #[test]
    fn allowlist_and_signatures() {
        let tmp = std::env::temp_dir().join(format!("quirk-dll-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("natives")).unwrap();
        std::fs::write(tmp.join("evil.dll"), b"MZ....vapeclient....").unwrap();
        std::fs::write(tmp.join("lwjgl64.dll"), b"MZ").unwrap();
        std::fs::write(tmp.join("natives/x.dll"), b"MZ").unwrap();
        std::fs::write(tmp.join("fake.dll"), b"PK\x03\x04").unwrap();
        let spec = DllScanSpec {
            roots: vec![ScanRoot { path: tmp.display().to_string(), max_depth: 2 }],
            allow_names: vec![],
            allow_prefixes: vec!["lwjgl".into()],
            allow_path_hints: vec!["\\natives\\".into()],
            signatures: vec![ByteSig { id: 9, pattern: b"vapeclient".to_vec() }],
            read_limit: 1024,
            max_files_walked: 1000,
            max_reported: 100,
        };
        let res = collect(&spec, &TaskCtx::new()).unwrap();
        assert_eq!(res.total_dlls, 4);
        assert_eq!(res.allowlisted, 2);
        let evil = res.reported.iter().find(|d| d.path.ends_with("evil.dll")).unwrap();
        assert_eq!(evil.sig_ids, vec![9]);
        assert!(evil.mz);
        let fake = res.reported.iter().find(|d| d.path.ends_with("fake.dll")).unwrap();
        assert!(!fake.mz);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
