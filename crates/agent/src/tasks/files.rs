//! Generic file collectors: read (capped) file contents by pattern, and stat
//! a list of paths.

use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use quirk_proto::msg::{FileBlob, PathStat, ReadFilesResult, ReadFilesSpec, StatPathsResult, StatPathsSpec};

use crate::fswalk;
use crate::progress::TaskCtx;
use crate::util;

pub fn read_files(spec: &ReadFilesSpec, ctx: &TaskCtx) -> Result<ReadFilesResult, String> {
    let max_files = if spec.max_files == 0 { usize::MAX } else { spec.max_files as usize };
    let per_file = spec.max_bytes_per_file.max(2) as u64;
    let max_total = if spec.max_total_bytes == 0 { u64::MAX } else { spec.max_total_bytes };
    let mut res = ReadFilesResult::default();
    let mut total = 0u64;
    let mut seen = HashSet::new();
    let n = spec.patterns.len().max(1);
    'outer: for (i, pat) in spec.patterns.iter().enumerate() {
        if ctx.cancelled() {
            break;
        }
        ctx.set(((i * 100) / n) as u32, "reading files");
        let newest = spec.newest_per_pattern.get(i).copied().unwrap_or(0) as usize;
        for path in newest_first(fswalk::expand_pattern(pat, false, 4096), newest) {
            let Ok(meta) = std::fs::metadata(&path) else { continue };
            if !meta.is_file() || !seen.insert(util::norm_path(&path)) {
                continue;
            }
            if res.files.len() >= max_files || total >= max_total {
                res.truncated = true;
                break 'outer;
            }
            let budget = per_file.min(max_total - total);
            match read_capped(&path, meta.len(), budget) {
                Ok((data, truncated)) => {
                    total += data.len() as u64;
                    let sha256 = if truncated { None } else { Some(hex::encode(sha256(&data))) };
                    res.files.push(FileBlob {
                        path: util::path_string(&path),
                        size: meta.len(),
                        modified_unix: util::system_time_unix(meta.modified()),
                        created_unix: util::system_time_unix(meta.created()),
                        data,
                        truncated,
                        sha256,
                    });
                }
                Err(e) => res.errors.push(format!("{}: {e}", path.display())),
            }
        }
    }
    Ok(res)
}

/// With `keep > 0`: the `keep` most recently modified paths, newest first.
/// Otherwise the paths unchanged.
fn newest_first(mut paths: Vec<std::path::PathBuf>, keep: usize) -> Vec<std::path::PathBuf> {
    if keep == 0 || paths.len() <= 1 {
        return paths;
    }
    let mtime = |p: &std::path::PathBuf| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    let mut keyed: Vec<_> = paths.drain(..).map(|p| (mtime(&p), p)).collect();
    keyed.sort_by_key(|k| std::cmp::Reverse(k.0));
    keyed.into_iter().take(keep).map(|(_, p)| p).collect()
}

fn sha256(d: &[u8]) -> [u8; 32] {
    quirk_proto::crypto::sha256(d)
}

/// Whole file when it fits, otherwise first half + last half of `cap`.
fn read_capped(path: &Path, size: u64, cap: u64) -> std::io::Result<(Vec<u8>, bool)> {
    let mut f = File::open(path)?;
    if size <= cap {
        let mut buf = Vec::with_capacity(size as usize);
        f.take(cap).read_to_end(&mut buf)?;
        return Ok((buf, false));
    }
    let head = cap / 2;
    let tail = cap - head;
    let mut buf = Vec::with_capacity(cap as usize);
    (&mut f).take(head).read_to_end(&mut buf)?;
    f.seek(SeekFrom::Start(size - tail))?;
    f.take(tail).read_to_end(&mut buf)?;
    Ok((buf, true))
}

pub fn stat_paths(spec: &StatPathsSpec, ctx: &TaskCtx) -> Result<StatPathsResult, String> {
    let mut res = StatPathsResult::default();
    let n = spec.paths.len().max(1);
    for (i, raw) in spec.paths.iter().enumerate().take(10_000) {
        if ctx.cancelled() {
            break;
        }
        ctx.set_fraction(i as u64, n as u64, || "checking paths".into());
        let Some(expanded) = fswalk::expand_env(raw) else {
            res.entries.push(PathStat { path: raw.clone(), ..Default::default() });
            continue;
        };
        let path = Path::new(&expanded);
        let mut st = PathStat { path: expanded.clone(), ..Default::default() };
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            st.exists = true;
            st.is_dir = meta.is_dir();
            st.size = if meta.is_dir() { 0 } else { meta.len() };
            st.modified_unix = util::system_time_unix(meta.modified());
            st.created_unix = util::system_time_unix(meta.created());
            st.attributes = attributes(&meta);
            if meta.is_file() && spec.hash_max_bytes > 0 && meta.len() <= spec.hash_max_bytes {
                st.sha256 = util::sha256_file(path).ok();
            }
        }
        res.entries.push(st);
    }
    Ok(res)
}

#[cfg(windows)]
fn attributes(meta: &std::fs::Metadata) -> u32 {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes()
}

#[cfg(not(windows))]
fn attributes(_meta: &std::fs::Metadata) -> u32 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_and_stat() {
        let tmp = std::env::temp_dir().join(format!("quirk-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("logs")).unwrap();
        std::fs::write(tmp.join("logs/a.log"), b"0123456789").unwrap();
        std::fs::write(tmp.join("logs/b.log"), b"abc").unwrap();
        std::fs::write(tmp.join("logs/c.txt"), b"zzz").unwrap();
        let spec = ReadFilesSpec {
            patterns: vec![format!("{}/logs/*.log", tmp.display())],
            max_files: 10,
            max_bytes_per_file: 4,
            max_total_bytes: 100,
            newest_per_pattern: vec![],
        };
        let mut r = read_files(&spec, &TaskCtx::new()).unwrap();
        r.files.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(r.files.len(), 2);
        assert_eq!(r.files[0].data, b"0189");
        assert!(r.files[0].truncated);
        assert!(r.files[0].sha256.is_none());
        assert_eq!(r.files[1].data, b"abc");
        assert!(r.files[1].sha256.is_some());

        let s = stat_paths(
            &StatPathsSpec { paths: vec![format!("{}/logs/c.txt", tmp.display()), format!("{}/nope", tmp.display())], hash_max_bytes: 100 },
            &TaskCtx::new(),
        )
        .unwrap();
        assert!(s.entries[0].exists && !s.entries[0].is_dir && s.entries[0].size == 3);
        assert_eq!(s.entries[0].sha256.as_deref().map(str::len), Some(64));
        assert!(!s.entries[1].exists);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn newest_per_pattern_keeps_most_recent() {
        use std::time::{Duration, SystemTime};
        let tmp = std::env::temp_dir().join(format!("quirk-newest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("crash")).unwrap();
        std::fs::create_dir_all(tmp.join("other")).unwrap();
        let base = SystemTime::now() - Duration::from_secs(10_000);
        for (i, name) in ["old.txt", "mid.txt", "new.txt"].iter().enumerate() {
            let p = tmp.join("crash").join(name);
            std::fs::write(&p, name.as_bytes()).unwrap();
            let f = std::fs::File::options().write(true).open(&p).unwrap();
            f.set_modified(base + Duration::from_secs(1000 * i as u64)).unwrap();
        }
        std::fs::write(tmp.join("other/a.txt"), b"a").unwrap();
        std::fs::write(tmp.join("other/b.txt"), b"b").unwrap();
        let spec = ReadFilesSpec {
            patterns: vec![format!("{}/crash/*.txt", tmp.display()), format!("{}/other/*.txt", tmp.display())],
            max_files: 10,
            max_bytes_per_file: 100,
            max_total_bytes: 1000,
            // Second pattern has no entry: unlimited.
            newest_per_pattern: vec![2],
        };
        let r = read_files(&spec, &TaskCtx::new()).unwrap();
        let names: Vec<String> =
            r.files.iter().map(|f| Path::new(&f.path).file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(&names[..2], &["new.txt", "mid.txt"]);
        assert_eq!(names.len(), 4);
        assert!(!names.contains(&"old.txt".to_string()));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
