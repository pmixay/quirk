//! Path pattern expansion and a bounded, junction-safe directory walker.

use std::fs;
use std::path::{Path, PathBuf};

use crate::progress::TaskCtx;

/// Expands `%VAR%` references. Returns `None` if a referenced variable is
/// undefined or empty (the root is then skipped instead of scanning a bogus
/// relative path).
pub fn expand_env(input: &str) -> Option<String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let end = after.find('%')?;
        let name = &after[..end];
        if name.is_empty() {
            out.push('%');
        } else {
            let val = std::env::var(name).ok().filter(|v| !v.is_empty())?;
            out.push_str(&val);
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

fn split_segments(path: &str) -> (String, Vec<String>) {
    // Keep a leading drive / UNC / root prefix intact.
    // Server specs use Windows separators; dev/test builds on other OSes
    // translate them so the portable collectors can be exercised end to end.
    let norm = if cfg!(windows) { path.replace('/', "\\") } else { path.replace('\\', "/") };
    let sep = if cfg!(windows) { '\\' } else { '/' };
    let mut prefix = String::new();
    let mut body = norm.as_str();
    if cfg!(windows) {
        if body.len() >= 2 && body.as_bytes()[1] == b':' {
            prefix.push_str(&body[..2]);
            body = &body[2..];
        }
        if body.starts_with("\\\\") {
            prefix.push_str("\\\\");
            body = &body[2..];
        }
    }
    if body.starts_with(sep) {
        prefix.push(sep);
        body = body.trim_start_matches(sep);
    }
    let segs = body.split(sep).filter(|s| !s.is_empty()).map(str::to_string).collect();
    (prefix, segs)
}

fn has_wildcard(s: &str) -> bool {
    s.contains('*') || s.contains('?')
}

/// Case-insensitive glob match supporting `*` and `?` within one segment.
pub fn wildcard_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let n: Vec<char> = name.to_lowercase().chars().collect();
    let (mut pi, mut ni) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Expands a pattern whose segments may contain `*` / `?` into existing
/// paths. `dirs_only` restricts the final segment to directories.
pub fn expand_pattern(pattern: &str, dirs_only: bool, limit: usize) -> Vec<PathBuf> {
    let Some(expanded) = expand_env(pattern) else { return Vec::new() };
    let (prefix, segs) = split_segments(&expanded);
    let mut current: Vec<PathBuf> = vec![PathBuf::from(if prefix.is_empty() { ".".to_string() } else { prefix.clone() })];
    let last = segs.len().saturating_sub(1);
    for (i, seg) in segs.iter().enumerate() {
        let mut next = Vec::new();
        for base in &current {
            if has_wildcard(seg) {
                let Ok(rd) = fs::read_dir(base) else { continue };
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if !wildcard_match(seg, &name) {
                        continue;
                    }
                    let Ok(ft) = e.file_type() else { continue };
                    if ft.is_symlink() {
                        continue;
                    }
                    let is_last = i == last;
                    if (!is_last && ft.is_dir()) || (is_last && (!dirs_only || ft.is_dir())) {
                        next.push(e.path());
                    }
                }
            } else {
                let p = if prefix.is_empty() && i == 0 { PathBuf::from(seg) } else { base.join(seg) };
                next.push(p);
            }
            if next.len() > limit {
                break;
            }
        }
        current = next;
        if current.is_empty() {
            break;
        }
    }
    let mut out: Vec<PathBuf> = current
        .into_iter()
        .filter(|p| match fs::metadata(p) {
            Ok(m) => !dirs_only || m.is_dir(),
            Err(_) => false,
        })
        .collect();
    out.truncate(limit);
    out
}

/// Expands a [`quirk_proto::msg::ScanRoot`] path into existing directories.
pub fn expand_root(path: &str) -> Vec<PathBuf> {
    expand_pattern(path, true, 256)
}

/// Walk control returned by the file callback.
pub enum Flow {
    Continue,
    Stop,
}

/// Windows attributes of cloud placeholders (OneDrive Files On-Demand, other
/// sync clients, HSM) whose content is not on the disk: reading such a file,
/// or listing such a folder, makes the provider download it.
pub const CLOUD_ONLY_ATTRIBUTES: u32 = 0x0040_0000 // FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
    | 0x0004_0000 // FILE_ATTRIBUTE_RECALL_ON_OPEN
    | 0x0000_1000; // FILE_ATTRIBUTE_OFFLINE

pub fn is_cloud_only(attributes: u32) -> bool {
    attributes & CLOUD_ONLY_ATTRIBUTES != 0
}

/// Windows file attributes (0 on other platforms).
pub fn file_attributes(meta: &fs::Metadata) -> u32 {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes()
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        0
    }
}

/// A directory entry seen by [`walk_tree`]. Name and type come from the
/// directory listing. `metadata()` costs nothing on Windows (std's
/// `read_dir` uses FindFirstFileExW with FindExInfoBasic and
/// FIND_FIRST_EX_LARGE_FETCH, and size, times and attributes are served
/// from that data); elsewhere it is one `stat`, so callers ask only when
/// they need it.
pub struct Entry<'a> {
    entry: &'a fs::DirEntry,
    meta: std::cell::OnceCell<Option<fs::Metadata>>,
}

impl Entry<'_> {
    pub fn path(&self) -> PathBuf {
        self.entry.path()
    }

    pub fn file_name(&self) -> std::ffi::OsString {
        self.entry.file_name()
    }

    pub fn metadata(&self) -> Option<&fs::Metadata> {
        self.meta.get_or_init(|| self.entry.metadata().ok()).as_ref()
    }

    /// Windows file attributes; 0 elsewhere, without a system call.
    pub fn attributes(&self) -> u32 {
        if cfg!(windows) {
            self.metadata().map(file_attributes).unwrap_or(0)
        } else {
            0
        }
    }
}

/// Depth-limited walk of one tree. `max_depth` = number of directory levels
/// below `root` to descend into (0 = only files directly in `root`).
/// Symlinks and junctions are never followed. `enter` is asked for every
/// folder within the depth limit (false = skip it); `on_file` sees every
/// regular file, in directory order, before the walk descends.
///
/// `progress` receives the estimated fraction of the tree walked: each
/// folder's share is split evenly between its own files and its subfolders.
/// It needs no counting pass, never moves backwards and reaches 1 at the
/// end. Returns false when stopped by `on_file` or cancelled.
pub fn walk_tree(
    root: &Path,
    max_depth: u32,
    ctx: &TaskCtx,
    mut enter: impl FnMut(&Entry) -> bool,
    mut on_file: impl FnMut(&Entry) -> Flow,
    mut progress: impl FnMut(f64),
) -> bool {
    let mut stack: Vec<(PathBuf, u32, f64)> = vec![(root.to_path_buf(), 0, 1.0)];
    let mut done = 0.0f64;
    let mut subdirs = Vec::new();
    while let Some((dir, depth, share)) = stack.pop() {
        if ctx.cancelled() {
            return false;
        }
        subdirs.clear();
        if let Ok(rd) = fs::read_dir(&dir) {
            for de in rd.flatten() {
                let Ok(ft) = de.file_type() else { continue };
                if ft.is_symlink() {
                    continue;
                }
                let e = Entry { entry: &de, meta: std::cell::OnceCell::new() };
                if ft.is_dir() {
                    if depth < max_depth && enter(&e) {
                        subdirs.push(de.path());
                    }
                } else if ft.is_file() {
                    if let Flow::Stop = on_file(&e) {
                        return false;
                    }
                }
            }
        }
        let part = share / (subdirs.len() + 1) as f64;
        done += part;
        // Reverse so the walk proceeds in directory order.
        for d in subdirs.drain(..).rev() {
            stack.push((d, depth + 1, part));
        }
        progress(done.min(1.0));
    }
    true
}

/// Depth-limited walk (see [`walk_tree`]) that passes every file's path and
/// metadata. `skip_dir` gets each folder within the depth limit with its
/// lower-case name.
pub fn walk(
    root: &Path,
    max_depth: u32,
    ctx: &TaskCtx,
    mut skip_dir: impl FnMut(&Path, &str) -> bool,
    mut on_file: impl FnMut(&Path, &fs::Metadata) -> Flow,
) {
    walk_tree(
        root,
        max_depth,
        ctx,
        |e| !skip_dir(&e.path(), &e.file_name().to_string_lossy().to_lowercase()),
        |e| match e.metadata() {
            Some(meta) => on_file(&e.path(), meta),
            None => Flow::Continue,
        },
        |_| {},
    );
}

pub fn extension_lower(path: &Path) -> String {
    path.extension().map(|e| format!(".{}", e.to_string_lossy().to_lowercase())).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_expansion() {
        std::env::set_var("QUIRK_TEST_DIR", "/tmp/x");
        assert_eq!(expand_env("%QUIRK_TEST_DIR%/mods").as_deref(), Some("/tmp/x/mods"));
        assert_eq!(expand_env("%QUIRK_UNDEFINED_VAR_123%/mods"), None);
        assert_eq!(expand_env("plain").as_deref(), Some("plain"));
    }

    #[test]
    fn wildcards() {
        assert!(wildcard_match("*.log", "latest.LOG"));
        assert!(wildcard_match("debug-?.txt", "debug-1.txt"));
        assert!(!wildcard_match("*.log", "latest.log.gz"));
        assert!(wildcard_match("*", ""));
        assert!(wildcard_match("a*b*c", "aXXbYYc"));
    }

    #[test]
    fn pattern_expansion_and_walk() {
        let tmp = std::env::temp_dir().join(format!("quirk-walk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("users/alice/Downloads/deep/deeper")).unwrap();
        fs::create_dir_all(tmp.join("users/bob/Downloads")).unwrap();
        fs::write(tmp.join("users/alice/Downloads/a.jar"), b"x").unwrap();
        fs::write(tmp.join("users/alice/Downloads/deep/deeper/b.jar"), b"x").unwrap();
        fs::write(tmp.join("users/bob/Downloads/c.log"), b"x").unwrap();

        let pat = format!("{}/users/*/Downloads", tmp.display());
        let mut roots = expand_root(&pat);
        roots.sort();
        assert_eq!(roots.len(), 2);

        let files = expand_pattern(&format!("{}/users/*/Downloads/*.log", tmp.display()), false, 10);
        assert_eq!(files.len(), 1);

        let ctx = TaskCtx::new();
        let mut seen = Vec::new();
        walk(&tmp.join("users/alice/Downloads"), 1, &ctx, |_, _| false, |p, _| {
            seen.push(p.file_name().unwrap().to_string_lossy().into_owned());
            Flow::Continue
        });
        assert_eq!(seen, vec!["a.jar"]);
        seen.clear();
        walk(&tmp.join("users/alice/Downloads"), 5, &ctx, |_, name| name == "deeper", |p, _| {
            seen.push(p.file_name().unwrap().to_string_lossy().into_owned());
            Flow::Continue
        });
        assert_eq!(seen, vec!["a.jar"]);

        // Progress estimate: monotonic, ends at 1, one report per folder.
        let mut marks = Vec::new();
        let done = walk_tree(&tmp.join("users"), 5, &ctx, |_| true, |_| Flow::Continue, |f| marks.push(f));
        assert!(done);
        assert!(marks.windows(2).all(|w| w[0] <= w[1]), "{marks:?}");
        assert!((marks.last().unwrap() - 1.0).abs() < 1e-9);
        assert_eq!(marks.len(), 7, "users, alice, bob and their subfolders");
        let _ = fs::remove_dir_all(&tmp);
    }
}
