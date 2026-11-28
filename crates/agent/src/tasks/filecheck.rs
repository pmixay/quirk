//! Reports files whose header does not match their extension (e.g. a jar
//! renamed to `.png`, an exe renamed to `.pdf`).
//!
//! Two phases, so the slow part has an exact total and the most useful files
//! are read first:
//!
//! 1. walk the roots and collect candidates (inspected extension, not empty,
//!    not a cloud placeholder) from the directory listing alone, without
//!    opening any file; folders on the server's skip list and cloud-only
//!    folders are not entered;
//! 2. read one small header per candidate on a few threads, in the order of
//!    the server's extension list (files over 64 MiB last).
//!
//! A hard time budget bounds both phases (the walk may use half of it).
//! Results are assembled in walk order, so a complete run reports exactly
//! what the previous sequential walk did.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use quirk_proto::msg::{FileCheckResult, FileCheckSpec, FileMagic, ScanRoot, SkipDir};

use crate::fswalk::{self, Flow};
use crate::progress::TaskCtx;
use crate::util;

/// Share of the task's progress bar for the walk; header reads get the rest.
const WALK_SHARE: f64 = 0.1;
/// Share of the time budget the walk may use, so headers are always read.
const WALK_BUDGET_SHARE: f64 = 0.5;
const DEFAULT_THREADS: u32 = 4;
const MAX_THREADS: u32 = 8;
/// Parallel reads on a spinning disk.
const HDD_THREADS: u32 = 2;
/// Read last within their extension: antivirus scans big archives and
/// executables when they are opened.
const LARGE_FILE: u64 = 64 << 20;

/// The server's extension table: normalized extension, expected header
/// prefixes, and read order (position in the server's list).
struct Magic {
    index: HashMap<String, usize>,
    names: Vec<String>,
    prefixes: Vec<Vec<Vec<u8>>>,
}

impl Magic {
    fn new(expected: &[(String, Vec<String>)]) -> Self {
        let mut m = Magic { index: HashMap::new(), names: Vec::new(), prefixes: Vec::new() };
        for (ext, prefixes) in expected {
            let e = if ext.starts_with('.') { ext.to_lowercase() } else { format!(".{}", ext.to_lowercase()) };
            let p: Vec<Vec<u8>> = prefixes.iter().filter_map(|h| hex::decode(h.replace(' ', "")).ok()).filter(|p| !p.is_empty()).collect();
            match m.index.get(&e) {
                // A repeated extension keeps its first position, last prefixes.
                Some(&i) => m.prefixes[i] = p,
                None => {
                    m.index.insert(e.clone(), m.names.len());
                    m.names.push(e);
                    m.prefixes.push(p);
                }
            }
        }
        m
    }

    fn head_len(&self) -> usize {
        self.prefixes.iter().flatten().map(Vec::len).max().unwrap_or(8).max(8)
    }
}

struct SkipRules(Vec<(String, Option<String>)>);

impl SkipRules {
    fn new(dirs: &[SkipDir]) -> Self {
        Self(dirs.iter().map(|d| (d.name.to_lowercase(), d.marker.clone().filter(|m| !m.is_empty()))).collect())
    }

    fn name_listed(&self, lower: &str) -> bool {
        self.0.iter().any(|(n, _)| n == lower)
    }

    /// Whether the walk should not enter the folder `name` (lower case).
    fn skips(&self, lower: &str, path: impl Fn() -> PathBuf) -> bool {
        self.0.iter().any(|(n, marker)| {
            n == lower
                && match marker {
                    None => true,
                    Some(m) => {
                        let rel = if cfg!(windows) { m.replace('/', "\\") } else { m.replace('\\', "/") };
                        std::fs::symlink_metadata(path().join(rel)).is_ok()
                    }
                }
        })
    }
}

struct Root {
    dir: PathBuf,
    depth: u32,
}

/// Expands the roots and drops any root an earlier one already covers
/// completely (the same folder through a junction or a redirected known
/// folder, or nested within the earlier root's depth). The flag tells
/// whether remaining roots still overlap; files are then deduplicated.
fn resolve_roots(roots: &[ScanRoot], skip: &SkipRules) -> (Vec<Root>, bool) {
    let mut out: Vec<(Root, PathBuf)> = Vec::new();
    for r in roots {
        for dir in fswalk::expand_root(&r.path) {
            let canon = std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
            if !out.iter().any(|(prev, pc)| covers(pc, prev.depth, &canon, r.max_depth, skip)) {
                out.push((Root { dir, depth: r.max_depth }, canon));
            }
        }
    }
    let overlap = out.iter().enumerate().any(|(i, (_, a))| out[i + 1..].iter().any(|(_, b)| a.starts_with(b) || b.starts_with(a)));
    (out.into_iter().map(|(r, _)| r).collect(), overlap)
}

fn covers(outer: &Path, outer_depth: u32, inner: &Path, inner_depth: u32, skip: &SkipRules) -> bool {
    let Ok(rel) = inner.strip_prefix(outer) else { return false };
    let names: Vec<String> = rel.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect();
    !names.iter().any(|n| skip.name_listed(n)) && names.len() as u32 + inner_depth <= outer_depth
}

struct Candidate {
    path: PathBuf,
    ext: usize,
    size: u64,
}

enum Head {
    Read(Vec<u8>),
    Unreadable,
}

pub fn collect(spec: &FileCheckSpec, ctx: &TaskCtx) -> Result<FileCheckResult, String> {
    let started = Instant::now();
    let budget = (spec.time_budget_ms > 0).then(|| Duration::from_millis(spec.time_budget_ms as u64));
    let deadline = budget.map(|b| started + b);
    let walk_deadline = budget.map(|b| started + b.mul_f64(WALK_BUDGET_SHARE));
    let magic = Magic::new(&spec.expected);
    let skip = SkipRules::new(&spec.skip_dirs);
    let max_files = if spec.max_files == 0 { usize::MAX } else { spec.max_files as usize };
    let max_rep = if spec.max_reported == 0 { usize::MAX } else { spec.max_reported as usize };
    let (roots, dedupe) = resolve_roots(&spec.roots, &skip);

    // -- phase 1: candidates from the directory listing ---------------------
    let stop: Cell<Option<&'static str>> = Cell::new(None);
    let past = |d: Option<Instant>| d.is_some_and(|d| Instant::now() >= d);
    let dirs_skipped = Cell::new(0u32);
    let (mut files_seen, mut cloud_skipped) = (0u64, 0u32);
    let mut cands: Vec<Candidate> = Vec::new();
    let mut seen = HashSet::new();
    let nroots = roots.len().max(1) as f64;
    for (ri, root) in roots.iter().enumerate() {
        let label = format!("listing files in {}", root.dir.display());
        ctx.set_progress(WALK_SHARE * ri as f64 / nroots, || label.clone());
        let complete = fswalk::walk_tree(
            &root.dir,
            root.depth,
            ctx,
            |d| {
                if past(walk_deadline) {
                    stop.set(Some("time_budget"));
                    return false;
                }
                let name = d.file_name().to_string_lossy().to_lowercase();
                if skip.skips(&name, || d.path()) || fswalk::is_cloud_only(d.attributes()) {
                    dirs_skipped.set(dirs_skipped.get() + 1);
                    return false;
                }
                true
            },
            |f| {
                files_seen += 1;
                if stop.get().is_some() || (files_seen % 256 == 0 && past(walk_deadline)) {
                    stop.set(Some("time_budget"));
                    return Flow::Stop;
                }
                let ext = fswalk::extension_lower(Path::new(&f.file_name()));
                let Some(&ei) = magic.index.get(&ext) else { return Flow::Continue };
                let Some(meta) = f.metadata() else { return Flow::Continue };
                if meta.len() == 0 {
                    return Flow::Continue;
                }
                let path = f.path();
                if dedupe && !seen.insert(util::norm_path(&path)) {
                    return Flow::Continue;
                }
                if fswalk::is_cloud_only(fswalk::file_attributes(meta)) {
                    cloud_skipped += 1;
                    return Flow::Continue;
                }
                if cands.len() >= max_files {
                    stop.set(Some("max_files"));
                    return Flow::Stop;
                }
                cands.push(Candidate { path, ext: ei, size: meta.len() });
                Flow::Continue
            },
            |frac| ctx.set_progress(WALK_SHARE * (ri as f64 + frac) / nroots, || label.clone()),
        );
        if !complete || stop.get().is_some() {
            if stop.get().is_none() {
                stop.set(Some("cancelled"));
            }
            break;
        }
    }

    // -- phase 2: headers, most useful extensions first ---------------------
    let order = read_order(&cands);
    let first_root = roots.first().map(|r| r.dir.as_path());
    let threads = thread_count(spec.threads, first_root).min(order.len().max(1) as u32) as usize;
    let (heads, timed_out) = read_heads(&cands, &order, magic.head_len(), threads, deadline, ctx);

    // -- result, in walk order ----------------------------------------------
    let mut res = FileCheckResult {
        candidates: cands.len() as u32,
        files_seen,
        cloud_skipped,
        dirs_skipped: dirs_skipped.get(),
        ..Default::default()
    };
    for (c, head) in cands.iter().zip(&heads) {
        let Some(head) = head else { continue };
        res.scanned += 1;
        let Head::Read(head) = head else {
            res.unreadable += 1;
            continue;
        };
        if magic.prefixes[c.ext].iter().any(|p| head.starts_with(p)) {
            continue;
        }
        res.mismatches_total += 1;
        if res.mismatches.len() >= max_rep {
            res.truncated = true;
            continue;
        }
        res.mismatches.push(FileMagic {
            path: util::path_string(&c.path),
            ext: magic.names[c.ext].clone(),
            size: c.size,
            magic_hex: hex::encode(&head[..head.len().min(8)]),
        });
    }
    let mut stopped = stop.get();
    if res.scanned < res.candidates && stopped.is_none() {
        stopped = Some(if timed_out { "time_budget" } else { "cancelled" });
    }
    if let Some(reason) = stopped {
        res.truncated = true;
        res.stopped = Some(reason.to_string());
    }
    Ok(res)
}

/// Candidates in read order: by the extension's position in the server's
/// list, files over [`LARGE_FILE`] last, then walk order.
fn read_order(cands: &[Candidate]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..cands.len()).collect();
    order.sort_by_key(|&i| (cands[i].ext, cands[i].size > LARGE_FILE, i));
    order
}

/// Reads the headers of `cands` in `order` on `threads` threads until done,
/// cancelled or past `deadline`. Returns one slot per candidate (None = not
/// reached) and whether the deadline stopped it.
fn read_heads(cands: &[Candidate], order: &[usize], len: usize, threads: usize, deadline: Option<Instant>, ctx: &TaskCtx) -> (Vec<Option<Head>>, bool) {
    let total = order.len();
    let next = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    let timed_out = AtomicBool::new(false);
    let mut slots: Vec<Option<Head>> = (0..cands.len()).map(|_| None).collect();
    if total == 0 {
        return (slots, false);
    }
    let worker = || {
        let mut out = Vec::new();
        while !ctx.cancelled() {
            if deadline.is_some_and(|d| Instant::now() >= d) {
                timed_out.store(true, Ordering::Relaxed);
                break;
            }
            let k = next.fetch_add(1, Ordering::Relaxed);
            let Some(&i) = order.get(k) else { break };
            let head = match read_head(&cands[i].path, len) {
                Ok(h) => Head::Read(h),
                Err(_) => Head::Unreadable,
            };
            out.push((i, head));
            let d = done.fetch_add(1, Ordering::Relaxed) + 1;
            ctx.set_progress(WALK_SHARE + (1.0 - WALK_SHARE) * d as f64 / total as f64, || format!("checking file headers ({d} of {total})"));
        }
        out
    };
    let parts: Vec<Vec<(usize, Head)>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads.max(1)).map(|_| s.spawn(worker)).collect();
        handles.into_iter().map(|h| h.join().unwrap_or_default()).collect()
    });
    for (i, head) in parts.into_iter().flatten() {
        slots[i] = Some(head);
    }
    (slots, timed_out.load(Ordering::Relaxed))
}

/// The first `len` bytes of a file (fewer when it is shorter), with one read
/// for any regular file at least that long.
fn read_head(path: &Path, len: usize) -> std::io::Result<Vec<u8>> {
    #[cfg(test)]
    tests::simulated_open_latency();
    let mut f = std::fs::File::open(path)?;
    let mut buf = vec![0u8; len];
    let mut n = 0;
    while n < len {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    buf.truncate(n);
    Ok(buf)
}

fn thread_count(requested: u32, root: Option<&Path>) -> u32 {
    let n = if requested == 0 { DEFAULT_THREADS } else { requested }.clamp(1, MAX_THREADS);
    if root.and_then(seek_penalty) == Some(true) {
        n.min(HDD_THREADS)
    } else {
        n
    }
}

/// Whether the volume holding `path` is a spinning disk (None = unknown).
#[cfg(windows)]
fn seek_penalty(path: &Path) -> Option<bool> {
    use std::ffi::c_void;
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
    use windows_sys::Win32::System::Ioctl::{
        PropertyStandardQuery, StorageDeviceSeekPenaltyProperty, IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_PROPERTY_QUERY,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    /// DEVICE_SEEK_PENALTY_DESCRIPTOR with the BOOLEAN read as a byte.
    #[repr(C)]
    #[derive(Default)]
    struct SeekPenalty {
        version: u32,
        size: u32,
        incurs: u8,
    }
    let s = path.to_string_lossy();
    let drive = s.strip_prefix(r"\\?\").unwrap_or(&s).as_bytes();
    if drive.len() < 2 || drive[1] != b':' || !drive[0].is_ascii_alphabetic() {
        return None;
    }
    let device = format!(r"\\.\{}:", drive[0] as char);
    let h = unsafe {
        CreateFileW(
            crate::win::wide(&device).as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    let h = crate::win::Handle::new(h)?;
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceSeekPenaltyProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut out = SeekPenalty::default();
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            h.raw(),
            IOCTL_STORAGE_QUERY_PROPERTY,
            &query as *const _ as *const c_void,
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            &mut out as *mut _ as *mut c_void,
            std::mem::size_of::<SeekPenalty>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    (ok != 0 && returned as usize > std::mem::offset_of!(SeekPenalty, incurs)).then_some(out.incurs != 0)
}

#[cfg(not(windows))]
fn seek_penalty(_path: &Path) -> Option<bool> {
    None
}

#[cfg(test)]
#[path = "filecheck_fixture.rs"]
pub(crate) mod fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use quirk_proto::msg::ScanRoot;
    use std::fs;

    /// Benchmarks only: per-open delay in microseconds, a stand-in for the
    /// antivirus / filter-driver cost of opening a file on Windows.
    static OPEN_DELAY_US: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    pub(super) fn simulated_open_latency() {
        let us = OPEN_DELAY_US.load(Ordering::Relaxed);
        if us > 0 {
            std::thread::sleep(Duration::from_micros(us));
        }
    }

    fn root(path: &Path, depth: u32) -> ScanRoot {
        ScanRoot { path: path.display().to_string(), max_depth: depth }
    }

    /// Roots of the server's `_file_check` (plan.py), `.minecraft` first.
    fn plan_roots() -> Vec<ScanRoot> {
        let r = |p: &str, d| ScanRoot { path: p.into(), max_depth: d };
        vec![
            r("%APPDATA%\\.minecraft", 3),
            r("%USERPROFILE%\\Downloads", 5),
            r("%USERPROFILE%\\Desktop", 5),
            r("%USERPROFILE%\\Documents", 5),
            r("%USERPROFILE%\\OneDrive\\Desktop", 5),
        ]
    }

    /// The server's skip list (plan.py `FILE_CHECK_SKIP_DIRS`).
    fn plan_skip_dirs() -> Vec<SkipDir> {
        let s = |n: &str, m: Option<&str>| SkipDir { name: n.into(), marker: m.map(str::to_string) };
        vec![
            s(".git", Some("HEAD")),
            s(".svn", Some("wc.db")),
            s(".hg", Some("store")),
            s("node_modules", Some("../package.json")),
            s(".venv", Some("pyvenv.cfg")),
            s("venv", Some("pyvenv.cfg")),
            s("target", Some("CACHEDIR.TAG")),
            s("steamapps", Some("common")),
        ]
    }

    fn spec(roots: Vec<ScanRoot>, max_files: u32, max_reported: u32) -> FileCheckSpec {
        FileCheckSpec {
            roots,
            expected: fixture::expected_table(),
            max_files,
            max_reported,
            skip_dirs: vec![],
            time_budget_ms: 0,
            threads: 4,
        }
    }

    /// The collector as it was before the two-phase rewrite (sequential walk,
    /// open every candidate in walk order), kept to prove results are equal.
    fn reference_collect(spec: &FileCheckSpec, ctx: &TaskCtx) -> FileCheckResult {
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
        'outer: for root in &spec.roots {
            for dir in fswalk::expand_root(&root.path) {
                let mut stop = false;
                fswalk::walk(&dir, root.max_depth, ctx, |_, _| false, |p, meta| {
                    let ext = fswalk::extension_lower(p);
                    let Some(prefixes) = expected.get(&ext) else { return Flow::Continue };
                    if meta.len() == 0 || !seen.insert(util::norm_path(p)) {
                        return Flow::Continue;
                    }
                    if res.scanned >= max_files {
                        res.truncated = true;
                        stop = true;
                        return Flow::Stop;
                    }
                    res.scanned += 1;
                    simulated_open_latency();
                    let Ok(head) = util::read_head(p, head_len) else { return Flow::Continue };
                    if prefixes.iter().any(|pre| head.starts_with(pre)) {
                        return Flow::Continue;
                    }
                    if res.mismatches.len() >= max_rep {
                        res.truncated = true;
                        return Flow::Continue;
                    }
                    res.mismatches.push(FileMagic { path: util::path_string(p), ext, size: meta.len(), magic_hex: hex::encode(&head[..head.len().min(8)]) });
                    Flow::Continue
                });
                if stop {
                    break 'outer;
                }
            }
        }
        res
    }

    type Key = (u32, bool, Vec<(String, String, u64, String)>);

    fn key(r: &FileCheckResult) -> Key {
        (r.scanned, r.truncated, r.mismatches.iter().map(|m| (m.path.clone(), m.ext.clone(), m.size, m.magic_hex.clone())).collect())
    }

    #[test]
    fn same_results_as_sequential_walk() {
        let tmp = fixture::profile_dir("fc-eq");
        let _ = fs::remove_dir_all(&tmp);
        let files = fixture::build_profile(&tmp, 0.08);
        assert!(files > 3000, "{files}");
        let roots = vec![
            root(&tmp.join("AppData/Roaming/.minecraft"), 3),
            root(&tmp.join("Downloads"), 5),
            root(&tmp.join("Desktop"), 5),
            root(&tmp.join("Documents"), 5),
            root(&tmp.join("OneDrive/Desktop"), 5),
            // Nested in Documents but deeper: overlaps, so files are deduplicated.
            root(&tmp.join("Documents/Projects"), 6),
        ];
        let ctx = TaskCtx::new();
        for (max_files, max_rep) in [(0, 0), (100_000, 2000), (700, 2000), (100_000, 3), (40, 1)] {
            for threads in [1, 4, 8] {
                let mut s = spec(roots.clone(), max_files, max_rep);
                s.threads = threads;
                let new = collect(&s, &ctx).unwrap();
                let old = reference_collect(&s, &ctx);
                assert_eq!(key(&new), key(&old), "max_files={max_files} max_reported={max_rep} threads={threads}");
                assert!(new.mismatches_total as usize >= new.mismatches.len());
                assert_eq!(new.stopped.as_deref(), (max_files == 700 || max_files == 40).then_some("max_files"));
            }
        }
        let full = collect(&spec(roots.clone(), 0, 0), &ctx).unwrap();
        assert_eq!(full.mismatches.len(), fixture::planted().len(), "{:#?}", full.mismatches);

        // With the server's skip list the planted file inside node_modules is
        // the only one missed, and far fewer files are opened.
        let mut s = spec(roots, 0, 0);
        s.skip_dirs = plan_skip_dirs();
        let pruned = collect(&s, &ctx).unwrap();
        assert_eq!(pruned.mismatches.len(), fixture::planted().len() - 1);
        assert!(pruned.mismatches.iter().all(|m| !m.path.contains("node_modules")));
        assert!(pruned.scanned * 3 < full.scanned * 2, "{} vs {}", pruned.scanned, full.scanned);
        assert!(pruned.dirs_skipped >= 3 * 3 + 2, "{}", pruned.dirs_skipped);
        let _ = fs::remove_dir_all(&tmp);
    }

    /// Hand-made profile whose collector output is pinned in
    /// `server/tests/filecheck_fixture.json`; `server/tests/test_filecheck.py`
    /// pins the findings the server derives from that same file, so a fixture
    /// produces the same findings end to end. `QUIRK_UPDATE_GOLDEN=1` rewrites it.
    #[test]
    fn golden_fixture_matches_server_copy() {
        use fixture::{CLASS, JPG, MP3, MZ, PDF, PNG, ZIP};
        let tmp = std::env::temp_dir().join(format!("quirk-fc-golden-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let files: &[(&str, &[u8])] = &[
            ("Downloads/hitbox.mp3", MZ),
            ("Downloads/song.mp3", MP3),
            ("Downloads/setup.exe", MZ),
            ("Downloads/broken.exe", ZIP),
            ("Downloads/empty.png", b""),
            ("Downloads/notes.txt", MZ),
            ("Downloads/Telegram Desktop/autobuy.png", MZ),
            ("Desktop/photo.jpg", JPG),
            ("Desktop/loader.pdf", CLASS),
            ("Desktop/hitboxes.mp3", MZ),
            ("Documents/report.pdf", PDF),
            ("Documents/proj/package.json", b"{}"),
            ("Documents/proj/node_modules/x/evil.png", MZ),
            ("Documents/fake/node_modules/hidden.png", MZ),
            ("Documents/d1/d2/d3/d4/d5/d6/too_deep.png", MZ),
            ("AppData/Roaming/.minecraft/mods/sodium.jar", ZIP),
            ("AppData/Roaming/.minecraft/mods/cheat.jar", MZ),
            ("AppData/Roaming/.minecraft/screenshots/a.png", PNG),
            ("AppData/Roaming/.minecraft/resourcepacks/pack.zip", CLASS),
            ("AppData/Roaming/.minecraft/x.dll", ZIP),
            ("AppData/Roaming/.minecraft/notes.png", b"hello"),
            ("AppData/Roaming/.minecraft/a/b/c/d/too_deep.jar", MZ),
        ];
        for (rel, data) in files {
            let p = tmp.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, data).unwrap();
        }
        // The "mp3 hitboxes" loader size (sparse).
        fs::OpenOptions::new().write(true).open(tmp.join("Desktop/hitboxes.mp3")).unwrap().set_len(9_400_174).unwrap();
        let mut s = spec(
            vec![
                root(&tmp.join("AppData/Roaming/.minecraft"), 3),
                root(&tmp.join("Downloads"), 5),
                root(&tmp.join("Desktop"), 5),
                root(&tmp.join("Documents"), 5),
                root(&tmp.join("OneDrive/Desktop"), 5),
            ],
            100_000,
            2000,
        );
        s.skip_dirs = plan_skip_dirs();
        s.time_budget_ms = 90_000;
        let res = collect(&s, &TaskCtx::new()).unwrap();
        let mut v = serde_json::to_value(&res).unwrap();
        let prefix = format!("{}{}", tmp.display(), std::path::MAIN_SEPARATOR);
        let list = v["mismatches"].as_array_mut().unwrap();
        for m in list.iter_mut() {
            let p = m["path"].as_str().unwrap().strip_prefix(&prefix).unwrap().replace('\\', "/");
            m["path"] = serde_json::Value::String(p);
        }
        // Listing order depends on the file system; compare sorted.
        list.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
        let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../server/tests/filecheck_fixture.json");
        let text = serde_json::to_string_pretty(&v).unwrap() + "\n";
        if std::env::var("QUIRK_UPDATE_GOLDEN").is_ok() {
            fs::write(&golden, &text).unwrap();
        }
        let want: serde_json::Value = serde_json::from_str(&fs::read_to_string(&golden).unwrap()).unwrap();
        assert_eq!(v, want, "collector output changed; got:\n{text}");
        // Without the skip list the result equals the old sequential walk's.
        s.skip_dirs.clear();
        assert_eq!(key(&collect(&s, &TaskCtx::new()).unwrap()), key(&reference_collect(&s, &TaskCtx::new())));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn duplicate_and_nested_roots_walked_once() {
        let tmp = std::env::temp_dir().join(format!("quirk-fc-roots-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("a/b")).unwrap();
        fs::write(tmp.join("a/x.png"), fixture::MZ).unwrap();
        fs::write(tmp.join("a/b/y.png"), fixture::MZ).unwrap();
        let skip = SkipRules::new(&[]);
        let roots = vec![root(&tmp.join("a"), 5), root(&tmp.join("a"), 2), root(&tmp.join("a/b"), 1)];
        let (r, overlap) = resolve_roots(&roots, &skip);
        assert_eq!(r.len(), 1, "covered roots are dropped");
        assert!(!overlap);
        // Inner root reaches deeper than the outer one: both kept, dedupe on.
        let (r, overlap) = resolve_roots(&[root(&tmp.join("a"), 0), root(&tmp.join("a/b"), 3)], &skip);
        assert_eq!((r.len(), overlap), (2, true));
        let res = collect(&spec(vec![root(&tmp.join("a"), 5), root(&tmp.join("a/b"), 1)], 0, 0), &TaskCtx::new()).unwrap();
        assert_eq!((res.scanned, res.mismatches.len()), (2, 2));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn skip_list_needs_marker() {
        let tmp = std::env::temp_dir().join(format!("quirk-fc-skip-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("real/node_modules/pkg")).unwrap();
        fs::write(tmp.join("real/package.json"), b"{}").unwrap();
        fs::write(tmp.join("real/node_modules/pkg/a.png"), fixture::MZ).unwrap();
        // No package.json next to it: not a real dependency folder.
        fs::create_dir_all(tmp.join("fake/node_modules")).unwrap();
        fs::write(tmp.join("fake/node_modules/b.png"), fixture::MZ).unwrap();
        let mut s = spec(vec![root(&tmp, 5)], 0, 0);
        s.skip_dirs = plan_skip_dirs();
        let r = collect(&s, &TaskCtx::new()).unwrap();
        assert_eq!(r.mismatches.len(), 1);
        assert!(r.mismatches[0].path.ends_with("b.png"));
        assert_eq!(r.dirs_skipped, 1);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn time_budget_reports_truncation() {
        let tmp = std::env::temp_dir().join(format!("quirk-fc-budget-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        for i in 0..3000 {
            fs::write(tmp.join(format!("f{i}.exe")), fixture::MZ).unwrap();
        }
        let mut s = spec(vec![root(&tmp, 1)], 0, 0);
        s.time_budget_ms = 1;
        let r = collect(&s, &TaskCtx::new()).unwrap();
        assert!(r.truncated);
        assert_eq!(r.stopped.as_deref(), Some("time_budget"));
        assert!(r.scanned < 3000, "{}", r.scanned);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn read_order_follows_server_list() {
        // The server lists .png before .exe: the .png found last is read first,
        // a huge .exe after the other executables.
        let expected: Vec<(String, Vec<String>)> =
            vec![(".png".into(), vec!["89504e47".into()]), ("EXE".into(), vec!["4d5a".into()]), (".dll".into(), vec!["4d5a".into()])];
        let m = Magic::new(&expected);
        assert_eq!(m.names, vec![".png", ".exe", ".dll"]);
        let c = |p: &str, size: u64| Candidate { path: PathBuf::from(p), ext: m.index[&fswalk::extension_lower(Path::new(p))], size };
        let cands = vec![c("big.exe", LARGE_FILE + 1), c("a.exe", 10), c("x.dll", 10), c("b.exe", 10), c("z.png", 10)];
        let order: Vec<&str> = read_order(&cands).into_iter().map(|i| cands[i].path.to_str().unwrap()).collect();
        assert_eq!(order, vec!["z.png", "a.exe", "b.exe", "big.exe", "x.dll"]);
    }

    #[test]
    fn mismatch_reported() {
        let tmp = std::env::temp_dir().join(format!("quirk-fc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("ok.png"), b"\x89PNG\r\n\x1a\nxxxx").unwrap();
        fs::write(tmp.join("bad.png"), b"PK\x03\x04xxxxxxxx").unwrap();
        fs::write(tmp.join("other.txt"), b"hello").unwrap();
        fs::write(tmp.join("empty.png"), b"").unwrap();
        let spec = FileCheckSpec {
            roots: vec![root(&tmp, 1)],
            expected: vec![(".png".into(), vec!["89504e47".into()])],
            max_files: 100,
            max_reported: 100,
            skip_dirs: vec![],
            time_budget_ms: 60_000,
            threads: 0,
        };
        let r = collect(&spec, &TaskCtx::new()).unwrap();
        assert_eq!((r.scanned, r.candidates, r.files_seen), (2, 2, 4));
        assert_eq!(r.mismatches.len(), 1);
        assert_eq!(r.mismatches[0].magic_hex, "504b030478787878");
        assert!(!r.truncated && r.stopped.is_none());
        let _ = fs::remove_dir_all(&tmp);
    }

    /// `QUIRK_BENCH_DIR=/some/dir cargo test --release -p quirk-agent bench_file_check -- --ignored --nocapture`
    /// Options: `QUIRK_BENCH_RUNS`, `QUIRK_BENCH_THREADS`, `QUIRK_BENCH_NO_SKIP=1`,
    /// `QUIRK_BENCH_WALK_ONLY=1` (no extension inspected: phase 1 alone),
    /// `QUIRK_BENCH_OPEN_DELAY_US=n` (simulated cost per open; also times the
    /// old sequential algorithm under the same cost).
    #[test]
    #[ignore]
    fn bench_file_check() {
        let root = fixture::profile_dir("profile");
        if !root.join("Downloads").exists() {
            let t = Instant::now();
            let n = fixture::build_profile(&root, 1.0);
            eprintln!("built {n} files in {:?}", t.elapsed());
        }
        fixture::set_profile_env(&root);
        let env = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u32>().ok());
        let mut s = spec(plan_roots(), 100_000, 2000);
        s.skip_dirs = if env("QUIRK_BENCH_NO_SKIP") == Some(1) { vec![] } else { plan_skip_dirs() };
        s.threads = env("QUIRK_BENCH_THREADS").unwrap_or(4);
        s.time_budget_ms = 90_000;
        if env("QUIRK_BENCH_WALK_ONLY") == Some(1) {
            s.expected.clear();
        }
        let delay = env("QUIRK_BENCH_OPEN_DELAY_US").unwrap_or(0);
        OPEN_DELAY_US.store(delay as u64, Ordering::Relaxed);
        if delay > 0 {
            let mut old_spec = spec(plan_roots(), 60_000, 2000);
            old_spec.expected = s.expected.clone();
            let t = Instant::now();
            let r = reference_collect(&old_spec, &TaskCtx::new());
            eprintln!("old algorithm: {:?} scanned={} mismatches={}", t.elapsed(), r.scanned, r.mismatches.len());
        }
        for i in 0..env("QUIRK_BENCH_RUNS").unwrap_or(3) {
            let t = Instant::now();
            let r = collect(&s, &TaskCtx::new()).unwrap();
            eprintln!(
                "run {i}: {:?} threads={} files_seen={} candidates={} scanned={} mismatches={} dirs_skipped={} stopped={:?}",
                t.elapsed(),
                s.threads,
                r.files_seen,
                r.candidates,
                r.scanned,
                r.mismatches.len(),
                r.dirs_skipped,
                r.stopped
            );
        }
    }
}
