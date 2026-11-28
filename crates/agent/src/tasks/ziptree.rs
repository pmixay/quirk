//! Jar-in-jar analysis at any depth, with zip-bomb protection
//! (docs/nested-jars.md).
//!
//! Every archive found inside a top-level jar (`.jar`, `.zip`, `.litemod`
//! entries, wherever they sit) is decompressed into memory, hashed, read like a
//! top-level jar (metadata, entry samples, embedded jar names) and walked in
//! turn. Safety rules:
//!
//! * declared sizes are never trusted: every decompression streams into a
//!   buffer with a hard cap (per entry, and per top-level jar across all
//!   depths), checks a deadline, and ignores the declared uncompressed size
//!   and CRC the way Java does (a lying header must not hide content the game
//!   can still load);
//! * a central directory is only parsed after an end-of-central-directory
//!   pre-check bounds its entry count (per archive and per jar);
//! * recursion is caught by content hash (an archive identical to one of its
//!   ancestors: zip quines, self-containing jars); identical archives are
//!   inspected once per scan; entries pointing at the same bytes are read once;
//!   the depth limit is only a last-resort net;
//! * the structure of every archive is checked from its raw central directory
//!   (overlapping entries, local headers that disagree with the central
//!   directory or that it does not list, impossible or bomb-sized declared
//!   sizes);
//! * reaching a budget stops descending and is reported; it never fails the
//!   scan.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufReader, Cursor, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{Duration, Instant};

use quirk_proto::msg::{JarInfo, JarMeta, ModScanSpec, NestedArchive, NestedJar, NestedScanSpec, NestedStats, ZipFinding};
use zip::{CompressionMethod, ZipArchive};

use super::mods;

/// Metadata files (fabric.mod.json, mods.toml, ...) are read up to this size.
pub const MAX_META_BYTES: u64 = 1 << 20;
/// Names of embedded jars listed per archive (`nested_jars`, legacy field).
pub const MAX_NESTED: usize = 64;
/// Central directories larger than this are not walked for structure checks.
const MAX_CD_BYTES: u64 = 64 << 20;
/// Bytes of gaps between entries searched for unlisted local headers.
const MAX_GAP_SCAN: u64 = 32 << 20;
/// Smallest possible zip (an empty end-of-central-directory record).
const MIN_ZIP: u64 = 22;
/// Upper bound of deflate's compression ratio (258-byte matches in 2 bits).
const DEFLATE_MAX_RATIO: u64 = 1032;
const CHUNK: usize = 64 * 1024;
/// Identical copies of one nested archive reported per archive (real mods:
/// at most 2); the rest only count towards the fan-out finding.
const MAX_REPORTED_COPIES: u32 = 16;

const SIG_LOCAL: u32 = 0x0403_4b50;
const SIG_CENTRAL: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_EOCD64: u32 = 0x0606_4b50;
const SIG_EOCD64_LOC: u32 = 0x0706_4b50;

// ---------------------------------------------------------------------------
// Random access to an archive's bytes (a file on disk or a decompressed buffer)
// ---------------------------------------------------------------------------

pub trait Src {
    fn len(&self) -> u64;
    /// Fills `buf` from `off`; errors when the range is outside the archive.
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()>;
}

fn eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "outside the archive")
}

pub struct MemSrc<'a>(pub &'a [u8]);

impl Src for MemSrc<'_> {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        let start = usize::try_from(off).map_err(|_| eof())?;
        let end = start.checked_add(buf.len()).ok_or_else(eof)?;
        buf.copy_from_slice(self.0.get(start..end).ok_or_else(eof)?);
        Ok(())
    }
}

/// Buffered file access; forward reads close to the current position keep the
/// buffer (local headers are read in file order).
pub struct FileSrc {
    r: BufReader<File>,
    pos: Option<u64>,
    len: u64,
}

impl FileSrc {
    pub fn open(path: &Path) -> io::Result<Self> {
        let f = File::open(path)?;
        let len = f.metadata()?.len();
        Ok(FileSrc { r: BufReader::with_capacity(CHUNK, f), pos: Some(0), len })
    }
}

impl Src for FileSrc {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        if off.checked_add(buf.len() as u64).is_none_or(|end| end > self.len) {
            return Err(eof());
        }
        match self.pos.and_then(|p| i64::try_from(off as i128 - p as i128).ok()) {
            Some(0) => {}
            Some(d) => self.r.seek_relative(d)?,
            None => {
                self.r.seek(SeekFrom::Start(off))?;
            }
        }
        self.pos = None;
        self.r.read_exact(buf)?;
        self.pos = Some(off + buf.len() as u64);
        Ok(())
    }
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap_or([0; 8]))
}

// ---------------------------------------------------------------------------
// End of central directory pre-check
// ---------------------------------------------------------------------------

/// What the end-of-central-directory record declares (zip64 resolved).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Eocd {
    pub entries: u64,
    pub cd_size: u64,
    pub cd_offset: u64,
}

/// Finds the last end-of-central-directory record whose comment fits in the
/// archive, before any parser allocates per-entry state.
pub fn read_eocd(src: &mut dyn Src) -> Option<Eocd> {
    let len = src.len();
    if len < MIN_ZIP {
        return None;
    }
    let tail_len = len.min(MIN_ZIP + 0xFFFF);
    let start = len - tail_len;
    let mut tail = vec![0u8; tail_len as usize];
    src.read_at(start, &mut tail).ok()?;
    // The last record whose comment fits; else the last signature at all
    // (truncated comment), like the zip crate.
    let mut fallback = None;
    let mut i = tail.len() - MIN_ZIP as usize;
    let i = loop {
        if u32_at(&tail, i) == SIG_EOCD {
            if i + MIN_ZIP as usize + u16_at(&tail, i + 20) as usize <= tail.len() {
                break i;
            }
            fallback = fallback.or(Some(i));
        }
        if i == 0 {
            break fallback?;
        }
        i -= 1;
    };
    let mut e = Eocd {
        entries: u16_at(&tail, i + 10) as u64,
        cd_size: u32_at(&tail, i + 12) as u64,
        cd_offset: u32_at(&tail, i + 16) as u64,
    };
    let pos = start + i as u64;
    if (e.entries == 0xFFFF || e.cd_size == 0xFFFF_FFFF || e.cd_offset == 0xFFFF_FFFF) && pos >= 20 {
        let mut loc = [0u8; 20];
        if src.read_at(pos - 20, &mut loc).is_ok() && u32_at(&loc, 0) == SIG_EOCD64_LOC {
            let mut rec = [0u8; 56];
            // At the offset the locator names, else right before the locator
            // (data prepended to the archive shifts the stated offset).
            let found = [u64_at(&loc, 8), (pos - 20).saturating_sub(56)]
                .into_iter()
                .any(|off| src.read_at(off, &mut rec).is_ok() && u32_at(&rec, 0) == SIG_EOCD64);
            if found {
                e = Eocd { entries: u64_at(&rec, 32), cd_size: u64_at(&rec, 40), cd_offset: u64_at(&rec, 48) };
            }
        }
    }
    Some(e)
}

// ---------------------------------------------------------------------------
// Capped streaming reads
// ---------------------------------------------------------------------------

/// Deadline and cancellation shared by everything one top-level jar does.
pub struct Clock<'a> {
    pub deadline: Instant,
    pub cancelled: &'a dyn Fn() -> bool,
}

impl Clock<'_> {
    fn stop(&self) -> Option<Stop> {
        if (self.cancelled)() {
            Some(Stop::Cancelled)
        } else if Instant::now() >= self.deadline {
            Some(Stop::Time)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Stop {
    /// More than the cap would have been produced.
    Cap,
    /// Stopped early: already inflated like a zip bomb.
    Bomb,
    Time,
    Cancelled,
    Io(String),
    Unsupported(String),
    Encrypted,
}

impl Stop {
    fn describe(&self) -> String {
        match self {
            Stop::Cap => "larger than the size cap".into(),
            Stop::Bomb => "inflates like a zip bomb (stopped early)".into(),
            Stop::Time => "time budget used up".into(),
            Stop::Cancelled => "scan cancelled".into(),
            Stop::Io(e) => format!("unreadable: {e}"),
            Stop::Unsupported(m) => format!("unsupported compression method {m}"),
            Stop::Encrypted => "encrypted".into(),
        }
    }
}

/// Counts the compressed bytes a decoder consumed.
struct Counting<'c, R> {
    r: R,
    n: &'c Cell<u64>,
}

impl<R: Read> Read for Counting<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let k = self.r.read(buf)?;
        self.n.set(self.n.get() + k as u64);
        Ok(k)
    }
}

/// Inflation that is a bomb whatever comes next: at least `min_bytes` out at
/// `ratio`:1 or more (real nested jars stay below 8:1).
#[derive(Clone, Copy)]
struct BombAt {
    min_bytes: u64,
    ratio: u64,
}

/// Output of one capped read: the bytes produced (complete unless `stop`).
struct Read1 {
    data: Vec<u8>,
    /// Bytes the decoder produced, including any past the cap.
    produced: u64,
    compressed: u64,
    /// Compressed bytes consumed to produce them (the ratio's denominator
    /// when the read stops at the cap).
    consumed: u64,
    crc_declared: u32,
    stop: Option<Stop>,
}

/// Streams entry `idx` through our own decoder: the raw data is bounded by
/// the central directory's compressed size (like Java), the output only by
/// `cap`, and CRC / declared size are not enforced.
fn read_entry_capped<R: Read + Seek>(zip: &mut ZipArchive<R>, idx: usize, cap: u64, bomb: Option<BombAt>, clock: &Clock) -> Read1 {
    let mut out = Read1 { data: Vec::new(), produced: 0, compressed: 0, consumed: 0, crc_declared: 0, stop: None };
    let raw = match zip.by_index_raw(idx) {
        Ok(r) => r,
        Err(e) => {
            out.stop = Some(Stop::Io(e.to_string()));
            return out;
        }
    };
    out.compressed = raw.compressed_size();
    out.crc_declared = raw.crc32();
    if raw.encrypted() {
        out.stop = Some(Stop::Encrypted);
        return out;
    }
    let hint = raw.size().min(cap).min(16 << 20) as usize;
    let method = raw.compression();
    let consumed = Cell::new(0u64);
    let mut counting = Counting { r: raw, n: &consumed };
    match method {
        CompressionMethod::Stored => pump(&mut counting, cap, hint, None, &consumed, clock, &mut out),
        CompressionMethod::Deflated => pump(flate2::read::DeflateDecoder::new(&mut counting), cap, hint, bomb, &consumed, clock, &mut out),
        other => out.stop = Some(Stop::Unsupported(format!("{other:?}"))),
    }
    out.consumed = consumed.get();
    out
}

/// SHA-256 of an entry's raw (compressed) bytes, to find identical copies
/// without inflating them. `None` when unreadable or out of time.
fn raw_digest<R: Read + Seek>(zip: &mut ZipArchive<R>, idx: usize, clock: &Clock) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let mut raw = zip.by_index_raw(idx).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = match raw.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        h.update(&buf[..n]);
        if clock.stop().is_some() {
            return None;
        }
    }
    Some(h.finalize().into())
}

fn pump<R: Read>(mut r: R, cap: u64, hint: usize, bomb: Option<BombAt>, consumed: &Cell<u64>, clock: &Clock, out: &mut Read1) {
    out.data = Vec::with_capacity(hint);
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                out.stop = Some(Stop::Io(e.to_string()));
                return;
            }
        };
        out.produced += n as u64;
        if out.produced > cap {
            let keep = (cap - out.data.len() as u64) as usize;
            out.data.extend_from_slice(&buf[..keep.min(n)]);
            out.stop = Some(Stop::Cap);
            return;
        }
        out.data.extend_from_slice(&buf[..n]);
        // Checked every 64 KiB chunk: a clock read and a division.
        if let Some(s) = clock.stop() {
            out.stop = Some(s);
            return;
        }
        if bomb.is_some_and(|b| out.produced >= b.min_bytes && out.produced / consumed.get().max(1) >= b.ratio) {
            out.stop = Some(Stop::Bomb);
            return;
        }
    }
}

/// `1.5 GiB`, `640 KiB`, `12 B`.
fn human(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

fn hashes(data: &[u8]) -> (String, String, String) {
    use md5::Md5;
    use sha1::Sha1;
    use sha2::{Digest, Sha512};
    (hex::encode(Md5::digest(data)), hex::encode(Sha1::digest(data)), hex::encode(Sha512::digest(data)))
}

// ---------------------------------------------------------------------------
// Facts of one archive (shared by top-level jars and nested archives)
// ---------------------------------------------------------------------------

/// A nested-archive candidate inside an archive.
#[derive(Debug, Clone)]
struct Cand {
    idx: usize,
    name: String,
    header_start: u64,
    csize: u64,
    size: u64,
    crc: u32,
    method: u16,
}

#[derive(Debug, Default)]
struct Facts {
    entry_count: u32,
    class_count: u32,
    entry_samples: Vec<String>,
    nested_jars: Vec<NestedJar>,
    meta: JarMeta,
    cands: Vec<Cand>,
    meta_bytes: u64,
}

/// Entry name; names zip can't decode (bad UTF-8 / code page) are kept
/// lossily instead of being dropped, so obfuscated jars still get inspected.
pub fn entry_name(e: &zip::read::ZipFileEntry<'_>) -> String {
    e.name().map(|n| n.into_owned()).unwrap_or_else(|_| String::from_utf8_lossy(e.name_raw()).into_owned())
}

struct Opts<'a> {
    hints: &'a [String],
    max_samples: usize,
    nested_list_min: u64,
    exts: Vec<String>,
}

fn collect_facts<R: Read + Seek>(zip: &mut ZipArchive<R>, o: &Opts, clock: &Clock) -> Facts {
    let mut f = Facts { entry_count: zip.len() as u32, ..Default::default() };
    // Matches per hint, so one noisy hint (hundreds of xaero classes) can't
    // push an injected cheat package out of the sample.
    let mut per_hint: Vec<Vec<String>> = vec![Vec::new(); o.hints.len()];
    let mut meta_names: Vec<(String, usize)> = Vec::new();
    for i in 0..zip.len() {
        let Ok(e) = zip.by_index_data(i) else { continue };
        let name = entry_name(&e);
        let (size, csize, header_start, is_dir, crc) = (e.size(), e.compressed_size(), e.header_start(), e.is_dir(), e.crc32());
        let method = match e.compression() {
            CompressionMethod::Stored => 0,
            CompressionMethod::Deflated => 8,
            _ => 0xFFFF,
        };
        let lower = name.to_lowercase();
        if lower.ends_with(".class") {
            f.class_count += 1;
        }
        if lower.ends_with(".jar") && size >= o.nested_list_min && f.nested_jars.len() < MAX_NESTED {
            f.nested_jars.push(NestedJar { name: name.clone(), size });
        }
        if !is_dir && csize > 0 && o.exts.iter().any(|x| lower.ends_with(x.as_str())) {
            f.cands.push(Cand { idx: i, name: name.clone(), header_start, csize, size, crc, method });
        }
        if let Some(h) = o.hints.iter().position(|h| lower.contains(h.as_str())) {
            if per_hint[h].len() < o.max_samples {
                per_hint[h].push(name.clone());
            }
        }
        if mods::is_meta_candidate(&lower) {
            meta_names.push((name, i));
        }
    }
    f.entry_samples = mods::round_robin(per_hint, o.max_samples);
    let names: Vec<String> = meta_names.iter().map(|(n, _)| n.clone()).collect();
    let mut meta_bytes = 0u64;
    f.meta = mods::read_metadata(&names, &mut |want: &str| {
        let idx = meta_names.iter().find(|(n, _)| n == want)?.1;
        let r = read_entry_capped(zip, idx, MAX_META_BYTES, None, clock);
        meta_bytes += r.data.len() as u64;
        match r.stop {
            None | Some(Stop::Cap) => {
                let s = String::from_utf8_lossy(&r.data).into_owned();
                Some(s.trim_start_matches('\u{feff}').to_string())
            }
            Some(_) => None,
        }
    });
    f.meta_bytes = meta_bytes;
    f
}

// ---------------------------------------------------------------------------
// Structure checks from the raw central directory
// ---------------------------------------------------------------------------

struct CdEntry {
    header_start: u64,
    csize: u64,
    usize: u64,
    crc: u32,
    method: u16,
    name: std::ops::Range<usize>,
}

/// Limits the structure checks need.
pub struct Thresholds {
    pub ratio_max: u64,
    pub declared_entry_min: u64,
    pub declared_total_min: u64,
    pub declared_total_ratio: u64,
}

fn finding(kind: &str, chain: &[String], detail: String, count: u64, bytes: u64) -> ZipFinding {
    ZipFinding { kind: kind.into(), chain: chain.to_vec(), detail, count, bytes }
}

fn show(name: &[u8]) -> String {
    crate::util::truncate_chars(&String::from_utf8_lossy(name), 80)
}

/// Overlaps, local/central header disagreements, unlisted local headers,
/// declared sizes and duplicate names of one archive.
pub fn structure_checks(src: &mut dyn Src, eocd: &Eocd, archive_offset: u64, cd_start: u64, chain: &[String], t: &Thresholds) -> Vec<ZipFinding> {
    let mut out = Vec::new();
    let len = src.len();
    if eocd.cd_size > MAX_CD_BYTES || cd_start.checked_add(eocd.cd_size).is_none_or(|e| e > len) {
        return out;
    }
    let mut cd = vec![0u8; eocd.cd_size as usize];
    if src.read_at(cd_start, &mut cd).is_err() {
        return out;
    }

    // 1. raw central directory, duplicates included (the zip crate keeps one
    //    entry per name)
    let mut ents: Vec<CdEntry> = Vec::with_capacity(eocd.entries.min(cd.len() as u64 / 46) as usize);
    let mut p = 0usize;
    while (ents.len() as u64) < eocd.entries && p + 46 <= cd.len() && u32_at(&cd, p) == SIG_CENTRAL {
        let (nlen, xlen, klen) = (u16_at(&cd, p + 28) as usize, u16_at(&cd, p + 30) as usize, u16_at(&cd, p + 32) as usize);
        let name = p + 46..p + 46 + nlen;
        let end = p + 46 + nlen + xlen + klen;
        if end > cd.len() {
            break;
        }
        let mut e = CdEntry {
            header_start: u32_at(&cd, p + 42) as u64,
            csize: u32_at(&cd, p + 20) as u64,
            usize: u32_at(&cd, p + 24) as u64,
            crc: u32_at(&cd, p + 16),
            method: u16_at(&cd, p + 10),
            name,
        };
        // zip64 extra: the fields that are 0xFFFFFFFF in the fixed header, in order
        let mut x = p + 46 + nlen;
        let xend = x + xlen;
        while x + 4 <= xend {
            let (id, sz) = (u16_at(&cd, x), u16_at(&cd, x + 2) as usize);
            let body = x + 4;
            if body + sz > xend {
                break;
            }
            if id == 1 {
                let mut q = body;
                for field in [&mut e.usize, &mut e.csize, &mut e.header_start] {
                    if *field == 0xFFFF_FFFF && q + 8 <= body + sz {
                        *field = u64_at(&cd, q);
                        q += 8;
                    }
                }
            }
            x = body + sz;
        }
        e.header_start = e.header_start.saturating_add(archive_offset);
        ents.push(e);
        p = end;
    }

    // 2. declared sizes and duplicate names
    let mut impossible = (0u64, String::new());
    let mut big = (0u64, 0u64, String::new());
    let mut total: u64 = 0;
    let mut names: HashSet<&[u8]> = HashSet::with_capacity(ents.len());
    let mut dup_names = 0u64;
    for e in &ents {
        let name = &cd[e.name.clone()];
        if !names.insert(name) {
            dup_names += 1;
        }
        total = total.saturating_add(e.usize);
        let lie = match e.method {
            0 => e.usize != e.csize,
            8 => e.usize > e.csize.saturating_mul(DEFLATE_MAX_RATIO).saturating_add(1024),
            _ => false,
        };
        if lie {
            impossible.0 += 1;
            if impossible.1.is_empty() {
                impossible.1 = show(name);
            }
        }
        if e.usize >= t.declared_entry_min && e.usize >= e.csize.max(1).saturating_mul(t.ratio_max) {
            big.0 += 1;
            if e.usize > big.1 {
                big.1 = e.usize;
                big.2 = show(name);
            }
        }
    }
    if impossible.0 > 0 {
        out.push(finding(
            "declared_impossible",
            chain,
            format!("{} entries declare a size their compression cannot produce (e.g. {})", impossible.0, impossible.1),
            impossible.0,
            0,
        ));
    }
    if big.0 > 0 {
        out.push(finding(
            "declared_entry",
            chain,
            format!("{} entries declare a huge size at a ratio of {}:1 or more (largest {}: {})", big.0, t.ratio_max, human(big.1), big.2),
            big.0,
            big.1,
        ));
    }
    if total >= t.declared_total_min && total / len.max(1) >= t.declared_total_ratio {
        out.push(finding(
            "declared_total",
            chain,
            format!("entries declare {} in total from a {} archive ({}:1)", human(total), human(len), total / len.max(1)),
            ents.len() as u64,
            total,
        ));
    }
    if dup_names > 0 {
        out.push(finding("duplicate_names", chain, format!("{dup_names} entries repeat an earlier entry name"), dup_names, 0));
    }

    // 3. local headers, in file order
    let mut order: Vec<usize> = (0..ents.len()).collect();
    order.sort_by_key(|&i| (ents[i].header_start, ents[i].csize));
    let mut ranges: Vec<(u64, u64, usize)> = Vec::with_capacity(ents.len());
    let (mut bad_local, mut name_mismatch, mut method_mismatch, mut size_mismatch, mut outside) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut example = String::new();
    let mut lh = [0u8; 30];
    let mut lname = Vec::new();
    for &i in &order {
        let e = &ents[i];
        let cname = &cd[e.name.clone()];
        if src.read_at(e.header_start, &mut lh).is_err() || u32_at(&lh, 0) != SIG_LOCAL {
            bad_local += 1;
            if example.is_empty() {
                example = show(cname);
            }
            continue;
        }
        let (flags, method, nlen, xlen) = (u16_at(&lh, 6), u16_at(&lh, 8), u16_at(&lh, 26) as u64, u16_at(&lh, 28) as u64);
        lname.resize(nlen as usize, 0);
        if src.read_at(e.header_start + 30, &mut lname).is_err() || lname.as_slice() != cname {
            name_mismatch += 1;
            if example.is_empty() {
                example = show(cname);
            }
        }
        if method != e.method {
            method_mismatch += 1;
        }
        if flags & 8 == 0 {
            let (lcrc, lcs, lus) = (u32_at(&lh, 14), u32_at(&lh, 18) as u64, u32_at(&lh, 22) as u64);
            let size_differs = |l: u64, c: u64| l != 0xFFFF_FFFF && c < 0xFFFF_FFFF && l != c;
            if lcrc != e.crc || size_differs(lcs, e.csize) || size_differs(lus, e.usize) {
                size_mismatch += 1;
            }
        }
        let data_start = e.header_start + 30 + nlen + xlen;
        let data_end = data_start.saturating_add(e.csize);
        if data_end > len {
            outside += 1;
        }
        ranges.push((e.header_start, data_end, i));
    }
    if bad_local + name_mismatch + method_mismatch + outside > 0 {
        out.push(finding(
            "header_mismatch",
            chain,
            format!(
                "local headers disagree with the central directory: {bad_local} missing or invalid, {name_mismatch} with another \
                 name, {method_mismatch} with another compression method, {outside} pointing past the end (e.g. {example})"
            ),
            bad_local + name_mismatch + method_mismatch + outside,
            0,
        ));
    }
    if size_mismatch > 0 {
        out.push(finding(
            "header_size_mismatch",
            chain,
            format!("{size_mismatch} local headers declare another CRC or size than the central directory"),
            size_mismatch,
            0,
        ));
    }

    // 4. overlapping entries (several entries sharing bytes: non-recursive zip bomb)
    let mut marked = vec![false; ents.len()];
    let mut same_data = 0u64;
    let mut cur: Option<(u64, u64, usize)> = None; // (start, max end, owner)
    for &(s, e, i) in &ranges {
        if let Some((cs, ce, owner)) = cur {
            if s < ce {
                marked[i] = true;
                marked[owner] = true;
                if s == cs {
                    same_data += 1;
                }
                if e > ce {
                    cur = Some((s, e, i));
                }
                continue;
            }
        }
        cur = Some((s, e, i));
    }
    let overlapping = marked.iter().filter(|m| **m).count() as u64;
    if overlapping > 0 {
        let declared: u64 = ents.iter().zip(&marked).filter(|(_, m)| **m).fold(0u64, |a, (e, _)| a.saturating_add(e.usize));
        out.push(finding(
            "overlapping_entries",
            chain,
            format!(
                "{overlapping} entries share bytes with another entry ({same_data} start at the same local header); together they \
                 declare {}",
                human(declared)
            ),
            overlapping,
            declared,
        ));
    }

    // 5. local headers in the gaps that the central directory does not list
    let mut hidden = 0u64;
    let mut scanned = 0u64;
    let mut gaps: Vec<(u64, u64)> = Vec::new();
    let mut end = ranges.first().map(|r| r.0).unwrap_or(cd_start);
    for &(s, e, _) in &ranges {
        if s > end {
            gaps.push((end, s));
        }
        end = end.max(e);
    }
    if cd_start > end {
        gaps.push((end, cd_start));
    }
    let mut gap = Vec::new();
    for (s, e) in gaps {
        let n = e - s;
        if n < 30 || scanned + n > MAX_GAP_SCAN {
            continue;
        }
        scanned += n;
        gap.resize(n as usize, 0);
        if src.read_at(s, &mut gap).is_err() {
            continue;
        }
        let mut k = 0usize;
        while k + 30 <= gap.len() {
            if u32_at(&gap, k) == SIG_LOCAL {
                let (ver, method, nlen) = (u16_at(&gap, k + 4), u16_at(&gap, k + 8), u16_at(&gap, k + 26) as usize);
                if ver <= 100 && method <= 99 && nlen > 0 && k + 30 + nlen <= gap.len() {
                    hidden += 1;
                    k += 30 + nlen;
                    continue;
                }
            }
            k += 1;
        }
    }
    if hidden > 0 {
        out.push(finding(
            "hidden_local_entries",
            chain,
            format!("{hidden} local file headers between entries are not listed in the central directory (visible to stream readers only)"),
            hidden,
            0,
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// The walk
// ---------------------------------------------------------------------------

/// Per-scan state: nested-analysis time, reported nodes, contents already
/// reported in full (later copies are sent as duplicates).
#[derive(Default)]
pub struct ScanState {
    time_used: Duration,
    nodes: u64,
    reported: HashSet<String>,
    /// Findings inside an already-reported archive, relative to it, so a later
    /// copy in another jar carries them too.
    subtree_findings: HashMap<String, Vec<ZipFinding>>,
}

/// Agent-side ceilings over whatever the server sends.
fn clamp(s: &NestedScanSpec) -> NestedScanSpec {
    let mut l = s.clone();
    l.max_depth = l.max_depth.clamp(1, 64);
    l.max_total_bytes = l.max_total_bytes.clamp(1 << 20, 4 << 30);
    l.max_entry_bytes = l.max_entry_bytes.clamp(64 << 10, 1 << 30).min(l.max_total_bytes);
    l.max_archive_entries = l.max_archive_entries.clamp(1000, 2_000_000);
    l.max_total_entries = l.max_total_entries.clamp(l.max_archive_entries, 4_000_000);
    l.max_archives = l.max_archives.clamp(1, 20_000);
    l.jar_time_ms = l.jar_time_ms.clamp(100, 600_000);
    l.ratio_max = l.ratio_max.max(2);
    l.ratio_min_bytes = l.ratio_min_bytes.max(1 << 20);
    l.declared_total_ratio = l.declared_total_ratio.max(2);
    l.fanout_min = l.fanout_min.max(2);
    l.extensions = l.extensions.iter().map(|x| x.to_lowercase()).filter(|x| !x.is_empty()).collect();
    l
}

struct Walk<'a> {
    lim: NestedScanSpec,
    opts: Opts<'a>,
    state: &'a mut ScanState,
    clock: Clock<'a>,
    bytes_left: u64,
    entries_left: u64,
    archives_left: u32,
    /// Raw (compressed) bytes that may still be hashed to find identical copies.
    raw_left: u64,
    nodes: Vec<NestedArchive>,
    findings: Vec<ZipFinding>,
    /// sha512 of the archives containing the one being walked (top first).
    ancestors: Vec<(String, usize)>,
    tree_seen: HashSet<String>,
    stats: NestedStats,
    halted: bool,
    reported_stops: HashSet<&'static str>,
}

impl Walk<'_> {
    fn thresholds(&self) -> Thresholds {
        Thresholds {
            ratio_max: self.lim.ratio_max as u64,
            declared_entry_min: self.lim.declared_entry_min,
            declared_total_min: self.lim.declared_total_min,
            declared_total_ratio: self.lim.declared_total_ratio as u64,
        }
    }

    /// Records a budget stop once per jar (later hits add to its count).
    fn budget(&mut self, kind: &'static str, chain: &[String], detail: String, count: u64) {
        if self.reported_stops.insert(kind) {
            self.findings.push(finding(kind, chain, detail, count, 0));
        } else if let Some(f) = self.findings.iter_mut().rev().find(|f| f.kind == kind) {
            f.count += count;
        }
    }

    fn halt_reason(&mut self) -> Option<(&'static str, String)> {
        if self.halted {
            return Some(("", String::new()));
        }
        let r = match self.clock.stop() {
            Some(Stop::Cancelled) => Some(("", String::new())),
            Some(_) => Some(("budget_time", format!("time budget used up ({} ms per jar or the scan-wide budget)", self.lim.jar_time_ms))),
            None if self.archives_left == 0 => Some(("budget_archives", format!("{} nested archives inspected", self.lim.max_archives))),
            None if self.bytes_left == 0 => Some(("budget_bytes", format!("{} decompressed", human(self.lim.max_total_bytes)))),
            None if self.state.nodes >= self.lim.scan_max_nodes as u64 => {
                Some(("budget_nodes", format!("{} nested archives reported in this scan", self.lim.scan_max_nodes)))
            }
            None => None,
        };
        if r.is_some() {
            self.halted = true;
        }
        r
    }

    fn push(&mut self, node: NestedArchive) -> usize {
        self.state.nodes += 1;
        self.nodes.push(node);
        self.nodes.len() - 1
    }

    /// Opens a decompressed archive, fills `nodes[idx]` and walks its children.
    fn open_nested(&mut self, data: &[u8], chain: &[String], depth: u32, idx: usize) {
        let mut src = MemSrc(data);
        let Some(eocd) = read_eocd(&mut src) else {
            return;
        };
        if let Some(skip) = self.entry_gate(&eocd, chain) {
            self.nodes[idx].zip_ok = true;
            self.nodes[idx].skipped = Some(skip);
            return;
        }
        let Ok(mut zip) = ZipArchive::new(Cursor::new(data)) else {
            return;
        };
        self.entries_left = self.entries_left.saturating_sub(zip.len() as u64);
        self.stats.entries += zip.len() as u64;
        let facts = collect_facts(&mut zip, &self.opts, &self.clock);
        self.bytes_left = self.bytes_left.saturating_sub(facts.meta_bytes);
        self.stats.bytes += facts.meta_bytes;
        let t = self.thresholds();
        let found = structure_checks(&mut src, &eocd, zip.offset(), zip.central_directory_start(), chain, &t);
        self.findings.extend(found);
        let n = &mut self.nodes[idx];
        n.zip_ok = true;
        n.entry_count = facts.entry_count;
        n.class_count = facts.class_count;
        n.entry_samples = facts.entry_samples;
        n.nested_jars = facts.nested_jars;
        n.meta = facts.meta;
        self.children(&mut zip, chain, depth, facts.cands);
    }

    /// Entry-count checks before a central directory is parsed.
    fn entry_gate(&mut self, eocd: &Eocd, chain: &[String]) -> Option<String> {
        if eocd.entries.saturating_mul(46) > eocd.cd_size {
            self.findings.push(finding(
                "entry_count_mismatch",
                chain,
                format!("declares {} entries but its central directory only has room for {}", eocd.entries, eocd.cd_size / 46),
                eocd.entries,
                0,
            ));
            return Some("entry count larger than its central directory".into());
        }
        if eocd.entries > self.lim.max_archive_entries {
            self.findings.push(finding(
                "too_many_entries",
                chain,
                format!("{} entries (limit {} per archive): not opened", eocd.entries, self.lim.max_archive_entries),
                eocd.entries,
                0,
            ));
            return Some(format!("{} entries, more than any real mod", eocd.entries));
        }
        if eocd.entries > self.entries_left {
            self.budget(
                "budget_entries",
                chain,
                format!("{} central-directory entries across nested archives", self.lim.max_total_entries),
                1,
            );
            return Some("entry budget used up".into());
        }
        None
    }

    /// For each candidate, an earlier candidate with the same raw bytes (same
    /// local header, or equal SHA-256 of the compressed data among entries
    /// that share CRC, sizes and method). Hashing is bounded by `raw_left`.
    fn identical_raw<R: Read + Seek>(&mut self, zip: &mut ZipArchive<R>, cands: &[Cand]) -> Vec<Option<usize>> {
        let mut same: Vec<Option<usize>> = vec![None; cands.len()];
        let mut by_header: HashMap<(u64, u64), usize> = HashMap::new();
        let mut by_meta: HashMap<(u32, u64, u64, u16), Vec<usize>> = HashMap::new();
        for (k, c) in cands.iter().enumerate() {
            if let Some(&first) = by_header.get(&(c.header_start, c.csize)) {
                same[k] = Some(first);
                continue;
            }
            by_header.insert((c.header_start, c.csize), k);
            by_meta.entry((c.crc, c.csize, c.size, c.method)).or_default().push(k);
        }
        for members in by_meta.values().filter(|m| m.len() > 1) {
            let mut by_digest: HashMap<[u8; 32], usize> = HashMap::new();
            for &k in members {
                let c = &cands[k];
                if c.csize > self.raw_left {
                    break;
                }
                self.raw_left -= c.csize;
                let Some(d) = raw_digest(zip, c.idx, &self.clock) else { break };
                match by_digest.get(&d) {
                    Some(&first) => same[k] = Some(first),
                    None => {
                        by_digest.insert(d, k);
                    }
                }
            }
        }
        // copies sharing a local header with a deduplicated entry
        for k in 0..same.len() {
            if let Some(r) = same[k] {
                same[k] = Some(same[r].unwrap_or(r));
            }
        }
        same
    }

    fn children<R: Read + Seek>(&mut self, zip: &mut ZipArchive<R>, chain: &[String], depth: u32, cands: Vec<Cand>) {
        if cands.is_empty() {
            return;
        }
        if depth + 1 > self.lim.max_depth {
            self.findings.push(finding(
                "deep_nesting",
                chain,
                format!("archives nested more than {} levels deep: the {} innermost were not opened", self.lim.max_depth, cands.len()),
                cands.len() as u64,
                0,
            ));
            return;
        }
        let same = self.identical_raw(zip, &cands);
        // Fan-out from the raw bytes alone, so a budget stop cannot hide it.
        let mut raw_copies: HashMap<usize, u64> = HashMap::new();
        for root in same.iter().enumerate().map(|(k, r)| r.unwrap_or(k)) {
            *raw_copies.entry(root).or_default() += 1;
        }
        let raw_fanout = raw_copies.values().copied().max().unwrap_or(0);
        let mut node_of: Vec<Option<usize>> = vec![None; cands.len()];
        let mut reported_copies: HashMap<String, u32> = HashMap::new();
        let mut copies: HashMap<String, u64> = HashMap::new();
        let mut crc_bad = 0u64;
        let total = cands.len();
        for (k, c) in cands.into_iter().enumerate() {
            if let Some((kind, detail)) = self.halt_reason() {
                if !kind.is_empty() {
                    self.budget(kind, chain, detail, (total - k) as u64);
                }
                break;
            }
            let mut cchain = chain.to_vec();
            cchain.push(c.name.clone());
            if let Some(first) = same[k].and_then(|root| node_of[root]) {
                // Same raw bytes as an earlier entry: same content, not inflated again.
                let f = &self.nodes[first];
                let key = f.sha512.clone().unwrap_or_else(|| format!("node{first}"));
                let n = reported_copies.entry(key).or_insert(1);
                *n += 1;
                if *n > MAX_REPORTED_COPIES {
                    continue;
                }
                let node = NestedArchive {
                    chain: cchain,
                    size: f.size,
                    compressed_size: c.csize,
                    md5: f.md5.clone(),
                    sha1: f.sha1.clone(),
                    sha512: f.sha512.clone(),
                    zip_ok: f.zip_ok,
                    duplicate: f.sha512.is_some(),
                    skipped: f.skipped.clone(),
                    ..Default::default()
                };
                self.archives_left = self.archives_left.saturating_sub(1);
                self.stats.duplicates += 1;
                node_of[k] = Some(self.push(node));
                continue;
            }
            let cap = self.lim.max_entry_bytes.min(self.bytes_left);
            let bomb = BombAt { min_bytes: self.lim.ratio_min_bytes, ratio: self.lim.ratio_max as u64 };
            let r = read_entry_capped(zip, c.idx, cap, Some(bomb), &self.clock);
            let used = r.produced.min(cap.saturating_add(CHUNK as u64));
            self.bytes_left = self.bytes_left.saturating_sub(used);
            self.stats.bytes += used;
            self.archives_left = self.archives_left.saturating_sub(1);
            let ratio = r.produced / r.consumed.max(1);
            let bomb_ratio = r.produced >= self.lim.ratio_min_bytes && ratio >= self.lim.ratio_max as u64;
            if bomb_ratio {
                self.findings.push(finding(
                    "inflate_ratio",
                    &cchain,
                    format!(
                        "inflated to {}{} from {} of compressed data ({ratio}:1)",
                        if matches!(r.stop, Some(Stop::Cap | Stop::Bomb)) { "more than " } else { "" },
                        human(r.produced),
                        human(r.consumed)
                    ),
                    1,
                    r.produced,
                ));
            }
            let mut node = NestedArchive { chain: cchain.clone(), size: r.data.len() as u64, compressed_size: r.compressed, ..Default::default() };
            node_of[k] = Some(self.nodes.len());
            if let Some(stop) = &r.stop {
                node.skipped = Some(stop.describe());
                match stop {
                    Stop::Cap if cap < self.lim.max_entry_bytes => {
                        self.budget("budget_bytes", chain, format!("{} decompressed", human(self.lim.max_total_bytes)), 1);
                        self.halted = true;
                    }
                    Stop::Cap if !bomb_ratio => self.budget(
                        "entry_too_large",
                        &cchain,
                        format!("nested archive larger than {}: not opened", human(self.lim.max_entry_bytes)),
                        1,
                    ),
                    Stop::Time => {
                        self.budget("budget_time", chain, format!("time budget used up ({} ms per jar)", self.lim.jar_time_ms), 1);
                        self.halted = true;
                    }
                    Stop::Cancelled => self.halted = true,
                    _ => {}
                }
                self.push(node);
                continue;
            }
            let data = r.data;
            let mut crc = flate2::Crc::new();
            crc.update(&data);
            if crc.sum() != r.crc_declared {
                crc_bad += 1;
            }
            let (md5, sha1, sha512) = hashes(&data);
            let seen_here = copies.entry(sha512.clone()).or_default();
            *seen_here += 1;
            if *seen_here > MAX_REPORTED_COPIES as u64 {
                node_of[k] = None;
                continue;
            }
            node.md5 = Some(md5);
            node.sha1 = Some(sha1);
            node.sha512 = Some(sha512.clone());
            let idx = self.nodes.len();
            if let Some((_, alen)) = self.ancestors.iter().find(|(h, _)| *h == sha512) {
                let anc = if *alen == 0 { "the top-level jar".to_string() } else { cchain[..*alen].join(" > ") };
                self.findings.push(finding(
                    "recursive_archive",
                    &cchain,
                    format!("identical to {anc}, which contains it (self-containing archive / zip quine)"),
                    1,
                    data.len() as u64,
                ));
                node.zip_ok = true;
                node.skipped = Some("identical to an archive containing it (recursion)".into());
                self.push(node);
                continue;
            }
            if self.tree_seen.contains(&sha512) || self.state.reported.contains(&sha512) {
                if !self.tree_seen.contains(&sha512) {
                    for f in self.state.subtree_findings.get(&sha512).cloned().unwrap_or_default() {
                        let mut f = f;
                        f.chain = cchain.iter().cloned().chain(f.chain).collect();
                        self.findings.push(f);
                    }
                }
                node.zip_ok = true;
                node.duplicate = true;
                self.stats.duplicates += 1;
                self.push(node);
                continue;
            }
            self.tree_seen.insert(sha512.clone());
            self.stats.archives += 1;
            self.stats.max_depth = self.stats.max_depth.max(depth + 1);
            self.push(node);
            let before = self.findings.len();
            self.ancestors.push((sha512.clone(), cchain.len()));
            self.open_nested(&data, &cchain, depth + 1, idx);
            self.ancestors.pop();
            drop(data);
            self.state.reported.insert(sha512.clone());
            let rel: Vec<ZipFinding> = self.findings[before..]
                .iter()
                .filter(|f| !f.kind.starts_with("budget_"))
                .map(|f| ZipFinding { chain: f.chain.get(cchain.len()..).unwrap_or_default().to_vec(), ..f.clone() })
                .collect();
            if !rel.is_empty() {
                self.state.subtree_findings.insert(sha512, rel);
            }
        }
        let n = copies.values().copied().max().unwrap_or(0).max(raw_fanout);
        if n >= self.lim.fanout_min as u64 {
            self.findings.push(finding(
                "duplicate_fanout",
                chain,
                format!("{n} identical nested archives in one archive: recursive zip bomb pattern (42.zip style)"),
                n,
                0,
            ));
        }
        if crc_bad > 0 {
            self.findings.push(finding("crc_mismatch", chain, format!("{crc_bad} nested archives do not match their declared CRC"), crc_bad, 0));
        }
    }
}

/// Inspects a top-level jar on disk: facts into `info`, structure checks and,
/// when enabled, the nested walk.
pub fn inspect_top(path: &Path, info: &mut JarInfo, spec: &ModScanSpec, hints: &[String], state: &mut ScanState, cancelled: &dyn Fn() -> bool) {
    let lim = clamp(&spec.nested);
    let Ok(mut src) = FileSrc::open(path) else { return };
    let Some(eocd) = read_eocd(&mut src) else { return };
    let started = Instant::now();
    let left = Duration::from_millis(spec.nested.scan_time_ms).saturating_sub(state.time_used);
    let budget = Duration::from_millis(lim.jar_time_ms).min(left);
    let opts = Opts {
        hints,
        max_samples: spec.max_entry_samples as usize,
        nested_list_min: spec.nested_jar_min_size,
        exts: lim.extensions.clone(),
    };
    let mut w = Walk {
        raw_left: lim.max_total_bytes.saturating_mul(2),
        bytes_left: lim.max_total_bytes,
        entries_left: lim.max_total_entries,
        archives_left: lim.max_archives,
        opts,
        state,
        // Top-level facts must not depend on the nested time budget.
        clock: Clock { deadline: started + Duration::from_millis(lim.jar_time_ms.max(10_000)), cancelled },
        nodes: Vec::new(),
        findings: Vec::new(),
        ancestors: info.sha512.clone().map(|h| vec![(h, 0)]).unwrap_or_default(),
        tree_seen: HashSet::new(),
        stats: NestedStats::default(),
        halted: false,
        reported_stops: HashSet::new(),
        lim,
    };
    let gate = w.entry_gate(&eocd, &[]);
    if gate.is_some() {
        info.zip_ok = !w.findings.iter().any(|f| f.kind == "entry_count_mismatch");
        info.zip_findings = w.findings;
        return;
    }
    let zip = File::open(path).map_err(|_| ()).and_then(|f| ZipArchive::new(BufReader::new(f)).map_err(|_| ()));
    let Ok(mut zip) = zip else { return };
    info.zip_ok = true;
    w.entries_left = w.entries_left.saturating_sub(zip.len() as u64);
    let facts = collect_facts(&mut zip, &w.opts, &w.clock);
    info.entry_count = facts.entry_count;
    info.class_count = facts.class_count;
    info.entry_samples = facts.entry_samples;
    info.nested_jars = facts.nested_jars;
    info.meta = facts.meta;
    let t = w.thresholds();
    let found = structure_checks(&mut src, &eocd, zip.offset(), zip.central_directory_start(), &[], &t);
    w.findings.extend(found);
    if w.lim.enabled && !facts.cands.is_empty() {
        if budget.is_zero() {
            w.budget("budget_time", &[], "scan-wide time budget for nested archives used up".into(), facts.cands.len() as u64);
        } else {
            w.clock.deadline = Instant::now() + budget;
            w.children(&mut zip, &[], 0, facts.cands);
        }
        w.stats.elapsed_ms = started.elapsed().as_millis() as u64;
        w.state.time_used += started.elapsed();
        info.nested_stats = Some(w.stats.clone());
    }
    info.nested = w.nodes;
    info.zip_findings = w.findings;
}

/// Entry count of an archive from its end record, or `None` when it has none.
pub fn declared_entries(path: &Path) -> Option<u64> {
    let mut src = FileSrc::open(path).ok()?;
    read_eocd(&mut src).map(|e| e.entries)
}

/// Synthetic zip bombs and jar-in-jar layouts, generated at test time.
#[cfg(test)]
mod tests {
    use super::*;
    use quirk_proto::msg::ScanRoot;
    use std::io::Write;
    use std::path::PathBuf;
    use zip::write::SimpleFileOptions;

    // -- builders -------------------------------------------------------------

    fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (n, d) in entries {
            z.start_file(*n, SimpleFileOptions::default()).unwrap();
            z.write_all(d).unwrap();
        }
        z.finish().unwrap().into_inner()
    }

    fn deflate(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    /// Incompressible bytes (xorshift64).
    fn noise(n: usize, seed: u64) -> Vec<u8> {
        let mut x = 0x9E37_79B9_7F4A_7C15u64 ^ seed;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    fn crc(data: &[u8]) -> u32 {
        let mut c = flate2::Crc::new();
        c.update(data);
        c.sum()
    }

    /// Hand-written zip: local entries, then any central entries (which may
    /// point at the same local header), then the end record.
    #[derive(Default)]
    struct RawZip {
        buf: Vec<u8>,
        central: Vec<u8>,
        count: u64,
    }

    impl RawZip {
        fn local(&mut self, name: &str, method: u16, data: &[u8], usize_: u64, crc: u32) -> u64 {
            let off = self.buf.len() as u64;
            let b = &mut self.buf;
            b.extend(SIG_LOCAL.to_le_bytes());
            b.extend(20u16.to_le_bytes());
            b.extend(0u16.to_le_bytes());
            b.extend(method.to_le_bytes());
            b.extend([0, 0, 0x21, 0]);
            b.extend(crc.to_le_bytes());
            b.extend((data.len() as u32).to_le_bytes());
            b.extend((usize_ as u32).to_le_bytes());
            b.extend((name.len() as u16).to_le_bytes());
            b.extend(0u16.to_le_bytes());
            b.extend(name.as_bytes());
            b.extend(data);
            off
        }
        fn central(&mut self, name: &str, method: u16, off: u64, csize: u64, usize_: u64, crc: u32) {
            let c = &mut self.central;
            c.extend(SIG_CENTRAL.to_le_bytes());
            c.extend([20, 0, 20, 0, 0, 0]);
            c.extend(method.to_le_bytes());
            c.extend([0, 0, 0x21, 0]);
            c.extend(crc.to_le_bytes());
            c.extend((csize as u32).to_le_bytes());
            c.extend((usize_ as u32).to_le_bytes());
            c.extend((name.len() as u16).to_le_bytes());
            c.extend([0u8; 8]);
            c.extend(0u32.to_le_bytes());
            c.extend((off as u32).to_le_bytes());
            c.extend(name.as_bytes());
            self.count += 1;
        }
        fn entry(&mut self, name: &str, method: u16, data: &[u8], usize_: u64, crc: u32) {
            let off = self.local(name, method, data, usize_, crc);
            self.central(name, method, off, data.len() as u64, usize_, crc);
        }
        fn finish(mut self, declared_entries: Option<u16>) -> Vec<u8> {
            let cd_off = self.buf.len() as u32;
            let n = declared_entries.unwrap_or(self.count as u16);
            self.buf.extend(&self.central);
            self.buf.extend(SIG_EOCD.to_le_bytes());
            self.buf.extend([0, 0, 0, 0]);
            self.buf.extend(n.to_le_bytes());
            self.buf.extend(n.to_le_bytes());
            self.buf.extend((self.central.len() as u32).to_le_bytes());
            self.buf.extend(cd_off.to_le_bytes());
            self.buf.extend([0, 0]);
            self.buf
        }
    }

    // A zip quine (Russ Cox, "Zip Files All The Way Down"): a deflate stream Q
    // with inflate(Q) = P Q S, where P is the local header and S the central
    // directory and end record, so the only entry decompresses to the file
    // itself. Every instruction is 10 bytes: a literal is an empty stored
    // block plus a stored block header; a repeat is an empty fixed-Huffman
    // block, a fixed-Huffman block with one copy and an empty stored block
    // that realigns the stream.

    struct Bits {
        out: Vec<u8>,
        acc: u32,
        n: u32,
    }

    impl Bits {
        fn put(&mut self, v: u32, n: u32) {
            self.acc |= v << self.n;
            self.n += n;
            while self.n >= 8 {
                self.out.push(self.acc as u8);
                self.acc >>= 8;
                self.n -= 8;
            }
        }
        fn huff(&mut self, code: u32, n: u32) {
            self.put(code.reverse_bits() >> (32 - n), n);
        }
        fn sym(&mut self, s: u32) {
            match s {
                256..=279 => self.huff(s - 256, 7),
                280..=287 => self.huff(0xC0 + s - 280, 8),
                _ => unreachable!(),
            }
        }
        fn align(&mut self) {
            if self.n > 0 {
                self.put(0, 8 - self.n);
            }
        }
    }

    const UNIT: usize = 10;

    fn lit(units: usize) -> Vec<u8> {
        let n = (UNIT * units) as u16;
        let mut v = vec![0, 0, 0, 0xFF, 0xFF, 0];
        v.extend(n.to_le_bytes());
        v.extend((!n).to_le_bytes());
        v
    }

    fn rep(units: usize, last: bool) -> Vec<u8> {
        const LEN: [(u32, u32, u32); 28] = [
            (257, 3, 0), (258, 4, 0), (259, 5, 0), (260, 6, 0), (261, 7, 0), (262, 8, 0), (263, 9, 0), (264, 10, 0),
            (265, 11, 1), (266, 13, 1), (267, 15, 1), (268, 17, 1), (269, 19, 2), (270, 23, 2), (271, 27, 2),
            (272, 31, 2), (273, 35, 3), (274, 43, 3), (275, 51, 3), (276, 59, 3), (277, 67, 4), (278, 83, 4),
            (279, 99, 4), (280, 115, 4), (281, 131, 5), (282, 163, 5), (283, 195, 5), (284, 227, 5),
        ];
        const DIST: [(u32, u32, u32); 14] = [
            (0, 1, 0), (1, 2, 0), (2, 3, 0), (3, 4, 0), (4, 5, 1), (5, 7, 1), (6, 9, 2), (7, 13, 2), (8, 17, 3),
            (9, 25, 3), (10, 33, 4), (11, 49, 4), (12, 65, 5), (13, 97, 5),
        ];
        let n = (UNIT * units) as u32;
        let (lc, lb, le) = *LEN.iter().rev().find(|(_, b, _)| n >= *b).unwrap();
        let (dc, db, de) = *DIST.iter().rev().find(|(_, b, _)| n >= *b).unwrap();
        let mut w = Bits { out: Vec::new(), acc: 0, n: 0 };
        w.put(0b010, 3); // empty fixed block
        w.sym(256);
        w.put(0b010, 3);
        w.sym(lc);
        w.put(n - lb, le);
        w.huff(dc, 5);
        w.put(n - db, de);
        w.sym(256);
        w.put(u32::from(last), 1); // empty stored block
        w.put(0, 2);
        w.align();
        w.put(0, 16);
        w.put(0xFFFF, 16);
        assert_eq!(w.out.len(), UNIT, "repeat {n} must be one unit");
        w.out
    }

    fn deflate_quine(p: &[u8], s: &[u8]) -> Vec<u8> {
        let (pu, su) = (p.len() / UNIT, s.len() / UNIT);
        let mut q = Vec::new();
        let parts: Vec<Vec<u8>> = vec![
            lit(pu + 1), p.to_vec(), lit(pu + 1),
            rep(pu + 1, false),
            lit(1), rep(pu + 1, false),
            lit(1), lit(1),
            lit(4), rep(pu + 1, false), lit(1), lit(1), lit(4),
            rep(4, false),
            lit(4), rep(4, false), lit(4), rep(4, false), lit(4),
            rep(4, false),
            lit(4), rep(4, false), lit(0), lit(0), lit(su + 1),
            rep(4, false),
            lit(0), lit(0), lit(su + 1), rep(su + 1, true), s.to_vec(),
            rep(su + 1, true),
        ];
        for x in parts {
            q.extend(x);
        }
        q
    }

    fn zip_quine() -> Vec<u8> {
        let build = |qlen: u32| {
            let total = 40 + qlen + 80;
            let mut p = SIG_LOCAL.to_le_bytes().to_vec();
            for v in [20u16, 0, 8, 0, 0x21] {
                p.extend(v.to_le_bytes());
            }
            for v in [0u32, qlen, total] {
                p.extend(v.to_le_bytes());
            }
            p.extend(5u16.to_le_bytes());
            p.extend(5u16.to_le_bytes());
            p.extend(b"r.zip");
            p.extend([0x51, 0x50, 1, 0, 0]);
            let mut s = Vec::new();
            s.extend(SIG_CENTRAL.to_le_bytes());
            for v in [20u16, 20, 0, 8, 0, 0x21] {
                s.extend(v.to_le_bytes());
            }
            for v in [0u32, qlen, total] {
                s.extend(v.to_le_bytes());
            }
            for v in [5u16, 0, 0, 0, 0] {
                s.extend(v.to_le_bytes());
            }
            s.extend([0u8; 8]);
            s.extend(b"r.zip");
            let cd_len = s.len() as u32;
            s.extend(SIG_EOCD.to_le_bytes());
            for v in [0u16, 0, 1, 1] {
                s.extend(v.to_le_bytes());
            }
            s.extend(cd_len.to_le_bytes());
            s.extend((40 + qlen).to_le_bytes());
            s.extend(7u16.to_le_bytes());
            s.extend(b"quine!!");
            assert_eq!((p.len(), s.len()), (40, 80));
            (p, s)
        };
        let (p, s) = build(0);
        let qlen = deflate_quine(&p, &s).len() as u32;
        let (p, s) = build(qlen);
        let q = deflate_quine(&p, &s);
        [p, q, s].concat()
    }

    // -- harness ----------------------------------------------------------------

    struct Tmp(PathBuf);

    impl Tmp {
        fn new(tag: &str) -> Tmp {
            let d = std::env::temp_dir().join(format!("quirk-ziptree-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Tmp(d)
        }
        fn write(&self, name: &str, data: &[u8]) -> PathBuf {
            let p = self.0.join(name);
            std::fs::write(&p, data).unwrap();
            p
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn spec(nested: NestedScanSpec) -> ModScanSpec {
        ModScanSpec {
            roots: vec![ScanRoot { path: String::new(), max_depth: 0 }],
            exclude_prefixes: vec![],
            exclude_folder_names: vec![],
            exclude_path_substrings: vec![],
            min_size: 10,
            max_jars: 100,
            max_hash_bytes: 0,
            entry_hints: vec!["net/wurstclient".into()],
            max_entry_samples: 8,
            nested_jar_min_size: 10,
            scan_archives: false,
            nested: Box::new(nested),
        }
    }

    fn scan(path: &Path, nested: NestedScanSpec, state: &mut ScanState) -> JarInfo {
        let size = std::fs::metadata(path).unwrap().len();
        let s = spec(nested);
        let hints = s.entry_hints.clone();
        let mut info = JarInfo { name: path.display().to_string(), ..Default::default() };
        let (md5, sha1, sha512) = hashes(&std::fs::read(path).unwrap());
        (info.md5, info.sha1, info.sha512, info.size) = (Some(md5), Some(sha1), Some(sha512), size);
        inspect_top(path, &mut info, &s, &hints, state, &|| false);
        info
    }

    fn kinds(info: &JarInfo) -> Vec<String> {
        info.zip_findings.iter().map(|f| f.kind.clone()).collect()
    }

    fn get<'a>(info: &'a JarInfo, kind: &str) -> &'a ZipFinding {
        info.zip_findings.iter().find(|f| f.kind == kind).unwrap_or_else(|| panic!("no {kind} in {:?}", kinds(info)))
    }

    fn fabric(id: &str) -> Vec<u8> {
        format!(r#"{{"schemaVersion":1,"id":"{id}","version":"1.0","name":"{id} mod"}}"#).into_bytes()
    }

    // -- tests --------------------------------------------------------------------

    #[test]
    fn legit_jar_in_jar_is_walked_at_any_depth_without_findings() {
        let t = Tmp::new("legit");
        let inner = zip_of(&[("fabric.mod.json", &fabric("inner")), ("net/wurstclient/Hidden.class", b"\xca\xfe\xba\xbe")]);
        let lib = zip_of(&[("fabric.mod.json", &fabric("lib")), ("META-INF/jars/inner.jar", &inner)]);
        let top = zip_of(&[
            ("fabric.mod.json", &fabric("top")),
            ("META-INF/jars/lib.jar", &lib),
            ("META-INF/jarjar/lib-copy.jar", &lib),
            ("assets/x/readme.txt", b"hello"),
        ]);
        let p = t.write("innocent.jar", &top);
        let mut state = ScanState::default();
        let info = scan(&p, NestedScanSpec::default(), &mut state);
        assert!(info.zip_ok);
        assert!(info.zip_findings.is_empty(), "{:?}", info.zip_findings);
        let chains: Vec<Vec<String>> = info.nested.iter().map(|n| n.chain.clone()).collect();
        assert_eq!(
            chains,
            vec![
                vec!["META-INF/jars/lib.jar".to_string()],
                vec!["META-INF/jars/lib.jar".to_string(), "META-INF/jars/inner.jar".to_string()],
                vec!["META-INF/jarjar/lib-copy.jar".to_string()],
            ]
        );
        let (lib_n, inner_n, copy) = (&info.nested[0], &info.nested[1], &info.nested[2]);
        assert_eq!(lib_n.meta.mod_id.as_deref(), Some("lib"));
        assert_eq!(inner_n.meta.mod_id.as_deref(), Some("inner"));
        assert_eq!(inner_n.entry_samples, vec!["net/wurstclient/Hidden.class"]);
        assert_eq!(inner_n.sha512.as_deref(), Some(hashes(&inner).2.as_str()));
        assert_eq!(lib_n.size, lib.len() as u64);
        assert!(copy.duplicate && copy.sha512 == lib_n.sha512 && copy.meta.mod_id.is_none());
        let st = info.nested_stats.clone().unwrap();
        assert_eq!((st.archives, st.duplicates, st.max_depth), (2, 1, 2));

        // the same library in another jar: reported as a duplicate, not walked again
        let other = t.write("other.jar", &zip_of(&[("META-INF/jars/inner.jar", &inner)]));
        let info2 = scan(&other, NestedScanSpec::default(), &mut state);
        assert_eq!(info2.nested.len(), 1);
        assert!(info2.nested[0].duplicate);
        assert_eq!(info2.nested[0].sha512, inner_n.sha512);
    }

    #[test]
    fn disabled_nested_analysis_only_reads_the_top_level() {
        let t = Tmp::new("disabled");
        let lib = zip_of(&[("fabric.mod.json", &fabric("lib"))]);
        let p = t.write("a.jar", &zip_of(&[("META-INF/jars/lib.jar", &lib)]));
        let info = scan(&p, NestedScanSpec { enabled: false, ..Default::default() }, &mut ScanState::default());
        assert!(info.nested.is_empty() && info.nested_stats.is_none());
        assert_eq!(info.nested_jars.len(), 1);
    }

    #[test]
    fn zip_quine_is_caught_by_content_hash() {
        let q = zip_quine();
        // the quine really inflates to itself
        let mut out = Vec::new();
        flate2::read::DeflateDecoder::new(&q[40..q.len() - 80]).read_to_end(&mut out).unwrap();
        assert_eq!(out, q);

        let t = Tmp::new("quine");
        let started = Instant::now();
        let info = scan(&t.write("quine.jar", &q), NestedScanSpec::default(), &mut ScanState::default());
        let f = get(&info, "recursive_archive");
        assert_eq!(f.chain, vec!["r.zip"]);
        assert!(f.detail.contains("the top-level jar"));
        assert_eq!(info.nested.len(), 1);
        assert!(info.nested[0].skipped.as_deref().unwrap().contains("recursion"));

        // hidden inside an innocent jar: caught one level down
        let p = t.write("innocent.jar", &zip_of(&[("fabric.mod.json", &fabric("x")), ("META-INF/jars/r.zip", &q)]));
        let info = scan(&p, NestedScanSpec::default(), &mut ScanState::default());
        let f = get(&info, "recursive_archive");
        assert_eq!(f.chain, vec!["META-INF/jars/r.zip", "r.zip"]);
        assert!(f.detail.contains("META-INF/jars/r.zip"));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn recursive_42_style_bomb_is_walked_once_per_level() {
        let leaf = zip_of(&[("0.txt", &vec![0u8; 1 << 20])]);
        let mut level = leaf.clone();
        for depth in 0..3 {
            let names: Vec<String> = (0..16).map(|i| format!("lib{depth}-{i}.zip")).collect();
            let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), level.as_slice())).collect();
            level = zip_of(&entries);
        }
        let t = Tmp::new("42");
        let started = Instant::now();
        let info = scan(&t.write("42.jar", &level), NestedScanSpec::default(), &mut ScanState::default());
        let fanouts: Vec<&ZipFinding> = info.zip_findings.iter().filter(|f| f.kind == "duplicate_fanout").collect();
        assert_eq!(fanouts.len(), 3, "{:?}", kinds(&info));
        assert!(fanouts.iter().all(|f| f.count == 16));
        let st = info.nested_stats.clone().unwrap();
        assert_eq!((st.archives, st.duplicates), (3, 45));
        assert!(st.bytes < 4 << 20, "{}", st.bytes);
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn overlapping_entry_bomb_is_detected_and_read_once() {
        // Non-recursive zip bomb: one deflated kernel, many central entries on it.
        let kernel_plain = vec![0u8; 4 << 20];
        let kernel = deflate(&kernel_plain);
        let c = crc(&kernel_plain);
        let mut z = RawZip::default();
        let off = z.local("k.jar", 8, &kernel, kernel_plain.len() as u64, c);
        for i in 0..1000 {
            z.central(&format!("f{i}.jar"), 8, off, kernel.len() as u64, kernel_plain.len() as u64, c);
        }
        let bomb = z.finish(None);
        let t = Tmp::new("overlap");
        let lim = NestedScanSpec { ratio_min_bytes: 2 << 20, ..Default::default() };
        let info = scan(&t.write("bomb.jar", &bomb), lim, &mut ScanState::default());
        let f = get(&info, "overlapping_entries");
        assert_eq!(f.count, 1000);
        assert!(f.detail.contains("999 start at the same local header"), "{}", f.detail);
        assert_eq!(get(&info, "declared_total").bytes, 1000 * (4 << 20));
        assert!(get(&info, "header_mismatch").count >= 999);
        // the shared kernel was inflated once; 16 copies are reported, all counted
        let st = info.nested_stats.clone().unwrap();
        assert!(st.bytes <= 5 << 20, "{}", st.bytes);
        assert_eq!(info.nested.len(), 16);
        assert!(info.nested[0].skipped.as_deref().unwrap().contains("zip bomb"));
        assert!(info.nested[1..].iter().all(|n| n.skipped == info.nested[0].skipped));
        assert_eq!(get(&info, "duplicate_fanout").count, 1000);
        assert_eq!(info.zip_findings.iter().filter(|f| f.kind == "inflate_ratio").count(), 1);
    }

    #[test]
    fn deep_nesting_stops_at_the_safety_net() {
        let mut cur = zip_of(&[("fabric.mod.json", &fabric("core"))]);
        for i in 0..20 {
            let tag = format!("level {i}");
            cur = zip_of(&[(format!("level{i}.txt").as_str(), tag.as_bytes()), ("META-INF/jars/next.jar", &cur)]);
        }
        let t = Tmp::new("deep");
        let info = scan(&t.write("deep.jar", &cur), NestedScanSpec::default(), &mut ScanState::default());
        let f = get(&info, "deep_nesting");
        assert_eq!(f.chain.len(), 16);
        assert_eq!(info.nested_stats.clone().unwrap().max_depth, 16);
        assert_eq!(info.nested.len(), 16);
    }

    #[test]
    fn huge_ratio_entries_are_capped_and_reported() {
        let t = Tmp::new("ratio");
        let zeros = vec![0u8; 16 << 20];
        let p = t.write("a.jar", &zip_of(&[("META-INF/jars/big.jar", &zeros)]));
        let lim = NestedScanSpec { max_entry_bytes: 4 << 20, ratio_min_bytes: 2 << 20, ..Default::default() };
        let info = scan(&p, lim, &mut ScanState::default());
        let f = get(&info, "inflate_ratio");
        assert_eq!(f.chain, vec!["META-INF/jars/big.jar"]);
        assert!(f.detail.contains("more than"));
        assert!(info.nested[0].skipped.as_deref().unwrap().contains("zip bomb"));
        assert!(info.nested[0].size <= 3 << 20);
        assert!(!kinds(&info).contains(&"entry_too_large".to_string()));

        // big but incompressible: a budget note, not a bomb
        let noise = noise(6 << 20, 1);
        let p = t.write("b.jar", &zip_of(&[("META-INF/jars/huge.jar", &noise)]));
        let lim = NestedScanSpec { max_entry_bytes: 4 << 20, ratio_min_bytes: 2 << 20, ..Default::default() };
        let info = scan(&p, lim, &mut ScanState::default());
        assert_eq!(kinds(&info), vec!["entry_too_large"]);

        // declared sizes alone: an honest huge entry and an impossible one
        let mut z = RawZip::default();
        z.entry("data.bin", 8, &vec![7u8; 2 << 20], 1 << 30, 0);
        z.entry("lie.bin", 8, &[1, 2, 3, 4], 3 << 30, 0);
        z.entry("ok.txt", 0, b"fine", 4, crc(b"fine"));
        let info = scan(&t.write("c.jar", &z.finish(None)), NestedScanSpec::default(), &mut ScanState::default());
        assert_eq!(get(&info, "declared_entry").count, 2);
        assert_eq!(get(&info, "declared_impossible").count, 1);
        assert!(get(&info, "declared_total").bytes >= 4 << 30);
    }

    #[test]
    fn budgets_stop_descending_and_are_reported() {
        let t = Tmp::new("budget");
        let libs: Vec<Vec<u8>> = (0..10).map(|i| zip_of(&[("fabric.mod.json", &fabric(&format!("lib{i}")))])).collect();
        let names: Vec<String> = (0..10).map(|i| format!("META-INF/jars/lib{i}.jar")).collect();
        let entries: Vec<(&str, &[u8])> = names.iter().zip(&libs).map(|(n, d)| (n.as_str(), d.as_slice())).collect();
        let p = t.write("many.jar", &zip_of(&entries));
        let info = scan(&p, NestedScanSpec { max_archives: 3, ..Default::default() }, &mut ScanState::default());
        assert_eq!(info.nested.len(), 3);
        assert_eq!(get(&info, "budget_archives").count, 7);

        // decompressed bytes across all depths
        let blobs: Vec<Vec<u8>> = (0..4).map(|i| zip_of(&[("blob.bin", &noise(400 << 10, i + 2))])).collect();
        let names: Vec<String> = (0..4).map(|i| format!("META-INF/jars/b{i}.jar")).collect();
        let entries: Vec<(&str, &[u8])> = names.iter().zip(&blobs).map(|(n, d)| (n.as_str(), d.as_slice())).collect();
        let p = t.write("big.jar", &zip_of(&entries));
        let info = scan(&p, NestedScanSpec { max_total_bytes: 1 << 20, ..Default::default() }, &mut ScanState::default());
        assert!(kinds(&info).contains(&"budget_bytes".to_string()), "{:?}", kinds(&info));
        assert!(info.nested_stats.clone().unwrap().bytes <= (1 << 20) + CHUNK as u64);

        // entries per archive
        let names: Vec<String> = (0..1500).map(|i| format!("f{i}.txt")).collect();
        let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), b"x".as_slice())).collect();
        let wide = zip_of(&entries);
        let p = t.write("wide.jar", &zip_of(&[("META-INF/jars/wide.jar", &wide)]));
        let info = scan(&p, NestedScanSpec { max_archive_entries: 1000, ..Default::default() }, &mut ScanState::default());
        assert_eq!(get(&info, "too_many_entries").chain, vec!["META-INF/jars/wide.jar"]);
        assert!(info.nested[0].skipped.is_some());

        // the scan-wide time budget
        let mut state = ScanState { time_used: Duration::from_secs(1000), ..Default::default() };
        let info = scan(&t.write("late.jar", &zip_of(&entries[..1])), NestedScanSpec::default(), &mut state);
        assert!(info.nested.is_empty());
        let p = t.write("late2.jar", &zip_of(&[("META-INF/jars/lib0.jar", &libs[0])]));
        let info = scan(&p, NestedScanSpec::default(), &mut state);
        assert_eq!(kinds(&info), vec!["budget_time"]);
    }

    #[test]
    fn lying_headers_do_not_hide_nested_content() {
        // declared size 10 and CRC 0: Java still loads the full entry, so do we
        let inner = zip_of(&[("fabric.mod.json", &fabric("hidden"))]);
        let mut z = RawZip::default();
        z.entry("META-INF/jars/x.jar", 8, &deflate(&inner), 10, 0);
        let t = Tmp::new("liar");
        let info = scan(&t.write("liar.jar", &z.finish(None)), NestedScanSpec::default(), &mut ScanState::default());
        assert_eq!(info.nested[0].meta.mod_id.as_deref(), Some("hidden"));
        assert_eq!(info.nested[0].size, inner.len() as u64);
        assert!(kinds(&info).contains(&"crc_mismatch".to_string()));
    }

    #[test]
    fn header_tricks_are_reported() {
        let t = Tmp::new("hdr");
        // a local header named differently from its central entry
        let mut z = RawZip::default();
        let off = z.local("Visible.class", 0, b"abcd", 4, crc(b"abcd"));
        z.central("Other.class", 0, off, 4, 4, crc(b"abcd"));
        let info = scan(&t.write("a.jar", &z.finish(None)), NestedScanSpec::default(), &mut ScanState::default());
        assert!(get(&info, "header_mismatch").detail.contains("1 with another name"));

        // a local entry between listed entries that the central directory omits
        let mut z = RawZip::default();
        z.entry("a.txt", 0, b"first", 5, crc(b"first"));
        z.local("hidden/Cheat.class", 0, b"payload", 7, crc(b"payload"));
        z.entry("b.txt", 0, b"second", 6, crc(b"second"));
        let info = scan(&t.write("b.jar", &z.finish(None)), NestedScanSpec::default(), &mut ScanState::default());
        assert_eq!(get(&info, "hidden_local_entries").count, 1);

        // duplicate names (Gradle INCLUDE builds do this legitimately)
        let mut z = RawZip::default();
        z.entry("x.txt", 0, b"one", 3, crc(b"one"));
        z.entry("x.txt", 0, b"two", 3, crc(b"two"));
        let info = scan(&t.write("c.jar", &z.finish(None)), NestedScanSpec::default(), &mut ScanState::default());
        assert_eq!(kinds(&info), vec!["duplicate_names"]);
    }

    #[test]
    fn absurd_entry_counts_are_not_parsed() {
        let mut z = RawZip::default();
        z.entry("a.txt", 0, b"x", 1, crc(b"x"));
        let t = Tmp::new("count");
        let info = scan(&t.write("a.jar", &z.finish(Some(60_000))), NestedScanSpec::default(), &mut ScanState::default());
        assert!(!info.zip_ok);
        assert_eq!(get(&info, "entry_count_mismatch").count, 60_000);
    }

    #[test]
    fn cancellation_stops_the_walk() {
        let t = Tmp::new("cancel");
        let lib = zip_of(&[("fabric.mod.json", &fabric("lib"))]);
        let p = t.write("a.jar", &zip_of(&[("META-INF/jars/a.jar", &lib), ("META-INF/jars/b.jar", &lib)]));
        let s = spec(NestedScanSpec::default());
        let mut info = JarInfo::default();
        inspect_top(&p, &mut info, &s, &[], &mut ScanState::default(), &|| true);
        assert!(info.nested.is_empty());
        assert!(info.zip_findings.is_empty());
    }

    #[test]
    fn eocd_reader_handles_comments_and_garbage() {
        let z = zip_of(&[("a.txt", b"hi")]);
        assert_eq!(read_eocd(&mut MemSrc(&z)).map(|e| e.entries), Some(1));
        let mut truncated = z.clone();
        let n = truncated.len();
        truncated[n - 2] = 50; // comment length past the end
        assert_eq!(read_eocd(&mut MemSrc(&truncated)).map(|e| e.entries), Some(1));
        assert_eq!(read_eocd(&mut MemSrc(b"not a zip at all, just text")), None);
        assert_eq!(read_eocd(&mut MemSrc(&[])), None);
    }
}

/// Tuning harness on real jars (docs/nested-jars.md):
/// `QUIRK_JAR_CORPUS=<dir> QUIRK_JAR_OUT=<file.json> [QUIRK_HINTS=<hints.json>]
/// cargo test --release -p quirk-agent corpus_measure -- --ignored --nocapture`
/// writes the `mod_scan` result for every jar in the directory and prints
/// per-jar time, nested counts, findings and the peak memory of the process.
#[cfg(test)]
mod corpus {
    use super::*;
    use quirk_proto::msg::{ModScanResult, ScanRoot};

    fn peak_rss_kb() -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| s.lines().find(|l| l.starts_with("VmHWM:")).and_then(|l| l.split_whitespace().nth(1)?.parse().ok()))
            .unwrap_or(0)
    }

    #[test]
    #[ignore]
    fn corpus_measure() {
        let Ok(dir) = std::env::var("QUIRK_JAR_CORPUS") else { return };
        let hints: Vec<String> = std::env::var("QUIRK_HINTS")
            .ok()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let spec = ModScanSpec {
            roots: vec![ScanRoot { path: dir.clone(), max_depth: 0 }],
            exclude_prefixes: vec![],
            exclude_folder_names: vec![],
            exclude_path_substrings: vec![],
            min_size: 1000,
            max_jars: 3000,
            max_hash_bytes: 128 << 20,
            entry_hints: hints,
            max_entry_samples: 64,
            nested_jar_min_size: 10_000,
            scan_archives: false,
            nested: Box::default(),
        };
        let mut paths: Vec<_> = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).collect();
        paths.retain(|p| p.extension().is_some_and(|x| x == "jar"));
        paths.sort();
        let mut state = ScanState::default();
        let mut res = ModScanResult { scanned_dirs: vec![dir.clone()], ..Default::default() };
        let all = Instant::now();
        let mut slowest = (Duration::ZERO, String::new());
        for p in &paths {
            let size = std::fs::metadata(p).unwrap().len();
            let t = Instant::now();
            let info = mods::analyze_jar(p, size, &spec, &mut state, &|| false);
            let el = t.elapsed();
            if el > slowest.0 {
                slowest = (el, info.name.clone());
            }
            let st = info.nested_stats.clone().unwrap_or_default();
            println!(
                "{:>7.1} ms  {:>9} B  nested {:>4} (dup {:>3}) depth {} bytes {:>10} entries {:>6} findings {:?}  {}",
                el.as_secs_f64() * 1000.0,
                size,
                info.nested.len(),
                st.duplicates,
                st.max_depth,
                st.bytes,
                st.entries,
                info.zip_findings.iter().map(|f| format!("{}{:?}:{}", f.kind, f.chain, f.count)).collect::<Vec<_>>(),
                info.name
            );
            res.jars.push(info);
        }
        println!(
            "TOTAL {} jars in {:.2} s, slowest {:.1} ms ({}), peak RSS {} MiB",
            paths.len(),
            all.elapsed().as_secs_f64(),
            slowest.0.as_secs_f64() * 1000.0,
            slowest.1,
            peak_rss_kb() / 1024
        );
        if let Ok(out) = std::env::var("QUIRK_JAR_OUT") {
            std::fs::write(out, serde_json::to_vec(&res).unwrap()).unwrap();
        }
    }
}
