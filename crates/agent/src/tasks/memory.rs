//! Memory forensics of selected processes (Java): signature search with
//! Aho-Corasick over all readable committed memory, module list, unlisted
//! image mappings, manually mapped PEs, injection API markers in private
//! executable memory, unloaded modules and window titles.

use std::collections::{HashMap, HashSet};

use aho_corasick::AhoCorasick;
use quirk_proto::msg::{ByteSig, MemoryScanResult, MemoryScanSpec, SigHit};

use crate::progress::TaskCtx;
use crate::util;

pub fn collect(spec: &MemoryScanSpec, ctx: &TaskCtx) -> Result<MemoryScanResult, String> {
    imp::collect(spec, ctx)
}

// ---------------------------------------------------------------------------
// Portable signature matcher
// ---------------------------------------------------------------------------

struct PatInfo {
    sig_id: u32,
    enc: &'static str,
    len: usize,
}

pub struct SigMatcher {
    ac: AhoCorasick,
    pats: Vec<PatInfo>,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub max_len: usize,
}

fn utf16le(b: &[u8]) -> Vec<u8> {
    b.iter().flat_map(|&c| [c, 0]).collect()
}

fn utf16be(b: &[u8]) -> Vec<u8> {
    b.iter().flat_map(|&c| [0, c]).collect()
}

impl SigMatcher {
    pub fn new(sigs: &[ByteSig], utf16: bool, flip_first_case: bool) -> Option<Self> {
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        let mut bytes: Vec<Vec<u8>> = Vec::new();
        let mut pats = Vec::new();
        let mut add = |p: Vec<u8>, sig_id: u32, enc: &'static str| {
            if !p.is_empty() && seen.insert(p.clone()) {
                pats.push(PatInfo { sig_id, enc, len: p.len() });
                bytes.push(p);
            }
        };
        for sig in sigs {
            if sig.pattern.is_empty() {
                continue;
            }
            let mut variants: Vec<(Vec<u8>, bool)> = vec![(sig.pattern.clone(), false)];
            if flip_first_case && sig.pattern[0].is_ascii_alphabetic() {
                let mut f = sig.pattern.clone();
                f[0] ^= 0x20;
                variants.push((f, true));
            }
            for (v, flipped) in variants {
                if utf16 {
                    add(utf16le(&v), sig.id, if flipped { "utf16le_flip" } else { "utf16le" });
                    add(utf16be(&v), sig.id, if flipped { "utf16be_flip" } else { "utf16be" });
                }
                add(v, sig.id, if flipped { "ascii_flip" } else { "ascii" });
            }
        }
        if bytes.is_empty() {
            return None;
        }
        let max_len = bytes.iter().map(Vec::len).max().unwrap_or(1);
        let ac = AhoCorasick::builder().match_kind(aho_corasick::MatchKind::Standard).build(&bytes).ok()?;
        Some(Self { ac, pats, max_len })
    }

    /// Scans `data` (mapped at `base`), recording matches that start inside
    /// the first `main_len` bytes (the rest is chunk overlap).
    pub fn scan(&self, data: &[u8], base: u64, main_len: usize, acc: &mut HitAcc) {
        for m in self.ac.find_overlapping_iter(data) {
            if m.start() >= main_len {
                continue;
            }
            let p = &self.pats[m.pattern().as_usize()];
            acc.record(p.sig_id, p.enc, base + m.start() as u64, data, m.start(), m.start() + p.len);
        }
    }
}

pub struct HitAcc {
    map: HashMap<(u32, &'static str), SigHit>,
    max_hits: usize,
    ctx_hits: usize,
    ctx_bytes: usize,
}

impl HitAcc {
    pub fn new(max_hits: u32, ctx_hits: u32, ctx_bytes: u32) -> Self {
        Self {
            map: HashMap::new(),
            max_hits: max_hits.max(1) as usize,
            ctx_hits: ctx_hits as usize,
            ctx_bytes: ctx_bytes.min(512) as usize,
        }
    }

    fn record(&mut self, sig_id: u32, enc: &'static str, addr: u64, data: &[u8], start: usize, end: usize) {
        let (max_hits, ctx_hits, ctx_bytes) = (self.max_hits, self.ctx_hits, self.ctx_bytes);
        let hit = self.map.entry((sig_id, enc)).or_insert_with(|| SigHit {
            sig_id,
            encoding: enc.to_string(),
            ..Default::default()
        });
        hit.count = hit.count.saturating_add(1);
        if hit.addresses.len() < max_hits {
            hit.addresses.push(addr);
        }
        if hit.contexts.len() < ctx_hits {
            hit.contexts.push(context(data, start, end, enc, ctx_bytes));
        }
    }

    pub fn merge(&mut self, other: HitAcc) {
        for (k, h) in other.map {
            match self.map.get_mut(&k) {
                None => {
                    self.map.insert(k, h);
                }
                Some(cur) => {
                    cur.count = cur.count.saturating_add(h.count);
                    cur.addresses.extend(h.addresses);
                    cur.addresses.sort_unstable();
                    cur.addresses.truncate(self.max_hits);
                    let room = self.ctx_hits.saturating_sub(cur.contexts.len());
                    cur.contexts.extend(h.contexts.into_iter().take(room));
                }
            }
        }
    }

    pub fn into_hits(self) -> Vec<SigHit> {
        let mut v: Vec<SigHit> = self.map.into_values().collect();
        for h in &mut v {
            h.addresses.sort_unstable();
        }
        v.sort_by(|a, b| (a.sig_id, &a.encoding).cmp(&(b.sig_id, &b.encoding)));
        v
    }
}

/// `before[match]after` rendered printable, decoding UTF-16 matches.
pub fn context(data: &[u8], start: usize, end: usize, enc: &str, ctx: usize) -> String {
    let end = end.min(data.len());
    if enc.starts_with("utf16") {
        let be = enc.starts_with("utf16be");
        let s = start.saturating_sub(ctx * 2);
        let s = s - ((start - s) % 2);
        let e = (end + ctx * 2).min(data.len());
        let decode = |a: usize, b: usize| {
            util::printable_utf16(data[a..b].chunks_exact(2).map(|c| {
                if be {
                    u16::from_be_bytes([c[0], c[1]])
                } else {
                    u16::from_le_bytes([c[0], c[1]])
                }
            }))
        };
        format!("{}[{}]{}", decode(s, start), decode(start, end), decode(end, e - ((e - end) % 2)))
    } else {
        let s = start.saturating_sub(ctx);
        let e = (end + ctx).min(data.len());
        format!(
            "{}[{}]{}",
            util::printable_ascii(&data[s..start]),
            util::printable_ascii(&data[start..end]),
            util::printable_ascii(&data[end..e])
        )
    }
}

/// True when `buf` starts with a DOS header pointing at a PE signature.
pub fn looks_like_pe(buf: &[u8]) -> bool {
    if buf.len() < 0x40 || &buf[..2] != b"MZ" {
        return false;
    }
    let Some(lfanew) = util::read_u32(buf, 0x3c) else { return false };
    let lfanew = lfanew as usize;
    lfanew >= 0x40 && lfanew + 4 <= buf.len() && &buf[lfanew..lfanew + 4] == b"PE\0\0"
}

// ---------------------------------------------------------------------------
// JVMTI agent exports of a module mapped in another process
// ---------------------------------------------------------------------------

/// Entry points the JVM looks up in a JVMTI agent library.
pub const AGENT_ENTRY_POINTS: [&str; 3] = ["Agent_OnAttach", "Agent_OnLoad", "Agent_OnUnload"];
/// Bytes of the export directory read in one go (names usually sit inside it).
const MAX_EXPORT_DIR_BYTES: usize = 2 << 20;
const MAX_EXPORT_NAMES: usize = 32_768;
/// Separate reads for names stored outside the export directory, per module.
const MAX_LOOSE_NAME_READS: usize = 4096;
/// Longest entry point name (`_Agent_OnAttach@12`) plus its NUL fits in this.
const NAME_PREFIX: usize = 24;

/// The JVMTI entry point an export name stands for: the plain name or its
/// 32-bit stdcall decoration (`_Agent_OnLoad@12`).
pub fn agent_entry(name: &[u8]) -> Option<&'static str> {
    let s = std::str::from_utf8(name).ok()?;
    let plain = match s.strip_prefix('_').and_then(|r| r.split_once('@')) {
        Some((n, digits)) if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) => n,
        _ => s,
    };
    AGENT_ENTRY_POINTS.into_iter().find(|e| *e == plain)
}

/// Bytes before the NUL of a name, when it ends within [`NAME_PREFIX`] bytes.
fn short_name(b: &[u8]) -> Option<&[u8]> {
    let end = b.iter().take(NAME_PREFIX).position(|&c| c == 0)?;
    Some(&b[..end])
}

/// Export directory (RVA, size) of an image mapped in memory.
fn export_directory(read: &mut dyn FnMut(u32, usize) -> Option<Vec<u8>>) -> Option<(u32, u32)> {
    let dos = read(0, 0x40)?;
    if dos.len() < 0x40 || &dos[..2] != b"MZ" {
        return None;
    }
    let nt = util::read_u32(&dos, 0x3c)?;
    if !(0x40..0x10_0000).contains(&nt) {
        return None;
    }
    // "PE\0\0" + IMAGE_FILE_HEADER (0x18 bytes), then the optional header up
    // to the end of the first data directory (export) of a PE32+ image.
    let hdr = read(nt, 0x18 + 120)?;
    if hdr.get(..4)? != b"PE\0\0" {
        return None;
    }
    let opt = 0x18;
    let (count_off, dirs) = match util::read_u16(&hdr, opt)? {
        0x20b => (opt + 108, opt + 112),
        0x10b => (opt + 92, opt + 96),
        _ => return None,
    };
    if util::read_u32(&hdr, count_off)? == 0 {
        return None;
    }
    let rva = util::read_u32(&hdr, dirs)?;
    let size = util::read_u32(&hdr, dirs + 4)?;
    (rva != 0).then_some((rva, size))
}

/// JVMTI entry points among the exported names of a PE image mapped in
/// memory (sorted, without duplicates). `read(rva, len)` returns up to `len`
/// bytes at that RVA of the image, `None` when nothing is readable there.
/// Every name is checked (not a binary search), so an unsorted name table
/// does not hide an entry point.
pub fn agent_exports(read: &mut dyn FnMut(u32, usize) -> Option<Vec<u8>>) -> Vec<String> {
    let Some((dir_rva, dir_size)) = export_directory(read) else { return Vec::new() };
    let block_len = (dir_size as usize).clamp(40, MAX_EXPORT_DIR_BYTES);
    let Some(block) = read(dir_rva, block_len).or_else(|| read(dir_rva, 40)) else { return Vec::new() };
    if block.len() < 40 {
        return Vec::new();
    }
    let n_names = (util::read_u32(&block, 24).unwrap_or(0) as usize).min(MAX_EXPORT_NAMES);
    let names_rva = util::read_u32(&block, 32).unwrap_or(0);
    if n_names == 0 || names_rva == 0 {
        return Vec::new();
    }
    let offset_in_block = |rva: u32| rva.checked_sub(dir_rva).map(|o| o as usize).filter(|&o| o < block.len());
    let table = match offset_in_block(names_rva).and_then(|o| block.get(o..o + n_names * 4)) {
        Some(t) => t.to_vec(),
        None => match read(names_rva, n_names * 4) {
            Some(t) => t,
            None => return Vec::new(),
        },
    };
    let mut found: Vec<&'static str> = Vec::new();
    let mut loose = 0usize;
    for chunk in table.chunks_exact(4) {
        let rva = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let hit = match offset_in_block(rva) {
            Some(o) => short_name(&block[o..]).and_then(agent_entry),
            None if loose < MAX_LOOSE_NAME_READS => {
                loose += 1;
                read(rva, NAME_PREFIX).as_deref().and_then(short_name).and_then(agent_entry)
            }
            None => None,
        };
        if let Some(e) = hit {
            if !found.contains(&e) {
                found.push(e);
                if found.len() == AGENT_ENTRY_POINTS.len() {
                    break;
                }
            }
        }
    }
    found.sort_unstable();
    found.into_iter().map(String::from).collect()
}

// ---------------------------------------------------------------------------
// Thread start address classification
// ---------------------------------------------------------------------------

#[cfg_attr(not(windows), allow(dead_code))]
pub const MEM_PRIVATE: u32 = 0x20000;
pub const MEM_IMAGE: u32 = 0x100_0000;

/// A committed memory region (one `VirtualQueryEx` answer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub base: u64,
    pub size: u64,
    pub alloc_base: u64,
    pub protect: u32,
    pub typ: u32,
}

/// Where a thread's start address lies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartOrigin {
    /// Inside a module of the loader's list.
    Module,
    /// Exactly a `LoadLibrary*` / `LdrLoadDll` entry point: a
    /// `CreateRemoteThread(LoadLibrary)` injection thread.
    LoadLibrary(&'static str),
    /// Inside an image mapping missing from the module list.
    UnlistedImage(Region),
    /// Inside private or mapped (non-image) memory.
    Unbacked(Region),
    /// Inside no committed memory: the code was freed.
    Freed,
}

impl StartOrigin {
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn kind(&self) -> &'static str {
        match self {
            StartOrigin::Module => "module",
            StartOrigin::LoadLibrary(_) => "load_library",
            StartOrigin::UnlistedImage(_) => "unlisted_image",
            StartOrigin::Unbacked(_) => "unbacked",
            StartOrigin::Freed => "freed",
        }
    }
}

/// Classifies a thread start address. `modules` are (base, size) of the
/// listed modules, `regions` the committed regions sorted by base,
/// `loaders` the `LoadLibrary*` entry points.
pub fn classify_start(start: u64, modules: &[(u64, u64)], regions: &[Region], loaders: &[(u64, &'static str)]) -> StartOrigin {
    if let Some(&(_, name)) = loaders.iter().find(|(addr, _)| *addr == start) {
        return StartOrigin::LoadLibrary(name);
    }
    if modules.iter().any(|&(base, size)| start >= base && start - base < size) {
        return StartOrigin::Module;
    }
    let i = regions.partition_point(|r| r.base <= start);
    let Some(r) = i.checked_sub(1).map(|i| regions[i]).filter(|r| start - r.base < r.size) else {
        return StartOrigin::Freed;
    };
    if r.typ == MEM_IMAGE {
        if modules.iter().any(|&(base, _)| base == r.alloc_base) {
            StartOrigin::Module
        } else {
            StartOrigin::UnlistedImage(r)
        }
    } else {
        StartOrigin::Unbacked(r)
    }
}

// ---------------------------------------------------------------------------
// Windows implementation
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::tasks::ByteMatcher;
    use crate::win::{device, from_wide, privilege, process, wide, Handle};
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};
    use windows_sys::core::BOOL;
    use windows_sys::Win32::Foundation::{HANDLE, HMODULE, HWND, LPARAM, STILL_ACTIVE};
    use windows_sys::Win32::Storage::FileSystem::GetFileVersionInfoSizeW;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows_sys::Win32::System::Memory::{VirtualQueryEx, MEMORY_BASIC_INFORMATION};
    use windows_sys::Win32::System::ProcessStatus::{
        K32EnumProcessModulesEx, K32GetMappedFileNameW, K32GetModuleFileNameExW, K32GetModuleInformation, MODULEINFO,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeThread, OpenThread, THREAD_QUERY_INFORMATION, THREAD_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible};

    use quirk_proto::msg::{ApiRegion, ForeignThread, ModuleInfo, ProcessMemory, RegionInfo, UnloadedModule};

    const MEM_COMMIT: u32 = 0x1000;
    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_GUARD: u32 = 0x100;
    const MAX_USER: usize = 0x7FFF_FFFF_0000;
    const LIST_MODULES_ALL: u32 = 3;

    const THREAD_QUERY_SET_WIN32_START_ADDRESS: u32 = 9;
    const MAX_FOREIGN_THREADS: usize = 64;

    #[link(name = "ntdll", kind = "raw-dylib")]
    extern "system" {
        fn RtlGetUnloadEventTraceEx(element_size: *mut *mut u32, element_count: *mut *mut u32, event_trace: *mut *mut c_void);
        fn NtQueryInformationThread(thread: HANDLE, class: u32, info: *mut c_void, len: u32, ret_len: *mut u32) -> i32;
    }

    /// Threads this agent started in other processes (the JVM probe's
    /// `LoadLibraryW` and entry threads): (pid, tid, start address).
    static OWN_THREADS: Mutex<Vec<(u32, u32, u64)>> = Mutex::new(Vec::new());

    /// Records a thread the agent created in process `pid`, so the thread
    /// check never reports the scanner's own probe (a probe that timed out
    /// keeps running while the memory scan looks at the game).
    pub fn note_own_thread(pid: u32, tid: u32, start: u64) {
        if let Ok(mut v) = OWN_THREADS.lock() {
            if v.len() < 4096 {
                v.push((pid, tid, start));
            }
        }
    }

    fn is_own_thread(pid: u32, tid: u32, start: u64) -> bool {
        OWN_THREADS.lock().map(|v| v.contains(&(pid, tid, start))).unwrap_or(false)
    }

    fn readable(p: u32) -> bool {
        p & (PAGE_GUARD | PAGE_NOACCESS) == 0 && matches!(p & 0xff, 0x02 | 0x04 | 0x08 | 0x20 | 0x40 | 0x80)
    }

    fn executable(p: u32) -> bool {
        matches!(p & 0xff, 0x10 | 0x20 | 0x40 | 0x80)
    }

    fn regions(h: HANDLE) -> Vec<Region> {
        let mut out = Vec::new();
        let mut addr = 0usize;
        loop {
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            let n = unsafe {
                VirtualQueryEx(h, addr as *const c_void, &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>())
            };
            if n == 0 {
                break;
            }
            let base = mbi.BaseAddress as usize;
            let size = mbi.RegionSize;
            if mbi.State == MEM_COMMIT && size > 0 {
                out.push(Region {
                    base: base as u64,
                    size: size as u64,
                    alloc_base: mbi.AllocationBase as u64,
                    protect: mbi.Protect,
                    typ: mbi.Type,
                });
            }
            let next = base.saturating_add(size.max(0x1000));
            if next <= addr || next >= MAX_USER || out.len() > 500_000 {
                break;
            }
            addr = next;
        }
        out
    }

    fn module_handles(h: HANDLE) -> Vec<HMODULE> {
        let mut mods: Vec<HMODULE> = vec![std::ptr::null_mut(); 1024];
        loop {
            let mut needed = 0u32;
            let cb = (mods.len() * std::mem::size_of::<HMODULE>()) as u32;
            if unsafe { K32EnumProcessModulesEx(h, mods.as_mut_ptr(), cb, &mut needed, LIST_MODULES_ALL) } == 0 {
                return Vec::new();
            }
            let count = needed as usize / std::mem::size_of::<HMODULE>();
            if count <= mods.len() {
                mods.truncate(count);
                return mods;
            }
            mods = vec![std::ptr::null_mut(); count + 64];
        }
    }

    fn module_info(h: HANDLE, m: HMODULE) -> MODULEINFO {
        let mut mi: MODULEINFO = unsafe { std::mem::zeroed() };
        unsafe { K32GetModuleInformation(h, m, &mut mi, std::mem::size_of::<MODULEINFO>() as u32) };
        mi
    }

    fn modules(h: HANDLE) -> Vec<ModuleInfo> {
        let mut version_cache: HashMap<String, bool> = HashMap::new();
        module_handles(h)
            .into_iter()
            .map(|m| {
                let mut buf = vec![0u16; 1024];
                let n = unsafe { K32GetModuleFileNameExW(h, m, buf.as_mut_ptr(), buf.len() as u32) };
                let path = String::from_utf16_lossy(&buf[..n as usize]);
                let mi = module_info(h, m);
                let has_version_info = *version_cache.entry(path.to_lowercase()).or_insert_with(|| {
                    let mut dummy = 0u32;
                    !path.is_empty() && unsafe { GetFileVersionInfoSizeW(wide(&path).as_ptr(), &mut dummy) } != 0
                });
                ModuleInfo {
                    name: process::name_of(&path),
                    path,
                    base: mi.lpBaseOfDll as u64,
                    size: mi.SizeOfImage,
                    has_version_info,
                    agent_exports: remote_agent_exports(h, mi.lpBaseOfDll as u64, mi.SizeOfImage),
                }
            })
            .collect()
    }

    /// (base, size) of the listed modules, read again (no paths).
    fn module_spans(h: HANDLE) -> Vec<(u64, u64)> {
        module_handles(h)
            .into_iter()
            .map(|m| {
                let mi = module_info(h, m);
                (mi.lpBaseOfDll as u64, mi.SizeOfImage as u64)
            })
            .collect()
    }

    /// JVMTI entry points a module exports, read from the target's memory
    /// (bounded by the module's SizeOfImage).
    fn remote_agent_exports(h: HANDLE, base: u64, size: u32) -> Vec<String> {
        if base == 0 {
            return Vec::new();
        }
        let limit = if size == 0 { 256u64 << 20 } else { size as u64 };
        let mut read = |rva: u32, len: usize| -> Option<Vec<u8>> {
            let rva = rva as u64;
            if rva >= limit || len == 0 {
                return None;
            }
            let len = (len as u64).min(limit - rva) as usize;
            let mut buf = vec![0u8; len];
            let got = process::read_partial(h, base.checked_add(rva)? as usize, &mut buf);
            if got == 0 {
                return None;
            }
            buf.truncate(got);
            Some(buf)
        };
        agent_exports(&mut read)
    }

    /// The committed region holding `addr`, queried now.
    fn region_at(h: HANDLE, addr: u64) -> Option<Region> {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let n = unsafe { VirtualQueryEx(h, addr as *const c_void, &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>()) };
        if n == 0 || mbi.State != MEM_COMMIT {
            return None;
        }
        Some(Region {
            base: mbi.BaseAddress as u64,
            size: mbi.RegionSize as u64,
            alloc_base: mbi.AllocationBase as u64,
            protect: mbi.Protect,
            typ: mbi.Type,
        })
    }

    /// Addresses of the DLL loading entry points in this process; system DLLs
    /// are mapped at the same base in every process of a boot.
    fn loader_entry_points() -> &'static [(u64, &'static str)] {
        static CELL: OnceLock<Vec<(u64, &'static str)>> = OnceLock::new();
        CELL.get_or_init(|| {
            const LOAD: [&str; 4] = ["LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW"];
            let mut out = Vec::new();
            for (dll, names) in [("kernel32.dll", &LOAD[..]), ("kernelbase.dll", &LOAD[..]), ("ntdll.dll", &["LdrLoadDll"][..])] {
                let m = unsafe { GetModuleHandleW(wide(dll).as_ptr()) };
                if m.is_null() {
                    continue;
                }
                for &name in names {
                    let c = format!("{name}\0");
                    if let Some(f) = unsafe { GetProcAddress(m, c.as_ptr()) } {
                        out.push((f as usize as u64, name));
                    }
                }
            }
            out
        })
    }

    fn thread_ids(pid: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let Some(snap) = Handle::new(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }) else { return out };
        let mut te: THREADENTRY32 = unsafe { std::mem::zeroed() };
        te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let mut ok = unsafe { Thread32First(snap.raw(), &mut te) };
        while ok != 0 {
            if te.th32OwnerProcessID == pid {
                out.push(te.th32ThreadID);
            }
            ok = unsafe { Thread32Next(snap.raw(), &mut te) };
        }
        out
    }

    enum ThreadStart {
        Running(u64),
        Exited,
        Unreadable,
    }

    fn thread_start(tid: u32) -> ThreadStart {
        let open = |access| Handle::new(unsafe { OpenThread(access, 0, tid) });
        let query = |t: &Handle| {
            let mut start = 0usize;
            let st = unsafe {
                NtQueryInformationThread(
                    t.raw(),
                    THREAD_QUERY_SET_WIN32_START_ADDRESS,
                    &mut start as *mut usize as *mut c_void,
                    std::mem::size_of::<usize>() as u32,
                    std::ptr::null_mut(),
                )
            };
            (st >= 0 && start != 0).then_some(start as u64)
        };
        let Some(t) = open(THREAD_QUERY_LIMITED_INFORMATION) else { return ThreadStart::Unreadable };
        let mut code = 0u32;
        if unsafe { GetExitCodeThread(t.raw(), &mut code) } != 0 && code != STILL_ACTIVE as u32 {
            return ThreadStart::Exited;
        }
        // Older systems want THREAD_QUERY_INFORMATION for the start address.
        match query(&t).or_else(|| open(THREAD_QUERY_INFORMATION).and_then(|t| query(&t))) {
            Some(start) => ThreadStart::Running(start),
            None => ThreadStart::Unreadable,
        }
    }

    /// Classifies the start address of every running thread against the
    /// module list and the regions, and records the ones outside modules.
    fn scan_threads(h: HANDLE, pm: &mut ProcessMemory, regs: &[Region]) {
        let tids = thread_ids(pm.pid);
        pm.threads_total = tids.len() as u32;
        let loaders = loader_entry_points();
        let spans: Vec<(u64, u64)> = pm.modules.iter().map(|m| (m.base, m.size as u64)).collect();
        let mut fresh: Option<Vec<(u64, u64)>> = None;
        for tid in tids {
            let start = match thread_start(tid) {
                ThreadStart::Running(a) => a,
                ThreadStart::Exited => continue,
                ThreadStart::Unreadable => {
                    pm.threads_unreadable += 1;
                    continue;
                }
            };
            if is_own_thread(pm.pid, tid, start) {
                continue;
            }
            let mut origin = classify_start(start, &spans, regs, loaders);
            if matches!(origin, StartOrigin::UnlistedImage(_) | StartOrigin::Unbacked(_) | StartOrigin::Freed) {
                // The module list and regions were read a moment ago: a DLL
                // loaded since then must not look hidden. Check again with
                // fresh ones.
                let mods = fresh.get_or_insert_with(|| module_spans(h));
                let now: Vec<Region> = region_at(h, start).into_iter().collect();
                origin = classify_start(start, mods, &now, loaders);
            }
            if origin == StartOrigin::Module || pm.foreign_threads.len() >= MAX_FOREIGN_THREADS {
                continue;
            }
            let region = match origin {
                StartOrigin::UnlistedImage(r) | StartOrigin::Unbacked(r) => Some(r),
                StartOrigin::LoadLibrary(_) => region_at(h, start),
                _ => None,
            };
            let module = match origin {
                StartOrigin::Freed => pm
                    .unloaded_modules
                    .iter()
                    .find(|u| start >= u.base && start - u.base < u.size)
                    .map(|u| u.name.clone()),
                _ => mapped_name(h, start),
            };
            pm.foreign_threads.push(ForeignThread {
                tid,
                start,
                kind: origin.kind().to_string(),
                region_base: region.map_or(0, |r| r.base),
                region_size: region.map_or(0, |r| r.size),
                alloc_base: region.map_or(0, |r| r.alloc_base),
                protect: region.map_or(0, |r| r.protect),
                module,
                symbol: match origin {
                    StartOrigin::LoadLibrary(name) => Some(name.to_string()),
                    _ => None,
                },
            });
        }
    }

    fn mapped_name(h: HANDLE, addr: u64) -> Option<String> {
        let mut buf = vec![0u16; 1024];
        let n = unsafe { K32GetMappedFileNameW(h, addr as *const c_void, buf.as_mut_ptr(), buf.len() as u32) };
        if n == 0 {
            return None;
        }
        Some(device::to_dos_path(&String::from_utf16_lossy(&buf[..n as usize])))
    }

    fn unloaded_modules(h: HANDLE) -> Vec<UnloadedModule> {
        let mut size_p: *mut u32 = std::ptr::null_mut();
        let mut count_p: *mut u32 = std::ptr::null_mut();
        let mut trace_p: *mut c_void = std::ptr::null_mut();
        unsafe { RtlGetUnloadEventTraceEx(&mut size_p, &mut count_p, &mut trace_p) };
        if size_p.is_null() || count_p.is_null() || trace_p.is_null() {
            return Vec::new();
        }
        // ntdll is mapped at the same address in every process of a boot.
        let read_u32 = |a: usize| process::read_exact(h, a, 4).map(|b| u32::from_le_bytes(b[..4].try_into().unwrap()));
        let (Some(elem), Some(count)) = (read_u32(size_p as usize), read_u32(count_p as usize)) else { return Vec::new() };
        let Some(ptr) = process::read_exact(h, trace_p as usize, 8).map(|b| u64::from_le_bytes(b[..8].try_into().unwrap())) else {
            return Vec::new();
        };
        let (elem, count) = (elem as usize, count.min(0x4000) as usize);
        if ptr == 0 || !(92..=1024).contains(&elem) || count == 0 {
            return Vec::new();
        }
        let Some(raw) = process::read_exact(h, ptr as usize, elem * count) else { return Vec::new() };
        raw.chunks_exact(elem)
            .filter_map(|e| {
                let base = util::read_u64(e, 0)?;
                if base == 0 {
                    return None;
                }
                let name = util::utf16le_z(e.get(28..92)?);
                if name.is_empty() {
                    return None;
                }
                Some(UnloadedModule { name, base, size: util::read_u64(e, 8)?, time_date_stamp: util::read_u32(e, 20)? })
            })
            .collect()
    }

    struct TitleCollector {
        pids: HashSet<u32>,
        titles: HashMap<u32, Vec<String>>,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let col = &mut *(lparam as *mut TitleCollector);
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if !col.pids.contains(&pid) {
            return 1;
        }
        let entry = col.titles.entry(pid).or_default();
        if entry.len() >= 10 {
            return 1;
        }
        let mut buf = [0u16; 512];
        let n = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if n > 0 {
            entry.push(from_wide(&buf[..n as usize]));
        }
        1
    }

    fn window_titles(pids: &[u32]) -> HashMap<u32, Vec<String>> {
        let mut col = TitleCollector { pids: pids.iter().copied().collect(), titles: HashMap::new() };
        unsafe { EnumWindows(Some(enum_proc), &mut col as *mut _ as LPARAM) };
        col.titles
    }

    pub fn collect(spec: &MemoryScanSpec, ctx: &TaskCtx) -> Result<MemoryScanResult, String> {
        privilege::ensure_se_debug();
        let matcher = SigMatcher::new(&spec.signatures, spec.utf16, spec.flip_first_case);
        let api_bytes: Vec<&[u8]> = spec.api_markers.iter().map(|s| s.as_bytes()).collect();
        let api = ByteMatcher::new(&api_bytes);
        let mut titles = window_titles(&spec.pids);
        let n = spec.pids.len().max(1);
        let mut out = MemoryScanResult::default();
        for (i, &pid) in spec.pids.iter().enumerate() {
            if ctx.cancelled() {
                break;
            }
            // processes the JVM probe already inspected are not searched for signatures again
            let sigs = if spec.skip_signature_pids.contains(&pid) { None } else { matcher.as_ref() };
            let mut pm = scan_process(pid, spec, sigs, api.as_ref(), ctx, i, n);
            pm.window_titles = titles.remove(&pid).unwrap_or_default();
            out.processes.push(pm);
        }
        Ok(out)
    }

    fn scan_process(
        pid: u32,
        spec: &MemoryScanSpec,
        matcher: Option<&SigMatcher>,
        api: Option<&ByteMatcher>,
        ctx: &TaskCtx,
        idx: usize,
        n: usize,
    ) -> ProcessMemory {
        let started = Instant::now();
        let mut pm = ProcessMemory { pid, ..Default::default() };
        let label = |pm: &ProcessMemory| format!("scanning memory of {} (PID {pid})", if pm.name.is_empty() { "process" } else { &pm.name });
        ctx.set(((idx * 100) / n) as u32, label(&pm));

        let Some(h) = process::open_read(pid) else {
            if let Some(l) = process::open_limited(pid) {
                pm.image_path = process::image_path(l.raw()).unwrap_or_default();
                pm.name = process::name_of(&pm.image_path);
            }
            pm.error = Some(format!("cannot open process for reading (error {})", crate::win::last_error()));
            return pm;
        };
        pm.opened = true;
        pm.image_path = process::image_path(h.raw()).unwrap_or_default();
        pm.name = process::name_of(&pm.image_path);
        ctx.set(((idx * 100) / n) as u32, label(&pm));

        pm.modules = modules(h.raw());
        pm.unloaded_modules = unloaded_modules(h.raw());
        let module_bases: HashSet<u64> = pm.modules.iter().map(|m| m.base).collect();
        let regs = regions(h.raw());
        pm.regions_total = regs.len() as u32;
        scan_threads(h.raw(), &mut pm, &regs);

        // Structural checks.
        let mut image_allocs: HashMap<u64, u64> = HashMap::new();
        for r in &regs {
            if ctx.cancelled() {
                break;
            }
            if r.typ == MEM_IMAGE && !module_bases.contains(&r.alloc_base) {
                *image_allocs.entry(r.alloc_base).or_default() += r.size;
            }
            if r.typ == MEM_PRIVATE && executable(r.protect) && readable(r.protect) {
                if r.base == r.alloc_base && pm.private_pe.len() < 128 {
                    let mut head = vec![0u8; 4096.min(r.size as usize)];
                    let got = process::read_partial(h.raw(), r.base as usize, &mut head);
                    if got >= 0x40 && looks_like_pe(&head[..got]) {
                        pm.private_pe.push(RegionInfo { base: r.base, size: r.size, protect: r.protect, mapped_path: None });
                    }
                }
                if let Some(api) = api {
                    if r.size <= spec.api_region_max_bytes && pm.api_regions.len() < 256 {
                        let mut buf = vec![0u8; r.size as usize];
                        let got = process::read_partial(h.raw(), r.base as usize, &mut buf);
                        if got > 0 {
                            let found = api.distinct(&buf[..got]);
                            if !found.is_empty() {
                                pm.api_regions.push(ApiRegion {
                                    base: r.base,
                                    size: r.size,
                                    protect: r.protect,
                                    markers: found.iter().map(|&i| spec.api_markers[i].clone()).collect(),
                                });
                            }
                        }
                    }
                }
            }
        }
        let mut allocs: Vec<(u64, u64)> = image_allocs.into_iter().collect();
        allocs.sort_unstable();
        for (base, size) in allocs.into_iter().take(256) {
            pm.unlisted_images.push(RegionInfo { base, size, protect: 0, mapped_path: mapped_name(h.raw(), base) });
        }

        // Signature scan plan.
        let mut plan: Vec<Region> = Vec::new();
        let mut planned = 0u64;
        for r in regs.iter().filter(|r| readable(r.protect)) {
            if spec.max_region_bytes > 0 && r.size > spec.max_region_bytes {
                pm.truncated = true;
                continue;
            }
            if spec.max_bytes_per_process > 0 && planned + r.size > spec.max_bytes_per_process {
                pm.truncated = true;
                continue;
            }
            planned += r.size;
            plan.push(*r);
        }
        pm.regions_scanned = plan.len() as u32;

        if let Some(matcher) = matcher {
            let chunk = (spec.chunk_bytes.max(64 * 1024) as usize).min(64 << 20);
            let overlap = matcher.max_len.saturating_sub(1);
            let threads = spec.threads.clamp(1, 16) as usize;
            let next = AtomicUsize::new(0);
            let done = AtomicU64::new(0);
            let hp = &h;
            let plan_ref = &plan;
            let mut acc = HitAcc::new(spec.max_hits_per_signature, spec.context_hits_per_signature, spec.context_bytes);
            std::thread::scope(|s| {
                let workers: Vec<_> = (0..threads)
                    .map(|_| {
                        let (next, done) = (&next, &done);
                        s.spawn(move || {
                            let mut local =
                                HitAcc::new(spec.max_hits_per_signature, spec.context_hits_per_signature, spec.context_bytes);
                            let mut buf = vec![0u8; chunk + overlap];
                            loop {
                                let i = next.fetch_add(1, Ordering::Relaxed);
                                let Some(r) = plan_ref.get(i) else { break };
                                let mut off = 0u64;
                                while off < r.size {
                                    if ctx.cancelled() {
                                        return local;
                                    }
                                    let main = (r.size - off).min(chunk as u64) as usize;
                                    let read_len = ((r.size - off) as usize).min(main + overlap);
                                    let got = process::read_partial(hp.raw(), (r.base + off) as usize, &mut buf[..read_len]);
                                    if got > 0 {
                                        matcher.scan(&buf[..got], r.base + off, main.min(got), &mut local);
                                    }
                                    done.fetch_add(main as u64, Ordering::Relaxed);
                                    off += main as u64;
                                }
                            }
                            local
                        })
                    })
                    .collect();
                while !workers.iter().all(|w| w.is_finished()) {
                    let d = done.load(Ordering::Relaxed);
                    let frac = (d.min(planned) * 100).checked_div(planned).unwrap_or(0) as usize;
                    ctx.set(((idx * 100 + frac) / n) as u32, format!("{}, {}%", label(&pm), frac));
                    std::thread::sleep(Duration::from_millis(200));
                }
                for w in workers {
                    if let Ok(local) = w.join() {
                        acc.merge(local);
                    }
                }
            });
            pm.bytes_scanned = done.load(Ordering::Relaxed);
            pm.hits = acc.into_hits();
        }
        pm.scan_ms = started.elapsed().as_millis() as u64;
        pm
    }
}

#[cfg(windows)]
pub use imp::note_own_thread;

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn collect(_spec: &MemoryScanSpec, _ctx: &TaskCtx) -> Result<MemoryScanResult, String> {
        Err(crate::tasks::UNSUPPORTED.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(id: u32, s: &str) -> ByteSig {
        ByteSig { id, pattern: s.as_bytes().to_vec() }
    }

    #[test]
    fn variants_and_context() {
        let m = SigMatcher::new(&[sig(1, "wurst"), sig(2, "liquidbounce")], true, true).unwrap();
        let mut data = b"....net/wurstclient/Main....".to_vec();
        data.extend(utf16le(b"Liquidbounce"));
        data.extend(b"..Wurst..");
        let mut acc = HitAcc::new(10, 5, 8);
        m.scan(&data, 0x1000, data.len(), &mut acc);
        let hits = acc.into_hits();
        let find = |id: u32, enc: &str| hits.iter().find(|h| h.sig_id == id && h.encoding == enc).cloned();
        let w = find(1, "ascii").unwrap();
        assert_eq!(w.count, 1);
        assert_eq!(w.addresses, vec![0x1000 + 8]);
        assert!(w.contexts[0].contains("[wurst]client"));
        assert!(find(1, "ascii_flip").is_some());
        let lb = find(2, "utf16le_flip").unwrap();
        assert!(lb.contexts[0].contains("[Liquidbounce]"));
    }

    #[test]
    fn overlap_not_double_counted() {
        let m = SigMatcher::new(&[sig(7, "abcdef")], false, false).unwrap();
        // Simulate two chunks of 8 bytes with overlap = 5.
        let data = b"xxxxxabcdefxxxxx";
        let mut acc = HitAcc::new(10, 0, 0);
        m.scan(&data[0..13], 0, 8, &mut acc);
        m.scan(&data[8..16], 8, 8, &mut acc);
        let hits = acc.into_hits();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].count, 1);
        assert_eq!(hits[0].addresses, vec![5]);
    }

    #[test]
    fn caps_and_merge() {
        let m = SigMatcher::new(&[sig(1, "aa")], false, false).unwrap();
        let mut a = HitAcc::new(2, 1, 2);
        m.scan(b"aaaa", 0, 4, &mut a);
        let mut b = HitAcc::new(2, 1, 2);
        m.scan(b"aa", 100, 2, &mut b);
        a.merge(b);
        let hits = a.into_hits();
        assert_eq!(hits[0].count, 4);
        assert_eq!(hits[0].addresses.len(), 2);
        assert_eq!(hits[0].contexts.len(), 1);
    }

    #[test]
    fn pe_detection() {
        let mut buf = vec![0u8; 0x200];
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        assert!(looks_like_pe(&buf));
        buf[0x81] = b'X';
        assert!(!looks_like_pe(&buf));
    }

    /// A mapped image (RVA = offset) exporting `names`. The export directory
    /// is at 0x1000; with `dir_size` 40 the name table and strings lie
    /// outside it and need separate reads.
    fn image(pe32: bool, names: &[&str], dir_size: u32) -> Vec<u8> {
        let mut img = vec![0u8; 0x3000];
        img[0..2].copy_from_slice(b"MZ");
        img[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        img[0x80..0x84].copy_from_slice(b"PE\0\0");
        let opt = 0x80 + 0x18;
        let (magic, count_off, dirs) = if pe32 { (0x10bu16, 92, 96) } else { (0x20bu16, 108, 112) };
        img[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
        img[opt + count_off..opt + count_off + 4].copy_from_slice(&16u32.to_le_bytes());
        img[opt + dirs..opt + dirs + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        img[opt + dirs + 4..opt + dirs + 8].copy_from_slice(&dir_size.to_le_bytes());
        img[0x1000 + 24..0x1000 + 28].copy_from_slice(&(names.len() as u32).to_le_bytes());
        img[0x1000 + 32..0x1000 + 36].copy_from_slice(&0x1100u32.to_le_bytes());
        let mut at = 0x1200usize;
        for (i, n) in names.iter().enumerate() {
            img[0x1100 + i * 4..0x1104 + i * 4].copy_from_slice(&(at as u32).to_le_bytes());
            img[at..at + n.len()].copy_from_slice(n.as_bytes());
            at += n.len() + 1;
        }
        img
    }

    fn exports_of(img: &[u8]) -> (Vec<String>, usize) {
        let mut reads = 0usize;
        let mut read = |rva: u32, len: usize| {
            reads += 1;
            let tail = img.get(rva as usize..)?;
            (!tail.is_empty()).then(|| tail[..len.min(tail.len())].to_vec())
        };
        let found = agent_exports(&mut read);
        (found, reads)
    }

    #[test]
    fn entry_point_names() {
        assert_eq!(agent_entry(b"Agent_OnAttach"), Some("Agent_OnAttach"));
        assert_eq!(agent_entry(b"_Agent_OnLoad@12"), Some("Agent_OnLoad"));
        assert_eq!(agent_entry(b"_Agent_OnUnload@4"), Some("Agent_OnUnload"));
        assert_eq!(agent_entry(b"_Agent_OnLoad"), None);
        assert_eq!(agent_entry(b"_Agent_OnLoad@"), None);
        assert_eq!(agent_entry(b"Agent_OnLoad_instrument"), None);
        assert_eq!(agent_entry(b"agent_onattach"), None);
        assert_eq!(agent_entry(b"JNI_OnLoad"), None);
    }

    #[test]
    fn agent_exports_inside_the_export_directory() {
        let img = image(false, &["Agent_OnUnload", "JNI_OnLoad", "Agent_OnAttach", "Java_x_y", "Agent_OnAttach"], 0x400);
        let (found, reads) = exports_of(&img);
        assert_eq!(found, vec!["Agent_OnAttach", "Agent_OnUnload"]);
        // headers (2) + directory block (1): names come from the block
        assert_eq!(reads, 3);
    }

    #[test]
    fn agent_exports_outside_the_export_directory_and_pe32() {
        let img = image(true, &["Java_a_b", "_Agent_OnLoad@12", "JNI_OnLoad"], 40);
        let (found, reads) = exports_of(&img);
        assert_eq!(found, vec!["Agent_OnLoad"]);
        // headers (2) + directory (1) + name table (1) + one read per name (3)
        assert_eq!(reads, 7);
    }

    #[test]
    fn no_agent_exports() {
        assert!(exports_of(&image(false, &["JNI_OnLoad", "JNI_OnUnload"], 0x400)).0.is_empty());
        assert!(exports_of(&image(false, &[], 0x400)).0.is_empty());
        assert!(exports_of(&[0u8; 0x200]).0.is_empty());
        let mut no_dir = image(false, &["Agent_OnLoad"], 0x400);
        no_dir[0x80 + 0x18 + 112..0x80 + 0x18 + 116].fill(0);
        assert!(exports_of(&no_dir).0.is_empty());
        // a name table pointing outside the image
        let mut bad = image(false, &["Agent_OnLoad"], 40);
        bad[0x1000 + 32..0x1000 + 36].copy_from_slice(&0xFFFF_0000u32.to_le_bytes());
        assert!(exports_of(&bad).0.is_empty());
        // a name without NUL within the prefix is not an entry point
        let long = image(false, &["Agent_OnAttachXXXXXXXXXXXXXXXXXXXXXXXXX"], 0x400);
        assert!(exports_of(&long).0.is_empty());
    }

    fn region(base: u64, size: u64, alloc_base: u64, typ: u32) -> Region {
        Region { base, size, alloc_base, protect: 0x20, typ }
    }

    #[test]
    fn thread_start_classification() {
        const MEM_MAPPED: u32 = 0x40000;
        let kernel32 = (0x7ff8_0000_0000u64, 0x10_0000u64);
        let modules = [(0x1_4000_0000u64, 0x10000u64), kernel32, (0x7ff9_0000_0000, 0)];
        let regions = [
            region(0x1_4000_0000, 0x10000, 0x1_4000_0000, MEM_IMAGE),
            region(0x2000_0000, 0x1000, 0x2000_0000, MEM_PRIVATE),
            region(0x2000_1000, 0x3000, 0x2000_0000, MEM_PRIVATE),
            region(0x3000_0000, 0x2000, 0x3000_0000, MEM_IMAGE),
            region(0x4000_0000, 0x1000, 0x4000_0000, MEM_MAPPED),
            region(0x7ff9_0000_1000, 0x1000, 0x7ff9_0000_0000, MEM_IMAGE),
        ];
        let loaders = [(kernel32.0 + 0x1234, "LoadLibraryW")];
        let c = |a: u64| classify_start(a, &modules, &regions, &loaders);
        assert_eq!(c(0x1_4000_0100), StartOrigin::Module);
        assert_eq!(c(kernel32.0 + 0x1234), StartOrigin::LoadLibrary("LoadLibraryW"));
        assert_eq!(c(kernel32.0 + 0x1235), StartOrigin::Module);
        // module with unknown size: its image regions count as the module
        assert_eq!(c(0x7ff9_0000_1800), StartOrigin::Module);
        assert_eq!(c(0x2000_2000), StartOrigin::Unbacked(regions[2]));
        assert_eq!(c(0x4000_0010), StartOrigin::Unbacked(regions[4]));
        assert_eq!(c(0x3000_1000), StartOrigin::UnlistedImage(regions[3]));
        assert_eq!(c(0x2000_4000), StartOrigin::Freed);
        assert_eq!(c(0x1000), StartOrigin::Freed);
        assert_eq!(c(0x2000_2000).kind(), "unbacked");
        assert_eq!(c(0x3000_1000).kind(), "unlisted_image");
    }
}
