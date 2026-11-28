//! Windows Prefetch (`%SystemRoot%\Prefetch\*.pf`): executable name, run
//! count, last run times and hinted referenced files. Windows 10+ files are
//! MAM (Xpress Huffman) compressed and decompressed with ntdll.

use quirk_proto::msg::{PrefetchResult, PrefetchSpec};

use crate::progress::TaskCtx;
use crate::util::{self, read_u32, read_u64};

#[cfg_attr(not(windows), allow(dead_code))]
const MAX_PF_BYTES: usize = 16 << 20;

pub fn collect(spec: &PrefetchSpec, ctx: &TaskCtx) -> Result<PrefetchResult, String> {
    imp::collect(spec, ctx)
}

/// `CHROME.EXE-1A2B3C4D.pf` → `CHROME.EXE`.
pub fn exe_from_file_name(name: &str) -> Option<String> {
    let stem = name.strip_suffix(".pf").or_else(|| name.strip_suffix(".PF"))?;
    let (exe, hash) = stem.rsplit_once('-')?;
    if hash.len() == 8 && hash.chars().all(|c| c.is_ascii_hexdigit()) && !exe.is_empty() {
        Some(exe.to_string())
    } else {
        None
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Parsed {
    pub exe_name: String,
    pub run_count: Option<u32>,
    pub last_runs: Vec<u64>,
    pub references: Vec<String>,
}

/// Parses an uncompressed SCCA prefetch file (versions 17/23/26/30/31).
pub fn parse_scca(b: &[u8], hints: &[String], max_refs: usize) -> Result<Parsed, String> {
    if b.len() < 0x100 || &b[4..8] != b"SCCA" {
        return Err("not an SCCA prefetch file".into());
    }
    let version = read_u32(b, 0).unwrap_or(0);
    let exe_name = util::utf16le_z(&b[0x10..0x10 + 60]);
    let metrics_off = read_u32(b, 0x54).unwrap_or(0);
    let (runs_off, run_slots, count_off) = match version {
        17 => (0x78usize, 1usize, 0x90usize),
        23 => (0x80, 1, 0x98),
        26 => (0x80, 8, 0xD0),
        30 | 31 => (0x80, 8, if metrics_off == 0x128 { 0xC8 } else { 0xD0 }),
        v => return Err(format!("unsupported prefetch version {v}")),
    };
    let last_runs: Vec<u64> = (0..run_slots).filter_map(|i| read_u64(b, runs_off + i * 8)).filter(|&t| t != 0).collect();
    let run_count = read_u32(b, count_off).filter(|&c| c > 0 && c < 1_000_000);

    let mut references = Vec::new();
    if !hints.is_empty() && max_refs > 0 {
        let str_off = read_u32(b, 0x64).unwrap_or(0) as usize;
        let str_len = read_u32(b, 0x68).unwrap_or(0) as usize;
        if let Some(blob) = b.get(str_off..str_off.saturating_add(str_len).min(b.len())) {
            let units: Vec<u16> = blob.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            for s in units.split(|&u| u == 0) {
                if s.is_empty() {
                    continue;
                }
                let path = String::from_utf16_lossy(s);
                let lower = path.to_lowercase();
                if hints.iter().any(|h| lower.contains(h.as_str())) {
                    references.push(path);
                    if references.len() >= max_refs {
                        break;
                    }
                }
            }
        }
    }
    Ok(Parsed { exe_name, run_count, last_runs, references })
}

/// Returns `(decompressed_size, payload_offset)` if `b` is MAM-compressed.
pub fn mam_header(b: &[u8]) -> Option<(u32, usize)> {
    if b.len() < 12 || &b[0..3] != b"MAM" {
        return None;
    }
    let flags = b[3];
    let size = read_u32(b, 4)?;
    // High bit set: a CRC32 follows the size.
    Some((size, if flags & 0x80 != 0 { 12 } else { 8 }))
}

#[cfg(windows)]
fn decompress(b: &[u8]) -> Result<Vec<u8>, String> {
    use std::ffi::c_void;
    #[link(name = "ntdll", kind = "raw-dylib")]
    extern "system" {
        fn RtlGetCompressionWorkSpaceSize(format: u16, ws_buf: *mut u32, ws_frag: *mut u32) -> i32;
        fn RtlDecompressBufferEx(
            format: u16,
            out: *mut u8,
            out_size: u32,
            input: *const u8,
            in_size: u32,
            final_size: *mut u32,
            workspace: *mut c_void,
        ) -> i32;
    }
    const COMPRESSION_FORMAT_XPRESS_HUFF: u16 = 4;
    let (size, off) = mam_header(b).ok_or("not MAM")?;
    if size as usize > MAX_PF_BYTES {
        return Err("prefetch too large".into());
    }
    let (mut ws, mut frag) = (0u32, 0u32);
    let st = unsafe { RtlGetCompressionWorkSpaceSize(COMPRESSION_FORMAT_XPRESS_HUFF, &mut ws, &mut frag) };
    if st < 0 {
        return Err(format!("RtlGetCompressionWorkSpaceSize: {st:#x}"));
    }
    let mut workspace = vec![0u8; ws as usize];
    let mut out = vec![0u8; size as usize];
    let mut final_size = 0u32;
    let input = &b[off..];
    let st = unsafe {
        RtlDecompressBufferEx(
            COMPRESSION_FORMAT_XPRESS_HUFF,
            out.as_mut_ptr(),
            size,
            input.as_ptr(),
            input.len() as u32,
            &mut final_size,
            workspace.as_mut_ptr() as *mut c_void,
        )
    };
    if st < 0 {
        return Err(format!("RtlDecompressBufferEx: {st:#x}"));
    }
    out.truncate(final_size as usize);
    Ok(out)
}

#[cfg(not(windows))]
#[allow(dead_code)]
fn decompress(_b: &[u8]) -> Result<Vec<u8>, String> {
    Err("compressed prefetch not supported on this platform".into())
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_file(raw: &[u8], hints: &[String], max_refs: usize) -> Result<Parsed, String> {
    if mam_header(raw).is_some() {
        let d = decompress(raw)?;
        parse_scca(&d, hints, max_refs)
    } else {
        parse_scca(raw, hints, max_refs)
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::win::registry::Key;
    use quirk_proto::msg::PrefetchEntry;

    pub fn collect(spec: &PrefetchSpec, ctx: &TaskCtx) -> Result<PrefetchResult, String> {
        ctx.set(2, "reading prefetch");
        crate::win::privilege::ensure_se_backup();
        let mut res = PrefetchResult {
            enable_prefetcher: Key::open_path(
                r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters",
            )
            .ok()
            .and_then(|k| k.get_dword("EnablePrefetcher")),
            ..Default::default()
        };
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let dir = std::path::Path::new(&root).join("Prefetch");
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                res.directory_exists = dir.exists();
                res.error = Some(format!("{}: {e}", dir.display()));
                return Ok(res);
            }
        };
        res.directory_exists = true;
        let mut files: Vec<_> = rd
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().to_lowercase().ends_with(".pf"))
            .collect();
        files.sort_by_key(|e| e.file_name());
        let max = if spec.max_files == 0 { usize::MAX } else { spec.max_files as usize };
        if files.len() > max {
            res.truncated = true;
            files.truncate(max);
        }
        let hints: Vec<String> = spec.reference_hints.iter().map(|h| h.to_lowercase()).collect();
        let total = files.len() as u64;
        for (i, f) in files.iter().enumerate() {
            if ctx.cancelled() {
                break;
            }
            ctx.set_fraction(i as u64, total, || "reading prefetch".into());
            let name = f.file_name().to_string_lossy().into_owned();
            let meta = f.metadata().ok();
            let mut e = PrefetchEntry {
                exe_name: exe_from_file_name(&name),
                file_name: name,
                size: meta.as_ref().map(|m| m.len()).unwrap_or(0),
                created_unix: meta.as_ref().and_then(|m| util::system_time_unix(m.created())),
                modified_unix: meta.as_ref().and_then(|m| util::system_time_unix(m.modified())),
                ..Default::default()
            };
            if spec.parse {
                match util::read_head(&f.path(), MAX_PF_BYTES).map_err(|e| e.to_string()).and_then(|raw| {
                    parse_file(&raw, &hints, spec.max_references as usize)
                }) {
                    Ok(p) => {
                        if !p.exe_name.is_empty() {
                            e.exe_name = Some(p.exe_name);
                        }
                        e.run_count = p.run_count;
                        e.last_runs_unix = p.last_runs.iter().filter_map(|&t| util::filetime_to_unix(t)).collect();
                        e.references = p.references;
                    }
                    Err(err) => e.parse_error = Some(err),
                }
            }
            res.files.push(e);
        }
        Ok(res)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn collect(_spec: &PrefetchSpec, _ctx: &TaskCtx) -> Result<PrefetchResult, String> {
        Err(crate::tasks::UNSUPPORTED.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_v30(variant2: bool) -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[0..4].copy_from_slice(&30u32.to_le_bytes());
        b[4..8].copy_from_slice(b"SCCA");
        let name: Vec<u8> = "JAVAW.EXE".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        b[0x10..0x10 + name.len()].copy_from_slice(&name);
        b[0x54..0x58].copy_from_slice(&(if variant2 { 0x128u32 } else { 0x130u32 }).to_le_bytes());
        b[0x80..0x88].copy_from_slice(&133_400_000_000_000_000u64.to_le_bytes());
        b[0x88..0x90].copy_from_slice(&133_300_000_000_000_000u64.to_le_bytes());
        let count_off = if variant2 { 0xC8 } else { 0xD0 };
        b[count_off..count_off + 4].copy_from_slice(&42u32.to_le_bytes());
        let strings: Vec<u8> = "\\VOLUME{1}\\WINDOWS\\SYSTEM32\\NTDLL.DLL\0\\VOLUME{1}\\USERS\\X\\APPDATA\\ROAMING\\.MINECRAFT\\MODS\\CHEAT.JAR\0"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        b[0x64..0x68].copy_from_slice(&0x200u32.to_le_bytes());
        b[0x68..0x6C].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        b[0x200..0x200 + strings.len()].copy_from_slice(&strings);
        b
    }

    #[test]
    fn scca_v30_both_variants() {
        for v2 in [false, true] {
            let p = parse_scca(&synthetic_v30(v2), &[".jar".into()], 10).unwrap();
            assert_eq!(p.exe_name, "JAVAW.EXE");
            assert_eq!(p.run_count, Some(42));
            assert_eq!(p.last_runs.len(), 2);
            assert_eq!(p.references.len(), 1);
            assert!(p.references[0].ends_with("CHEAT.JAR"));
        }
    }

    #[test]
    fn names_and_headers() {
        assert_eq!(exe_from_file_name("JAVAW.EXE-1A2B3C4D.pf").as_deref(), Some("JAVAW.EXE"));
        assert_eq!(exe_from_file_name("MY-TOOL.EXE-0000ABCD.pf").as_deref(), Some("MY-TOOL.EXE"));
        assert_eq!(exe_from_file_name("Layout.ini"), None);
        assert_eq!(mam_header(b"MAM\x04\x10\x00\x00\x00xxxxxxxx"), Some((16, 8)));
        assert_eq!(mam_header(b"MAM\x84\x10\x00\x00\x00crc!xxxx"), Some((16, 12)));
        assert!(parse_scca(&[0u8; 300], &[], 0).is_err());
    }
}
