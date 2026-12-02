//! NTFS USN change journal: recent deletes / renames / creates of files with
//! interesting extensions or names, plus journal metadata (a recently
//! recreated journal is itself a tampering signal).

use quirk_proto::msg::{UsnJournalResult, UsnJournalSpec, UsnRecord};

use crate::progress::TaskCtx;
use crate::util::{self, read_u16, read_u32, read_u64};

pub fn collect(spec: &UsnJournalSpec, ctx: &TaskCtx) -> Result<UsnJournalResult, String> {
    imp::collect(spec, ctx)
}

pub const REASON_DATA_OVERWRITE: u32 = 0x1;
pub const REASON_DATA_EXTEND: u32 = 0x2;
pub const REASON_DATA_TRUNCATION: u32 = 0x4;
pub const REASON_FILE_CREATE: u32 = 0x100;
pub const REASON_FILE_DELETE: u32 = 0x200;
pub const REASON_RENAME_OLD_NAME: u32 = 0x1000;
pub const REASON_RENAME_NEW_NAME: u32 = 0x2000;
pub const REASON_BASIC_INFO_CHANGE: u32 = 0x8000;
pub const REASON_CLOSE: u32 = 0x8000_0000;

pub fn reason_names(r: u32) -> Vec<String> {
    const NAMES: [(u32, &str); 9] = [
        (REASON_DATA_OVERWRITE, "data_overwrite"),
        (REASON_DATA_EXTEND, "data_extend"),
        (REASON_DATA_TRUNCATION, "data_truncation"),
        (REASON_FILE_CREATE, "create"),
        (REASON_FILE_DELETE, "delete"),
        (REASON_RENAME_OLD_NAME, "rename_old"),
        (REASON_RENAME_NEW_NAME, "rename_new"),
        (REASON_BASIC_INFO_CHANGE, "basic_info_change"),
        (REASON_CLOSE, "close"),
    ];
    NAMES.iter().filter(|(b, _)| r & b != 0).map(|(_, n)| n.to_string()).collect()
}

/// One operation per record: final close of a create/delete/rename, plus the
/// old name of a rename.
pub fn interesting_reason(r: u32) -> bool {
    (r & REASON_CLOSE != 0 && r & (REASON_FILE_DELETE | REASON_FILE_CREATE | REASON_RENAME_NEW_NAME) != 0)
        || r & REASON_RENAME_OLD_NAME != 0
}

#[derive(Debug, PartialEq)]
pub struct RawRecord {
    pub file_ref: u64,
    pub parent_ref: u64,
    pub timestamp: u64,
    pub reason: u32,
    pub name: String,
}

/// Parses USN_RECORD_V2/V3 entries from an FSCTL_READ_USN_JOURNAL buffer
/// (after the leading 8-byte next-USN).
pub fn parse_records(buf: &[u8]) -> Vec<RawRecord> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 8 <= buf.len() {
        let Some(len) = read_u32(buf, off) else { break };
        let len = len as usize;
        if len < 60 || off + len > buf.len() {
            break;
        }
        let rec = &buf[off..off + len];
        let major = read_u16(rec, 4).unwrap_or(0);
        let parsed = match major {
            2 => (|| {
                let file_ref = read_u64(rec, 8)?;
                let parent_ref = read_u64(rec, 16)?;
                let timestamp = read_u64(rec, 32)?;
                let reason = read_u32(rec, 40)?;
                let name_len = read_u16(rec, 56)? as usize;
                let name_off = read_u16(rec, 58)? as usize;
                Some((file_ref, parent_ref, timestamp, reason, name_off, name_len))
            })(),
            3 => (|| {
                let file_ref = read_u64(rec, 8)?;
                let parent_ref = read_u64(rec, 24)?;
                let timestamp = read_u64(rec, 48)?;
                let reason = read_u32(rec, 56)?;
                let name_len = read_u16(rec, 72)? as usize;
                let name_off = read_u16(rec, 74)? as usize;
                Some((file_ref, parent_ref, timestamp, reason, name_off, name_len))
            })(),
            _ => None,
        };
        if let Some((file_ref, parent_ref, timestamp, reason, name_off, name_len)) = parsed {
            if let Some(nb) = rec.get(name_off..name_off + name_len) {
                let units: Vec<u16> = nb.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                out.push(RawRecord { file_ref, parent_ref, timestamp, reason, name: String::from_utf16_lossy(&units) });
            }
        }
        off += len;
    }
    out
}

pub struct Filter {
    exts: Vec<String>,
    hints: Vec<String>,
    min_ft: u64,
}

impl Filter {
    pub fn new(spec: &UsnJournalSpec, now_unix: i64) -> Self {
        Self {
            exts: spec.extensions.iter().map(|e| e.to_lowercase()).collect(),
            hints: spec.name_hints.iter().map(|h| h.to_lowercase()).collect(),
            min_ft: if spec.max_age_hours == 0 { 0 } else { util::unix_to_filetime(now_unix - spec.max_age_hours as i64 * 3600) },
        }
    }

    pub fn keep(&self, r: &RawRecord) -> bool {
        if r.timestamp < self.min_ft || !interesting_reason(r.reason) {
            return false;
        }
        let lower = r.name.to_lowercase();
        self.exts.iter().any(|e| lower.ends_with(e.as_str())) || self.hints.iter().any(|h| lower.contains(h.as_str()))
    }
}

pub fn to_record(r: &RawRecord, parent: Option<String>) -> UsnRecord {
    UsnRecord {
        time_unix: util::filetime_to_unix(r.timestamp).unwrap_or(0),
        name: r.name.clone(),
        parent,
        reasons: reason_names(r.reason),
        file_ref: r.file_ref,
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::win::{wide, Handle};
    use quirk_proto::msg::UsnVolume;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFinalPathNameByHandleW, OpenFileById, FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_DESCRIPTOR,
        FILE_ID_DESCRIPTOR_0, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::{READ_USN_JOURNAL_DATA_V0, USN_JOURNAL_DATA_V0};
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const FSCTL_QUERY_USN_JOURNAL: u32 = 0x0009_00f4;
    const FSCTL_READ_USN_JOURNAL: u32 = 0x0009_00bb;
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const BUF: usize = 256 * 1024;
    const MAX_PARENT_LOOKUPS: usize = 4000;

    fn read_chunk(vol: &Handle, start: i64, journal_id: u64, buf: &mut [u8]) -> Option<usize> {
        let input = READ_USN_JOURNAL_DATA_V0 {
            StartUsn: start,
            ReasonMask: 0xFFFF_FFFF,
            ReturnOnlyOnClose: 0,
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: journal_id,
        };
        let mut got = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                vol.raw(),
                FSCTL_READ_USN_JOURNAL,
                &input as *const _ as *const c_void,
                std::mem::size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut got,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || got < 8 {
            None
        } else {
            Some(got as usize)
        }
    }

    fn resolve_parent(vol: &Handle, parent: u64, letter: &str, cache: &mut HashMap<u64, Option<String>>) -> Option<String> {
        if let Some(v) = cache.get(&parent) {
            return v.clone();
        }
        if cache.len() >= MAX_PARENT_LOOKUPS {
            return None;
        }
        let desc = FILE_ID_DESCRIPTOR {
            dwSize: std::mem::size_of::<FILE_ID_DESCRIPTOR>() as u32,
            Type: 0, // FileIdType
            Anonymous: FILE_ID_DESCRIPTOR_0 { FileId: parent as i64 },
        };
        let h = unsafe {
            OpenFileById(
                vol.raw(),
                &desc,
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                FILE_FLAG_BACKUP_SEMANTICS,
            )
        };
        let res = Handle::new(h).and_then(|h| {
            let mut buf = vec![0u16; 2048];
            let n = unsafe { GetFinalPathNameByHandleW(h.raw(), buf.as_mut_ptr(), buf.len() as u32, 0) };
            if n == 0 || n as usize >= buf.len() {
                return None;
            }
            let s = String::from_utf16_lossy(&buf[..n as usize]);
            Some(s.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(s))
        });
        let _ = letter;
        cache.insert(parent, res.clone());
        res
    }

    fn scan_volume(volume: &str, spec: &UsnJournalSpec, ctx: &TaskCtx) -> UsnVolume {
        let mut out = UsnVolume { volume: volume.to_string(), ..Default::default() };
        let letter = volume.trim_end_matches('\\').to_string();
        let path = format!(r"\\.\{letter}");
        let h = unsafe {
            CreateFileW(
                wide(&path).as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        let Some(vol) = Handle::new(h) else {
            out.error = Some(format!("open {path}: error {}", crate::win::last_error()));
            return out;
        };
        let mut jd: USN_JOURNAL_DATA_V0 = unsafe { std::mem::zeroed() };
        let mut got = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                vol.raw(),
                FSCTL_QUERY_USN_JOURNAL,
                std::ptr::null(),
                0,
                &mut jd as *mut _ as *mut c_void,
                std::mem::size_of::<USN_JOURNAL_DATA_V0>() as u32,
                &mut got,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            out.error = Some(format!("query journal: error {}", crate::win::last_error()));
            return out;
        }
        out.journal_id = jd.UsnJournalID;
        out.first_usn = jd.FirstUsn;
        out.next_usn = jd.NextUsn;

        let mut buf = vec![0u8; BUF];
        // Oldest record still present.
        if let Some(n) = read_chunk(&vol, jd.FirstUsn, jd.UsnJournalID, &mut buf) {
            if let Some(r) = parse_records(&buf[8..n]).first() {
                out.oldest_record_unix = util::filetime_to_unix(r.timestamp);
            }
        }

        let window = spec.max_read_bytes.max(BUF as u64) as i64;
        let mut start = (jd.NextUsn - window).max(jd.FirstUsn);
        start -= start % 4096;
        start = start.max(jd.FirstUsn);
        if read_chunk(&vol, start, jd.UsnJournalID, &mut buf).is_none() {
            start = jd.FirstUsn;
        }
        let filter = Filter::new(spec, util::now_unix());
        let mut kept: Vec<RawRecord> = Vec::new();
        let mut read = 0u64;
        let mut usn = start;
        while usn < jd.NextUsn && read < spec.max_read_bytes.max(BUF as u64) {
            if ctx.cancelled() {
                break;
            }
            let Some(n) = read_chunk(&vol, usn, jd.UsnJournalID, &mut buf) else { break };
            let next = i64::from_le_bytes(buf[..8].try_into().unwrap());
            for r in parse_records(&buf[8..n]) {
                if filter.keep(&r) {
                    kept.push(r);
                }
            }
            read += n as u64;
            if next <= usn {
                break;
            }
            usn = next;
            let span = (jd.NextUsn - start).max(1) as u64;
            ctx.set_fraction((usn - start) as u64, span, || format!("reading change journal of {letter}"));
        }
        if usn < jd.NextUsn {
            out.truncated = true;
        }
        let max = if spec.max_records == 0 { usize::MAX } else { spec.max_records as usize };
        if kept.len() > max {
            out.truncated = true;
            kept.drain(..kept.len() - max);
        }
        let mut cache = HashMap::new();
        out.records = kept.iter().map(|r| to_record(r, resolve_parent(&vol, r.parent_ref, &letter, &mut cache))).collect();
        out
    }

    pub fn collect(spec: &UsnJournalSpec, ctx: &TaskCtx) -> Result<UsnJournalResult, String> {
        crate::win::privilege::ensure_se_backup();
        let mut res = UsnJournalResult::default();
        let n = spec.volumes.len().max(1);
        for (i, v) in spec.volumes.iter().take(26).enumerate() {
            if ctx.cancelled() {
                break;
            }
            ctx.set(((i * 100) / n) as u32, format!("reading change journal of {v}"));
            res.volumes.push(scan_volume(v, spec, ctx));
        }
        Ok(res)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn collect(_spec: &UsnJournalSpec, _ctx: &TaskCtx) -> Result<UsnJournalResult, String> {
        Err(crate::tasks::UNSUPPORTED.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v2(name: &str, reason: u32, ft: u64) -> Vec<u8> {
        let name16: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let len = (60 + name16.len()).div_ceil(8) * 8;
        let mut r = vec![0u8; len];
        r[0..4].copy_from_slice(&(len as u32).to_le_bytes());
        r[4..6].copy_from_slice(&2u16.to_le_bytes());
        r[8..16].copy_from_slice(&77u64.to_le_bytes());
        r[16..24].copy_from_slice(&5u64.to_le_bytes());
        r[32..40].copy_from_slice(&ft.to_le_bytes());
        r[40..44].copy_from_slice(&reason.to_le_bytes());
        r[56..58].copy_from_slice(&(name16.len() as u16).to_le_bytes());
        r[58..60].copy_from_slice(&60u16.to_le_bytes());
        r[60..60 + name16.len()].copy_from_slice(&name16);
        r
    }

    #[test]
    fn parse_and_filter() {
        let now = 1_704_067_200i64;
        let ft = util::unix_to_filetime(now - 60);
        let old = util::unix_to_filetime(now - 100 * 3600);
        let mut buf = Vec::new();
        buf.extend(v2("cheat.jar", REASON_FILE_DELETE | REASON_CLOSE, ft));
        buf.extend(v2("cheat.jar", REASON_DATA_EXTEND, ft));
        buf.extend(v2("notes.txt", REASON_FILE_DELETE | REASON_CLOSE, ft));
        buf.extend(v2("old.jar", REASON_FILE_DELETE | REASON_CLOSE, old));
        buf.extend(v2("Vape.exe", REASON_RENAME_OLD_NAME, ft));
        let recs = parse_records(&buf);
        assert_eq!(recs.len(), 5);
        assert_eq!(recs[0].name, "cheat.jar");
        assert_eq!(recs[0].parent_ref, 5);
        let spec = UsnJournalSpec {
            volumes: vec!["C:".into()],
            extensions: vec![".jar".into()],
            name_hints: vec!["vape".into()],
            max_age_hours: 24,
            max_records: 100,
            max_read_bytes: 1 << 20,
        };
        let f = Filter::new(&spec, now);
        let kept: Vec<_> = recs.iter().filter(|r| f.keep(r)).map(|r| r.name.as_str()).collect();
        assert_eq!(kept, vec!["cheat.jar", "Vape.exe"]);
        let rec = to_record(&recs[0], Some(r"C:\Users\x\Downloads".into()));
        assert_eq!(rec.reasons, vec!["delete", "close"]);
    }
}
