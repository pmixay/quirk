//! `\Device\HarddiskVolumeN\...` → `C:\...` translation.

use std::sync::OnceLock;

use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW, QueryDosDeviceW};

use super::{from_wide, wide};

#[derive(Clone, Debug)]
pub struct Drive {
    pub letter: String,
    pub device: String,
    pub drive_type: u32,
}

pub fn drives() -> &'static [Drive] {
    static DRIVES: OnceLock<Vec<Drive>> = OnceLock::new();
    DRIVES.get_or_init(|| {
        let mask = unsafe { GetLogicalDrives() };
        let mut out = Vec::new();
        for i in 0..26u32 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let letter = format!("{}:", (b'A' + i as u8) as char);
            let mut buf = [0u16; 1024];
            let n = unsafe { QueryDosDeviceW(wide(&letter).as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
            let device = if n > 0 { from_wide(&buf) } else { String::new() };
            let root = format!("{letter}\\");
            let drive_type = unsafe { GetDriveTypeW(wide(&root).as_ptr()) };
            out.push(Drive { letter, device, drive_type });
        }
        out
    })
}

pub fn drive_type_name(t: u32) -> &'static str {
    match t {
        2 => "removable",
        3 => "fixed",
        4 => "network",
        5 => "cdrom",
        6 => "ramdisk",
        1 => "no_root",
        _ => "unknown",
    }
}

/// Serial number and file system name of a drive root like `C:`.
pub fn volume_info(letter: &str) -> (u32, String) {
    let root = wide(&format!("{letter}\\"));
    let mut serial = 0u32;
    let mut max_comp = 0u32;
    let mut flags = 0u32;
    let mut fs = [0u16; 64];
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            std::ptr::null_mut(),
            0,
            &mut serial,
            &mut max_comp,
            &mut flags,
            fs.as_mut_ptr(),
            fs.len() as u32,
        )
    };
    if ok == 0 {
        (0, String::new())
    } else {
        (serial, from_wide(&fs))
    }
}

/// Rewrites a kernel device path to a DOS path when the volume is mounted.
pub fn to_dos_path(path: &str) -> String {
    let lower = path.to_ascii_lowercase();
    for d in drives() {
        if d.device.is_empty() {
            continue;
        }
        let dev = d.device.to_ascii_lowercase();
        if lower.starts_with(&dev) && lower.as_bytes().get(dev.len()) == Some(&b'\\') {
            return format!("{}{}", d.letter, &path[dev.len()..]);
        }
    }
    path.to_string()
}
