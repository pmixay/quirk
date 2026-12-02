//! Minimal PE parsing: the RVA of a named export (used to start the JVM probe
//! inside the target process at `module base + rva`).

fn rd16(img: &[u8], o: usize) -> Option<u16> {
    img.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn rd32(img: &[u8], o: usize) -> Option<u32> {
    img.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

struct Sections {
    table: usize,
    count: usize,
}

impl Sections {
    /// File offset of an RVA.
    fn offset(&self, img: &[u8], rva: u32) -> Option<usize> {
        for i in 0..self.count {
            let s = self.table + i * 40;
            let vsize = rd32(img, s + 8)?;
            let va = rd32(img, s + 12)?;
            let rsize = rd32(img, s + 16)?;
            let raw = rd32(img, s + 20)?;
            if rva >= va && rva < va.checked_add(vsize.max(rsize))? {
                return Some((rva - va).checked_add(raw)? as usize);
            }
        }
        None
    }
}

/// RVA of export `name` in a PE32+ / PE32 image file, `None` when the export
/// is missing, forwarded or the file is malformed.
pub fn export_rva(img: &[u8], name: &str) -> Option<u32> {
    if img.get(0..2)? != b"MZ" {
        return None;
    }
    let nt = rd32(img, 0x3c)? as usize;
    if img.get(nt..nt + 4)? != b"PE\0\0" {
        return None;
    }
    let fh = nt + 4;
    let count = rd16(img, fh + 2)? as usize;
    let opt_size = rd16(img, fh + 16)? as usize;
    let opt = fh + 20;
    let dirs = match rd16(img, opt)? {
        0x20b => opt + 112,
        0x10b => opt + 96,
        _ => return None,
    };
    let (exp_rva, exp_size) = (rd32(img, dirs)?, rd32(img, dirs + 4)?);
    if exp_rva == 0 {
        return None;
    }
    let secs = Sections { table: opt + opt_size, count };
    let e = secs.offset(img, exp_rva)?;
    let n_funcs = rd32(img, e + 20)?;
    let n_names = rd32(img, e + 24)? as usize;
    let funcs = secs.offset(img, rd32(img, e + 28)?)?;
    let names = secs.offset(img, rd32(img, e + 32)?)?;
    let ords = secs.offset(img, rd32(img, e + 36)?)?;
    for i in 0..n_names.min(65_536) {
        let noff = secs.offset(img, rd32(img, names + i * 4)?)?;
        let end = img.get(noff..)?.iter().position(|&b| b == 0)?;
        if &img[noff..noff + end] != name.as_bytes() {
            continue;
        }
        let ord = rd16(img, ords + i * 2)? as u32;
        if ord >= n_funcs {
            return None;
        }
        let rva = rd32(img, funcs + ord as usize * 4)?;
        // An RVA inside the export directory is a forwarder string.
        if rva >= exp_rva && rva < exp_rva + exp_size {
            return None;
        }
        return Some(rva);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_garbage() {
        assert_eq!(export_rva(b"", "x"), None);
        assert_eq!(export_rva(b"MZ\0\0", "x"), None);
        assert_eq!(export_rva(&[0u8; 512], "x"), None);
    }

    /// Uses the cross-built probe DLL when it exists
    /// (`cargo build -p quirk-jvmprobe --release --target x86_64-pc-windows-gnu`).
    #[test]
    fn finds_the_probe_entry_point() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
        let candidates = [
            root.join("x86_64-pc-windows-gnu/release/quirk_jvmprobe.dll"),
            root.join("x86_64-pc-windows-gnu/debug/quirk_jvmprobe.dll"),
            root.join("release/quirk_jvmprobe.dll"),
        ];
        let Some(dll) = candidates.iter().find_map(|p| std::fs::read(p).ok()) else {
            eprintln!("probe DLL not built, skipping");
            return;
        };
        let rva = export_rva(&dll, quirk_proto::probe::ENTRY_EXPORT).expect("entry export");
        assert!(rva > 0x1000);
        assert_eq!(export_rva(&dll, "does_not_exist"), None);
    }
}
