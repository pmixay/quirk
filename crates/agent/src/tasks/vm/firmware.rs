//! SMBIOS and ACPI table parsing (portable; the tables come from
//! `GetSystemFirmwareTable` on Windows and `/sys/firmware` on Linux).

use quirk_proto::vm::{AcpiTable, SmbiosInfo};

use crate::tasks::ByteMatcher;

const MAX_STRUCTURES: usize = 4096;
const MAX_STRINGS: usize = 400;
const MAX_STRING_CHARS: usize = 128;
const MAX_MEMORY_DEVICES: usize = 32;
const MAX_OEM_STRINGS: usize = 32;

fn clean(bytes: &[u8]) -> String {
    let s: String = String::from_utf8_lossy(bytes).chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    crate::util::truncate_chars(s.trim(), MAX_STRING_CHARS)
}

struct Structure<'a> {
    kind: u8,
    formatted: &'a [u8],
    strings: Vec<String>,
}

impl Structure<'_> {
    /// String referenced by the index byte at `off` (1-based, 0 = none).
    fn string(&self, off: usize) -> String {
        match self.formatted.get(off) {
            Some(&i) if i > 0 => self.strings.get(i as usize - 1).cloned().unwrap_or_default(),
            _ => String::new(),
        }
    }

    fn byte(&self, off: usize) -> u8 {
        self.formatted.get(off).copied().unwrap_or(0)
    }

    fn word(&self, off: usize) -> u16 {
        crate::util::read_u16(self.formatted, off).unwrap_or(0)
    }
}

fn structures(data: &[u8]) -> Vec<Structure<'_>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= data.len() && out.len() < MAX_STRUCTURES {
        let kind = data[off];
        let len = data[off + 1] as usize;
        if len < 4 || off + len > data.len() {
            break;
        }
        let formatted = &data[off..off + len];
        // The string set ends with a double NUL (just "\0\0" when empty).
        let rest = &data[off + len..];
        let end = rest.windows(2).position(|w| w == [0, 0]).unwrap_or(rest.len());
        let strings = rest[..end].split(|&b| b == 0).filter(|s| !s.is_empty()).map(clean).collect();
        out.push(Structure { kind, formatted, strings });
        if kind == 127 {
            break;
        }
        off += len + end + 2;
    }
    out
}

fn uuid(b: &[u8]) -> String {
    if b.len() < 16 || b.iter().all(|&x| x == 0) || b.iter().all(|&x| x == 0xFF) {
        return String::new();
    }
    // SMBIOS 2.6+: the first three fields are little-endian.
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Parses a raw structure table (no entry point / header).
pub fn parse_smbios(data: &[u8], major: u8, minor: u8) -> SmbiosInfo {
    let mut info = SmbiosInfo { available: !data.is_empty(), table_len: data.len() as u32, ..Default::default() };
    if major > 0 {
        info.version = format!("{major}.{minor}");
    }
    let mut counts = std::collections::BTreeMap::<u8, u32>::new();
    let mut seen = std::collections::HashSet::new();
    let (mut have0, mut have1, mut have2, mut have3, mut have4) = (false, false, false, false, false);
    for s in structures(data) {
        *counts.entry(s.kind).or_default() += 1;
        for st in &s.strings {
            if info.strings.len() < MAX_STRINGS && seen.insert(st.clone()) {
                info.strings.push(st.clone());
            }
        }
        match s.kind {
            0 if !have0 => {
                have0 = true;
                info.bios_vendor = s.string(4);
                info.bios_version = s.string(5);
                info.bios_date = s.string(8);
            }
            1 if !have1 => {
                have1 = true;
                info.system_manufacturer = s.string(4);
                info.system_product = s.string(5);
                info.system_version = s.string(6);
                info.system_serial = s.string(7);
                if let Some(b) = s.formatted.get(8..24) {
                    info.system_uuid = uuid(b);
                }
                info.system_sku = s.string(0x19);
                info.system_family = s.string(0x1A);
            }
            2 if !have2 => {
                have2 = true;
                info.board_manufacturer = s.string(4);
                info.board_product = s.string(5);
                info.board_version = s.string(6);
                info.board_serial = s.string(7);
            }
            3 if !have3 => {
                have3 = true;
                info.chassis_manufacturer = s.string(4);
                info.chassis_type = s.byte(5) & 0x7F;
            }
            4 if !have4 => {
                have4 = true;
                info.processor_socket = s.string(4);
                info.processor_manufacturer = s.string(7);
                info.processor_version = s.string(0x10);
            }
            11 => {
                for st in &s.strings {
                    if info.oem_strings.len() < MAX_OEM_STRINGS {
                        info.oem_strings.push(st.clone());
                    }
                }
            }
            // Size 0 = empty slot.
            17 if info.memory_devices.len() < MAX_MEMORY_DEVICES && s.word(0x0C) != 0 => {
                let (mfr, part) = (s.string(0x17), s.string(0x1A));
                if !mfr.is_empty() || !part.is_empty() {
                    info.memory_devices.push(format!("{mfr} | {part}"));
                }
            }
            _ => {}
        }
    }
    info.type_counts = counts.into_iter().collect();
    info
}

/// Parses the `RawSMBIOSData` returned by `GetSystemFirmwareTable('RSMB')`:
/// `{u8 calling method, u8 major, u8 minor, u8 dmi revision, u32 length}`
/// followed by the structure table.
pub fn parse_rsmb(buf: &[u8]) -> SmbiosInfo {
    if buf.len() < 8 {
        return SmbiosInfo::default();
    }
    let len = crate::util::read_u32(buf, 4).unwrap_or(0) as usize;
    let data = &buf[8..(8 + len).min(buf.len())];
    parse_smbios(data, buf[1], buf[2])
}

fn ascii(b: &[u8]) -> String {
    b.iter().map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { ' ' }).collect::<String>().trim_end().to_string()
}

/// Header fields of one ACPI table (36-byte `DESCRIPTION_HEADER`) plus the
/// markers found in its body.
pub fn parse_acpi(buf: &[u8], markers: Option<&ByteMatcher>, marker_names: &[String]) -> Option<AcpiTable> {
    if buf.len() < 36 {
        return None;
    }
    let found = markers
        .map(|m| {
            let mut v: Vec<String> = m.distinct(buf).into_iter().filter_map(|i| marker_names.get(i).cloned()).collect();
            v.sort();
            v
        })
        .unwrap_or_default();
    Some(AcpiTable {
        signature: ascii(&buf[0..4]),
        length: crate::util::read_u32(buf, 4).unwrap_or(0),
        oem_id: ascii(&buf[10..16]),
        oem_table_id: ascii(&buf[16..24]),
        creator_id: ascii(&buf[28..32]),
        markers: found,
    })
}

pub fn marker_matcher(markers: &[String]) -> Option<ByteMatcher> {
    let pats: Vec<&[u8]> = markers.iter().map(|m| m.as_bytes()).collect();
    ByteMatcher::new(&pats)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn structure(kind: u8, formatted_tail: &[u8], strings: &[&str]) -> Vec<u8> {
        let mut v = vec![kind, (4 + formatted_tail.len()) as u8, 0x00, 0x01];
        v.extend_from_slice(formatted_tail);
        if strings.is_empty() {
            v.extend_from_slice(&[0, 0]);
        } else {
            for s in strings {
                v.extend_from_slice(s.as_bytes());
                v.push(0);
            }
            v.push(0);
        }
        v
    }

    /// A VirtualBox-like table: BIOS, system, board, OEM strings, an empty
    /// memory slot, a populated one, and the end marker.
    fn vbox_table() -> Vec<u8> {
        let mut t = Vec::new();
        // Type 0: vendor=1, version=2, start segment (2 bytes), date=3.
        t.extend(structure(0, &[1, 2, 0, 0, 3, 0], &["innotek GmbH", "VirtualBox", "12/01/2006"]));
        // Type 1: manufacturer=1 product=2 version=3 serial=4, UUID, wake-up, sku=5, family=6.
        let mut sys = vec![1, 2, 3, 4];
        sys.extend_from_slice(&[0x78, 0x56, 0x34, 0x12, 0x34, 0x12, 0x78, 0x56, 1, 2, 3, 4, 5, 6, 7, 8]);
        sys.push(6); // wake-up type
        sys.extend_from_slice(&[0, 5]); // no SKU, family = 5
        t.extend(structure(1, &sys, &["innotek GmbH", "VirtualBox", "1.2", "0", "Virtual Machine"]));
        t.extend(structure(2, &[1, 2, 3, 4], &["Oracle Corporation", "VirtualBox", "1.2", "0"]));
        t.extend(structure(3, &[1, 0x01], &["Oracle Corporation"]));
        t.extend(structure(11, &[2], &["vboxVer_7.0.12", "vboxRev_159484"]));
        // Type 17 with size 0 (empty slot) and one populated slot.
        let mut mem = vec![0u8; 0x1B - 4];
        mem[0x0C - 4] = 0; // size low
        t.extend(structure(17, &mem, &[]));
        let mut mem = vec![0u8; 0x1B - 4];
        mem[0x0C - 4] = 0x00;
        mem[0x0D - 4] = 0x10; // 4096 MB
        mem[0x17 - 4] = 1;
        mem[0x1A - 4] = 2;
        t.extend(structure(17, &mem, &["QEMU", "DIMM-4G"]));
        t.extend(structure(127, &[], &[]));
        t
    }

    #[test]
    fn smbios_fields() {
        let s = parse_smbios(&vbox_table(), 2, 8);
        assert!(s.available);
        assert_eq!(s.version, "2.8");
        assert_eq!(s.bios_vendor, "innotek GmbH");
        assert_eq!(s.bios_version, "VirtualBox");
        assert_eq!(s.bios_date, "12/01/2006");
        assert_eq!(s.system_manufacturer, "innotek GmbH");
        assert_eq!(s.system_product, "VirtualBox");
        assert_eq!(s.system_uuid, "12345678-1234-5678-0102-030405060708");
        assert_eq!(s.system_family, "Virtual Machine");
        assert_eq!(s.board_manufacturer, "Oracle Corporation");
        assert_eq!(s.chassis_type, 1);
        assert_eq!(s.oem_strings, vec!["vboxVer_7.0.12", "vboxRev_159484"]);
        assert_eq!(s.memory_devices, vec!["QEMU | DIMM-4G"]);
        assert!(s.strings.contains(&"vboxRev_159484".to_string()));
        assert!(s.type_counts.contains(&(17, 2)));
    }

    #[test]
    fn rsmb_header_and_truncation() {
        let table = vbox_table();
        let mut buf = vec![0, 3, 4, 0];
        buf.extend_from_slice(&(table.len() as u32).to_le_bytes());
        buf.extend_from_slice(&table);
        let s = parse_rsmb(&buf);
        assert_eq!(s.version, "3.4");
        assert_eq!(s.system_product, "VirtualBox");
        // Garbage and truncated input never panics.
        assert!(!parse_rsmb(&[1, 2, 3]).available);
        for cut in 0..table.len() {
            let _ = parse_smbios(&table[..cut], 3, 0);
        }
        let _ = parse_smbios(&[0, 2, 0, 0, 1, 255, 3], 3, 0);
        let mut bogus = buf.clone();
        bogus[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(parse_rsmb(&bogus).system_product, "VirtualBox");
    }

    #[test]
    fn acpi_header_and_markers() {
        let mut t = b"FACP".to_vec();
        t.extend_from_slice(&276u32.to_le_bytes());
        t.extend_from_slice(&[4, 0]);
        t.extend_from_slice(b"VBOX  ");
        t.extend_from_slice(b"VBOXFACP");
        t.extend_from_slice(&1u32.to_le_bytes());
        t.extend_from_slice(b"ASL ");
        t.extend_from_slice(&0x61u32.to_le_bytes());
        t.extend_from_slice(b"....QEMU0002....");
        let names = vec!["QEMU0002".to_string(), "VMware".to_string()];
        let m = marker_matcher(&names);
        let a = parse_acpi(&t, m.as_ref(), &names).unwrap();
        assert_eq!((a.signature.as_str(), a.oem_id.as_str(), a.oem_table_id.as_str()), ("FACP", "VBOX", "VBOXFACP"));
        assert_eq!(a.creator_id, "ASL");
        assert_eq!(a.length, 276);
        assert_eq!(a.markers, vec!["QEMU0002"]);
        assert!(parse_acpi(&t[..20], None, &[]).is_none());
        assert!(marker_matcher(&[]).is_none());
    }
}
