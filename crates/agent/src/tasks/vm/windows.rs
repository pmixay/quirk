//! Windows collectors for the VM check.

use std::ptr::{null, null_mut};

use quirk_proto::vm::{AcpiTable, HostFacts, NetAdapter, PnpDevice, ServiceEntry, SmbiosInfo};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiGetClassDevsW, SetupDiGetDeviceInstanceIdW,
    SetupDiGetDeviceRegistryPropertyW, DIGCF_ALLCLASSES, DIGCF_PRESENT, HDEVINFO, SPDRP_CLASS, SPDRP_DEVICEDESC,
    SPDRP_FRIENDLYNAME, SPDRP_HARDWAREID, SPDRP_MFG, SPDRP_SERVICE, SP_DEVINFO_DATA,
};
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_NO_DATA, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::{GetAdaptersInfo, IP_ADAPTER_INFO, IP_ADDR_STRING};
use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW, SC_ENUM_PROCESS_INFO,
    SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_DRIVER, SERVICE_STATE_ALL, SERVICE_WIN32,
};
use windows_sys::Win32::System::SystemInformation::{
    EnumSystemFirmwareTables, GetFirmwareType, GetSystemFirmwareTable, GetSystemInfo, GlobalMemoryStatusEx, ACPI,
    FIRMWARE_TYPE, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386, MEMORYSTATUSEX, RSMB,
    SYSTEM_INFO,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessorNumber, GetCurrentThread, GetThreadPriority, IsWow64Process2,
    SetThreadAffinityMask, SetThreadPriority, THREAD_PRIORITY_HIGHEST,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_REMOTESESSION};

use super::{firmware, MAX_ACPI_TABLES, MAX_ACPI_TABLE_BYTES};
use crate::win::{from_pwstr, last_error, process, registry::Key, wide};

const MAX_ADAPTERS: usize = 64;
const MAX_HARDWARE_IDS: usize = 4;
const MAX_PROPERTY_BYTES: u32 = 64 * 1024;

// ---------------------------------------------------------------------------
// Timing: keep the measuring thread on one CPU at raised priority.
// ---------------------------------------------------------------------------

struct Pin {
    thread: HANDLE,
    old_mask: usize,
    old_priority: i32,
}

impl Drop for Pin {
    fn drop(&mut self) {
        unsafe {
            SetThreadPriority(self.thread, self.old_priority);
            if self.old_mask != 0 {
                SetThreadAffinityMask(self.thread, self.old_mask);
            }
        }
    }
}

pub fn pinned<T>(f: impl FnOnce() -> T) -> T {
    let _pin = unsafe {
        let thread = GetCurrentThread();
        let cpu = GetCurrentProcessorNumber();
        let mask = if cpu < usize::BITS { 1usize << cpu } else { 1 };
        let old_priority = GetThreadPriority(thread);
        let old_mask = SetThreadAffinityMask(thread, mask);
        SetThreadPriority(thread, THREAD_PRIORITY_HIGHEST);
        Pin { thread, old_mask, old_priority }
    };
    f()
}

// ---------------------------------------------------------------------------
// Firmware tables
// ---------------------------------------------------------------------------

fn firmware_table(provider: u32, id: u32, max: usize) -> Option<Vec<u8>> {
    let n = unsafe { GetSystemFirmwareTable(provider, id, null_mut(), 0) };
    if n == 0 || n as usize > max {
        return None;
    }
    let mut buf = vec![0u8; n as usize];
    let got = unsafe { GetSystemFirmwareTable(provider, id, buf.as_mut_ptr(), n) };
    if got == 0 || got > n {
        return None;
    }
    buf.truncate(got as usize);
    Some(buf)
}

pub fn smbios() -> Result<SmbiosInfo, String> {
    let buf = firmware_table(RSMB, 0, 4 << 20).ok_or_else(|| format!("GetSystemFirmwareTable(RSMB) failed ({})", last_error()))?;
    Ok(firmware::parse_rsmb(&buf))
}

fn acpi_ids() -> Vec<u32> {
    let n = unsafe { EnumSystemFirmwareTables(ACPI, null_mut(), 0) };
    let mut ids = Vec::new();
    if n > 0 && n <= 1 << 16 {
        let mut buf = vec![0u8; n as usize];
        let got = unsafe { EnumSystemFirmwareTables(ACPI, buf.as_mut_ptr(), n) };
        buf.truncate(got.min(n) as usize);
        for c in buf.chunks_exact(4) {
            let id = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    // The DSDT is referenced by the FADT, not listed in the XSDT.
    let dsdt = u32::from_le_bytes(*b"DSDT");
    if !ids.contains(&dsdt) {
        ids.push(dsdt);
    }
    ids.truncate(MAX_ACPI_TABLES);
    ids
}

pub fn acpi_tables(markers: &[String], errors: &mut Vec<String>) -> Vec<AcpiTable> {
    let matcher = firmware::marker_matcher(markers);
    let mut out = Vec::new();
    for id in acpi_ids() {
        if let Some(buf) = firmware_table(ACPI, id, MAX_ACPI_TABLE_BYTES) {
            out.extend(firmware::parse_acpi(&buf, matcher.as_ref(), markers));
        }
    }
    if out.is_empty() {
        errors.push(format!("acpi: no table readable ({})", last_error()));
    }
    out
}

// ---------------------------------------------------------------------------
// Present PnP devices
// ---------------------------------------------------------------------------

struct DevInfo(HDEVINFO);

impl Drop for DevInfo {
    fn drop(&mut self) {
        unsafe {
            SetupDiDestroyDeviceInfoList(self.0);
        }
    }
}

fn property(set: HDEVINFO, data: &SP_DEVINFO_DATA, prop: u32) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 1024];
    loop {
        let mut kind = 0u32;
        let mut need = 0u32;
        let ok = unsafe {
            SetupDiGetDeviceRegistryPropertyW(set, data, prop, &mut kind, buf.as_mut_ptr(), buf.len() as u32, &mut need)
        };
        if ok != 0 {
            buf.truncate((need as usize).min(buf.len()));
            return Some(buf);
        }
        if last_error() == ERROR_INSUFFICIENT_BUFFER && need as usize > buf.len() && need <= MAX_PROPERTY_BYTES {
            buf.resize(need as usize, 0);
            continue;
        }
        return None;
    }
}

fn prop_string(set: HDEVINFO, data: &SP_DEVINFO_DATA, prop: u32) -> String {
    property(set, data, prop).map(|b| crate::util::utf16le_z(&b)).unwrap_or_default()
}

fn prop_multi(set: HDEVINFO, data: &SP_DEVINFO_DATA, prop: u32) -> Vec<String> {
    let Some(b) = property(set, data, prop) else { return Vec::new() };
    let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    units
        .split(|&u| u == 0)
        .filter(|s| !s.is_empty())
        .take(MAX_HARDWARE_IDS)
        .map(String::from_utf16_lossy)
        .collect()
}

pub fn devices(max: usize) -> Result<(Vec<PnpDevice>, bool), String> {
    let h = unsafe { SetupDiGetClassDevsW(null(), null(), null_mut(), DIGCF_PRESENT | DIGCF_ALLCLASSES) };
    if h == -1 || h == 0 {
        return Err(format!("SetupDiGetClassDevs failed ({})", last_error()));
    }
    let set = DevInfo(h);
    let mut out = Vec::new();
    let mut truncated = false;
    for i in 0..100_000u32 {
        let mut data: SP_DEVINFO_DATA = unsafe { std::mem::zeroed() };
        data.cbSize = std::mem::size_of::<SP_DEVINFO_DATA>() as u32;
        if unsafe { SetupDiEnumDeviceInfo(set.0, i, &mut data) } == 0 {
            break;
        }
        if out.len() >= max {
            truncated = true;
            break;
        }
        let mut id = [0u16; 512];
        let mut need = 0u32;
        let instance_id = if unsafe { SetupDiGetDeviceInstanceIdW(set.0, &data, id.as_mut_ptr(), id.len() as u32, &mut need) } != 0 {
            crate::win::from_wide(&id)
        } else {
            String::new()
        };
        out.push(PnpDevice {
            instance_id,
            description: prop_string(set.0, &data, SPDRP_DEVICEDESC),
            friendly_name: prop_string(set.0, &data, SPDRP_FRIENDLYNAME),
            class: prop_string(set.0, &data, SPDRP_CLASS),
            service: prop_string(set.0, &data, SPDRP_SERVICE),
            manufacturer: prop_string(set.0, &data, SPDRP_MFG),
            hardware_ids: prop_multi(set.0, &data, SPDRP_HARDWAREID),
        });
    }
    Ok((out, truncated))
}

// ---------------------------------------------------------------------------
// Drivers and services
// ---------------------------------------------------------------------------

struct Scm(SC_HANDLE);

impl Drop for Scm {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

pub fn services(max: usize) -> Result<Vec<ServiceEntry>, String> {
    let h = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE) };
    if h.is_null() {
        return Err(format!("OpenSCManager failed ({})", last_error()));
    }
    let scm = Scm(h);
    // u64 storage keeps the entry array aligned.
    let mut buf = vec![0u64; 64 * 1024];
    let mut resume = 0u32;
    let mut out = Vec::new();
    for _ in 0..64 {
        let mut needed = 0u32;
        let mut count = 0u32;
        let ok = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_DRIVER | SERVICE_WIN32,
                SERVICE_STATE_ALL,
                buf.as_mut_ptr() as *mut u8,
                (buf.len() * 8) as u32,
                &mut needed,
                &mut count,
                &mut resume,
                null(),
            )
        };
        let err = if ok == 0 { last_error() } else { 0 };
        if ok == 0 && err != ERROR_MORE_DATA {
            if out.is_empty() {
                return Err(format!("EnumServicesStatusEx failed ({err})"));
            }
            break;
        }
        let max_entries = buf.len() * 8 / std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
        let entries =
            unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW, (count as usize).min(max_entries)) };
        for e in entries {
            if out.len() >= max {
                break;
            }
            let st = &e.ServiceStatusProcess;
            out.push(ServiceEntry {
                name: unsafe { from_pwstr(e.lpServiceName) },
                display_name: unsafe { from_pwstr(e.lpDisplayName) },
                driver: st.dwServiceType & SERVICE_DRIVER != 0,
                state: crate::tasks::services::state_name(st.dwCurrentState).into(),
            });
        }
        if ok != 0 || out.len() >= max {
            break;
        }
        if count == 0 {
            // Nothing fit: grow once to the size the service manager asked for.
            if needed as usize > buf.len() * 8 && needed < 16 << 20 {
                buf.resize(needed as usize / 8 + 1, 0);
                continue;
            }
            break;
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Processes, adapters, host facts
// ---------------------------------------------------------------------------

pub fn process_names(max: usize) -> Vec<String> {
    let names: std::collections::BTreeSet<String> = process::snapshot().into_iter().map(|p| p.name.to_lowercase()).collect();
    names.into_iter().filter(|n| !n.is_empty()).take(max).collect()
}

fn cstr(b: &[i8]) -> String {
    let bytes: Vec<u8> = b.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).trim().to_string()
}

fn has_gateway(first: &IP_ADDR_STRING) -> bool {
    let mut p: *const IP_ADDR_STRING = first;
    for _ in 0..16 {
        if p.is_null() {
            break;
        }
        let a = unsafe { &*p };
        let ip = cstr(&a.IpAddress.String);
        if !ip.is_empty() && ip != "0.0.0.0" {
            return true;
        }
        p = a.Next;
    }
    false
}

pub fn adapters() -> Result<Vec<NetAdapter>, String> {
    let mut size = 0u32;
    let rc = unsafe { GetAdaptersInfo(null_mut(), &mut size) };
    if rc == ERROR_NO_DATA {
        return Ok(Vec::new());
    }
    if rc != ERROR_BUFFER_OVERFLOW || size == 0 || size > 4 << 20 {
        return Err(format!("GetAdaptersInfo failed ({rc})"));
    }
    let mut buf = vec![0u64; size as usize / 8 + 1];
    let rc = unsafe { GetAdaptersInfo(buf.as_mut_ptr() as *mut IP_ADAPTER_INFO, &mut size) };
    if rc != 0 {
        return Err(format!("GetAdaptersInfo failed ({rc})"));
    }
    let mut out = Vec::new();
    let mut p = buf.as_ptr() as *const IP_ADAPTER_INFO;
    while !p.is_null() && out.len() < MAX_ADAPTERS {
        let a = unsafe { &*p };
        let guid = cstr(&a.AdapterName);
        let len = (a.AddressLength as usize).min(a.Address.len());
        let mac = a.Address[..len].iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join("-");
        let pnp_instance_id = Key::open_path(&format!(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Network\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\{guid}\Connection"
        ))
        .ok()
        .and_then(|k| k.get_string("PnPInstanceId"))
        .unwrap_or_default();
        out.push(NetAdapter {
            guid,
            description: cstr(&a.Description),
            mac,
            if_type: a.Type,
            has_gateway: has_gateway(&a.GatewayList),
            pnp_instance_id,
        });
        p = a.Next;
    }
    Ok(out)
}

pub fn host_facts() -> HostFacts {
    let mut process_machine = 0u16;
    let mut native_machine = 0u16;
    let native_arch = if unsafe { IsWow64Process2(GetCurrentProcess(), &mut process_machine, &mut native_machine) } != 0 {
        match native_machine {
            IMAGE_FILE_MACHINE_AMD64 => "x64".to_string(),
            IMAGE_FILE_MACHINE_ARM64 => "arm64".to_string(),
            IMAGE_FILE_MACHINE_I386 => "x86".to_string(),
            m => format!("0x{m:04x}"),
        }
    } else {
        String::new()
    };
    let mut fw: FIRMWARE_TYPE = 0;
    let firmware_type = match unsafe { GetFirmwareType(&mut fw) } {
        0 => "",
        _ if fw == 1 => "bios",
        _ if fw == 2 => "uefi",
        _ => "",
    };
    let mut si: SYSTEM_INFO = unsafe { std::mem::zeroed() };
    unsafe { GetSystemInfo(&mut si) };
    let mut ms: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    ms.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
    let ram_mb = if unsafe { GlobalMemoryStatusEx(&mut ms) } != 0 { ms.ullTotalPhys / (1024 * 1024) } else { 0 };
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let mut total = 0u64;
    unsafe { GetDiskFreeSpaceExW(wide(&format!("{drive}\\")).as_ptr(), null_mut(), &mut total, null_mut()) };
    let (computer_name, username, _, _) = crate::tasks::system::identity();
    HostFacts {
        native_arch,
        firmware_type: firmware_type.into(),
        logical_cpus: si.dwNumberOfProcessors,
        ram_mb,
        system_disk_bytes: total,
        username,
        user_profile: std::env::var("USERPROFILE").unwrap_or_default(),
        computer_name,
        remote_session: unsafe { GetSystemMetrics(SM_REMOTESESSION) } != 0,
        session_name: std::env::var("SESSIONNAME").unwrap_or_default(),
    }
}
