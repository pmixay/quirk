//! Basic host facts plus agent self-integrity signals.

use quirk_proto::msg::SystemInfo;

use crate::progress::TaskCtx;
use crate::util;

pub fn collect(ctx: &TaskCtx) -> Result<SystemInfo, String> {
    ctx.set(10, "collecting system information");
    Ok(imp::collect())
}

/// Hostname / username / machine GUID / elevation used in the hello.
pub fn identity() -> (String, String, String, bool) {
    imp::identity()
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::win::{device, from_wide, privilege, process, registry::Key};
    use windows_sys::core::BOOL;
    use windows_sys::Win32::System::Diagnostics::Debug::{CheckRemoteDebuggerPresent, IsDebuggerPresent};
    use windows_sys::Win32::System::SystemInformation::{
        GetSystemInfo, GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX, SYSTEM_INFO,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentProcessId};
    use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    use windows_sys::Win32::System::WindowsProgramming::GetUserNameW;

    fn username() -> String {
        let mut buf = [0u16; 257];
        let mut len = buf.len() as u32;
        if unsafe { GetUserNameW(buf.as_mut_ptr(), &mut len) } != 0 {
            from_wide(&buf)
        } else {
            std::env::var("USERNAME").unwrap_or_default()
        }
    }

    fn machine_guid() -> String {
        Key::open_path(r"HKLM\SOFTWARE\Microsoft\Cryptography")
            .ok()
            .and_then(|k| k.get_string("MachineGuid"))
            .unwrap_or_default()
    }

    pub fn identity() -> (String, String, String, bool) {
        (
            std::env::var("COMPUTERNAME").unwrap_or_default(),
            username(),
            machine_guid(),
            privilege::is_elevated(),
        )
    }

    /// The DNS Client service's cache through the undocumented
    /// `dnsapi!DnsGetCacheDataTable` (what `ipconfig /displaydns` lists).
    mod dns {
        use std::ffi::c_void;
        use std::ptr::null_mut;

        use quirk_proto::msg::DnsCacheEntry;
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
        use windows_sys::Win32::System::Memory::{VirtualQuery, MEMORY_BASIC_INFORMATION};

        use crate::win::wide;

        const MAX_ENTRIES: usize = 4096;
        /// DNS names are at most 255 characters.
        const MAX_NAME_CHARS: usize = 256;

        #[repr(C)]
        struct Entry {
            next: *mut Entry,
            name: *const u16,
            rtype: u16,
            data_len: u16,
            flags: u32,
        }

        type GetCacheDataTable = unsafe extern "system" fn(*mut Entry) -> i32;

        /// Bytes from `addr` to the end of its region when that memory of
        /// this process is committed and readable, else 0.
        fn readable_len(addr: usize) -> usize {
            const MEM_COMMIT: u32 = 0x1000;
            if addr == 0 {
                return 0;
            }
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            if unsafe { VirtualQuery(addr as *const c_void, &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>()) } == 0 {
                return 0;
            }
            let p = mbi.Protect;
            let readable = p & 0x101 == 0 && matches!(p & 0xff, 0x02 | 0x04 | 0x08 | 0x20 | 0x40 | 0x80);
            if mbi.State != MEM_COMMIT || !readable {
                return 0;
            }
            (mbi.BaseAddress as usize + mbi.RegionSize).saturating_sub(addr)
        }

        /// Reads the cache. The list is allocated by the DNS client and there
        /// is no documented way to free it: it is leaked on purpose (one small
        /// list per scan) rather than freed with a guessed allocator. Every
        /// pointer is checked with `VirtualQuery` before it is read, so an
        /// unexpected layout ends the walk instead of crashing.
        pub fn read() -> Result<Vec<DnsCacheEntry>, String> {
            let lib = unsafe { LoadLibraryExW(wide("dnsapi.dll").as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
            if lib.is_null() {
                return Err(format!("dnsapi.dll could not be loaded (error {})", crate::win::last_error()));
            }
            // dnsapi stays loaded: the agent resolves its server through it anyway.
            let Some(f) = (unsafe { GetProcAddress(lib, c"DnsGetCacheDataTable".as_ptr() as *const u8) }) else {
                return Err("DnsGetCacheDataTable is not available on this Windows version".into());
            };
            let get: GetCacheDataTable = unsafe { std::mem::transmute(f) };
            // A whole entry as the head (the function writes the first entry
            // into its `next` field), as every known caller does.
            let mut head = Entry { next: null_mut(), name: std::ptr::null(), rtype: 0, data_len: 0, flags: 0 };
            if unsafe { get(&mut head) } == 0 {
                return Err(format!("the DNS Client service did not return its cache (error {})", crate::win::last_error()));
            }
            let mut out = Vec::new();
            let mut p = head.next;
            while !p.is_null() && out.len() < MAX_ENTRIES {
                if !p.is_aligned() || readable_len(p as usize) < std::mem::size_of::<Entry>() {
                    break;
                }
                let e = unsafe { std::ptr::read(p) };
                let name = read_name(e.name);
                if !name.is_empty() {
                    out.push(DnsCacheEntry { name, rtype: e.rtype });
                }
                p = e.next;
            }
            Ok(out)
        }

        fn read_name(p: *const u16) -> String {
            if p.is_null() || !p.is_aligned() {
                return String::new();
            }
            let n = (readable_len(p as usize) / 2).min(MAX_NAME_CHARS);
            if n == 0 {
                return String::new();
            }
            let units = unsafe { std::slice::from_raw_parts(p, n) };
            let end = units.iter().position(|&c| c == 0).unwrap_or(n);
            String::from_utf16_lossy(&units[..end])
        }
    }

    pub fn collect() -> SystemInfo {
        let se_debug = privilege::ensure_se_debug();
        let (hostname, username, machine_guid, elevated) = identity();
        let (dns_cache, dns_cache_error) = match dns::read() {
            Ok(v) => (v, None),
            Err(e) => (Vec::new(), Some(e)),
        };

        let cv = Key::open_path(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion").ok();
        let get = |n: &str| cv.as_ref().and_then(|k| k.get_string(n)).unwrap_or_default();
        let build = get("CurrentBuild");
        let ubr = cv.as_ref().and_then(|k| k.get_dword("UBR"));
        let mut product = get("ProductName");
        if build.parse::<u32>().unwrap_or(0) >= 22_000 && product.contains("Windows 10") {
            product = product.replace("Windows 10", "Windows 11");
        }
        let install_date_unix = cv.as_ref().and_then(|k| k.get_dword("InstallDate")).map(|d| d as i64).filter(|d| *d > 0);

        let cpu = Key::open_path(r"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0")
            .ok()
            .and_then(|k| k.get_string("ProcessorNameString"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let mut si: SYSTEM_INFO = unsafe { std::mem::zeroed() };
        unsafe { GetSystemInfo(&mut si) };
        let mut ms: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
        ms.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        let ram_mb = if unsafe { GlobalMemoryStatusEx(&mut ms) } != 0 { ms.ullTotalPhys / (1024 * 1024) } else { 0 };
        let uptime_secs = unsafe { GetTickCount64() } / 1000;
        let now = util::now_unix();

        let mut tz: TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
        let tzid = unsafe { GetTimeZoneInformation(&mut tz) };
        let bias = tz.Bias + if tzid == 2 { tz.DaylightBias } else if tzid == 1 { tz.StandardBias } else { 0 };

        let debugger_present = unsafe { IsDebuggerPresent() } != 0;
        let mut remote: BOOL = 0;
        unsafe { CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut remote) };

        let agent_pid = unsafe { GetCurrentProcessId() };
        let snap = process::snapshot();
        let parent_pid = snap.iter().find(|p| p.pid == agent_pid).map(|p| p.ppid).unwrap_or(0);
        let parent_name = snap.iter().find(|p| p.pid == parent_pid).map(|p| p.name.clone()).unwrap_or_default();

        let volumes = device::drives()
            .iter()
            .map(|d| {
                let (serial, fs) = if d.drive_type == 3 || d.drive_type == 2 { device::volume_info(&d.letter) } else { (0, String::new()) };
                quirk_proto::msg::VolumeInfo {
                    drive: d.letter.clone(),
                    device: d.device.clone(),
                    serial,
                    file_system: fs,
                    drive_type: device::drive_type_name(d.drive_type).into(),
                }
            })
            .collect();

        SystemInfo {
            os_product: product,
            os_display_version: get("DisplayVersion"),
            os_build: match ubr {
                Some(u) => format!("{build}.{u}"),
                None => build,
            },
            hostname,
            username,
            elevated,
            se_debug,
            machine_guid,
            cpu,
            cpu_cores: si.dwNumberOfProcessors,
            ram_mb,
            uptime_secs,
            local_time_unix: now,
            tz_offset_minutes: -bias,
            debugger_present,
            remote_debugger: remote != 0,
            agent_path: std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default(),
            agent_pid,
            parent_pid,
            parent_name,
            system_drive: std::env::var("SystemDrive").unwrap_or_default(),
            user_profile: std::env::var("USERPROFILE").unwrap_or_default(),
            interactive_user_sid: privilege::interactive_user_sid(),
            boot_time_unix: Some(now - uptime_secs as i64),
            install_date_unix,
            volumes,
            dns_cache,
            dns_cache_error,
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    fn hostname() -> String {
        std::env::var("HOSTNAME")
            .ok()
            .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string()))
            .unwrap_or_default()
    }

    fn machine_id() -> String {
        std::fs::read_to_string("/etc/machine-id").map(|s| s.trim().to_string()).unwrap_or_default()
    }

    /// Effective UID 0 (root) counts as elevated on dev/test builds.
    fn is_root() -> bool {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("Uid:"))
                    .and_then(|l| l.split_whitespace().nth(2).map(|euid| euid == "0"))
            })
            .unwrap_or(false)
    }

    pub fn identity() -> (String, String, String, bool) {
        (hostname(), std::env::var("USER").unwrap_or_default(), machine_id(), is_root())
    }

    pub fn collect() -> SystemInfo {
        let (hostname, username, machine_guid, elevated) = identity();
        let uptime_secs = std::fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()))
            .unwrap_or(0.0) as u64;
        let now = util::now_unix();
        SystemInfo {
            os_product: std::env::consts::OS.to_string(),
            hostname,
            username,
            elevated,
            machine_guid,
            cpu_cores: std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1),
            uptime_secs,
            local_time_unix: now,
            agent_path: std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default(),
            agent_pid: std::process::id(),
            user_profile: std::env::var("HOME").unwrap_or_default(),
            boot_time_unix: Some(now - uptime_secs as i64),
            ..Default::default()
        }
    }
}
