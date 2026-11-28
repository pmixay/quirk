//! Process enumeration and remote process inspection helpers.

use std::ffi::c_void;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{FILETIME, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};

use super::{filetime_u64, from_wide, Handle};

#[link(name = "ntdll", kind = "raw-dylib")]
extern "system" {
    pub fn NtQueryInformationProcess(
        process: HANDLE,
        class: u32,
        info: *mut c_void,
        len: u32,
        ret_len: *mut u32,
    ) -> i32;
}

const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;

#[repr(C)]
struct ProcessBasicInformation {
    exit_status: i32,
    peb_base: usize,
    affinity: usize,
    base_priority: i32,
    pid: usize,
    parent_pid: usize,
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    max_length: u16,
    buffer: usize,
}

#[derive(Clone, Debug)]
pub struct SnapEntry {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub threads: u32,
}

/// All processes from a Toolhelp snapshot.
pub fn snapshot() -> Vec<SnapEntry> {
    let mut out = Vec::new();
    let Some(snap) = Handle::new(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else { return out };
    let mut pe: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut ok = unsafe { Process32FirstW(snap.raw(), &mut pe) };
    while ok != 0 {
        out.push(SnapEntry {
            pid: pe.th32ProcessID,
            ppid: pe.th32ParentProcessID,
            name: from_wide(&pe.szExeFile),
            threads: pe.cntThreads,
        });
        ok = unsafe { Process32NextW(snap.raw(), &mut pe) };
    }
    out
}

pub fn open(pid: u32, access: u32) -> Option<Handle> {
    Handle::new(unsafe { OpenProcess(access, 0, pid) })
}

pub fn open_limited(pid: u32) -> Option<Handle> {
    open(pid, PROCESS_QUERY_LIMITED_INFORMATION)
}

pub fn open_read(pid: u32) -> Option<Handle> {
    open(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)
}

pub fn image_path(h: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 32_768];
    let mut len = buf.len() as u32;
    if unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) } == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

/// Process creation time as Unix seconds.
pub fn start_time(h: HANDLE) -> Option<i64> {
    let z = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut c, mut e, mut k, mut u) = (z, z, z, z);
    if unsafe { GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) } == 0 {
        return None;
    }
    crate::util::filetime_to_unix(filetime_u64(&c))
}

pub fn start_time_pid(pid: u32) -> Option<i64> {
    let h = open_limited(pid)?;
    start_time(h.raw())
}

/// Reads exactly `len` bytes of remote memory.
pub fn read_exact(h: HANDLE, addr: usize, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let mut got = 0usize;
    let ok = unsafe { ReadProcessMemory(h, addr as *const c_void, buf.as_mut_ptr() as *mut c_void, len, &mut got) };
    if ok == 0 || got != len {
        return None;
    }
    Some(buf)
}

/// Reads up to `len` bytes; returns what could be read.
pub fn read_partial(h: HANDLE, addr: usize, buf: &mut [u8]) -> usize {
    let mut got = 0usize;
    let ok = unsafe { ReadProcessMemory(h, addr as *const c_void, buf.as_mut_ptr() as *mut c_void, buf.len(), &mut got) };
    if ok == 0 {
        // Partial reads still report bytes copied on some versions.
        return got.min(buf.len());
    }
    got
}

/// Command line via `ProcessCommandLineInformation` (Windows 8.1+).
pub fn command_line(h: HANDLE) -> Option<String> {
    let mut len = 0u32;
    unsafe {
        NtQueryInformationProcess(h, PROCESS_COMMAND_LINE_INFORMATION, null_mut(), 0, &mut len);
    }
    if len == 0 || len > 1 << 20 {
        len = 64 * 1024;
    }
    let mut buf = vec![0u8; len as usize + 16];
    let status = unsafe {
        NtQueryInformationProcess(
            h,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            &mut len,
        )
    };
    if status < 0 || buf.len() < std::mem::size_of::<UnicodeString>() {
        return None;
    }
    let us = unsafe { &*(buf.as_ptr() as *const UnicodeString) };
    let byte_len = us.length as usize;
    if us.buffer == 0 || byte_len == 0 {
        return Some(String::new());
    }
    // The buffer points inside our own allocation.
    let start = us.buffer.checked_sub(buf.as_ptr() as usize)?;
    let bytes = buf.get(start..start + byte_len)?;
    Some(crate::util::utf16le_z(bytes))
}

fn read_unicode_string(h: HANDLE, addr: usize) -> Option<String> {
    let raw = read_exact(h, addr, 16)?;
    let len = u16::from_le_bytes([raw[0], raw[1]]) as usize;
    let ptr = u64::from_le_bytes(raw[8..16].try_into().ok()?) as usize;
    if len == 0 || ptr == 0 || len > 65_534 {
        return None;
    }
    let data = read_exact(h, ptr, len)?;
    Some(crate::util::utf16le_z(&data))
}

/// Current directory from the remote PEB (64-bit processes and the native
/// PEB of WOW64 processes).
pub fn current_directory(h: HANDLE) -> Option<String> {
    let mut pbi: ProcessBasicInformation = unsafe { std::mem::zeroed() };
    let mut ret = 0u32;
    let st = unsafe {
        NtQueryInformationProcess(
            h,
            PROCESS_BASIC_INFORMATION_CLASS,
            &mut pbi as *mut _ as *mut c_void,
            std::mem::size_of::<ProcessBasicInformation>() as u32,
            &mut ret,
        )
    };
    if st < 0 || pbi.peb_base == 0 {
        return None;
    }
    // PEB->ProcessParameters at +0x20; RTL_USER_PROCESS_PARAMETERS->CurrentDirectory.DosPath at +0x38.
    let params = read_exact(h, pbi.peb_base + 0x20, 8)?;
    let params = u64::from_le_bytes(params.try_into().ok()?) as usize;
    if params == 0 {
        return None;
    }
    read_unicode_string(h, params + 0x38).map(|s| s.trim_end_matches('\\').to_string())
}

pub fn name_of(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
}
