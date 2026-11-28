//! Token helpers: elevation, privileges, user SIDs.

use std::ptr::null_mut;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{LocalFree, HANDLE, LUID};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LookupPrivilegeValueW, TokenElevation, TokenUser, LUID_AND_ATTRIBUTES,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};

use super::{from_pwstr, last_error, wide, Handle};

const SE_PRIVILEGE_ENABLED: u32 = 0x2;
const ERROR_NOT_ALL_ASSIGNED: u32 = 1300;

fn process_token(process: HANDLE, access: u32) -> Option<Handle> {
    let mut tok: HANDLE = null_mut();
    if unsafe { OpenProcessToken(process, access, &mut tok) } == 0 {
        return None;
    }
    Handle::new(tok)
}

pub fn is_elevated() -> bool {
    let Some(tok) = process_token(unsafe { GetCurrentProcess() }, TOKEN_QUERY) else { return false };
    let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            tok.raw(),
            TokenElevation,
            &mut elev as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret,
        )
    };
    ok != 0 && elev.TokenIsElevated != 0
}

fn enable_privilege(name: &str) -> bool {
    let Some(tok) = process_token(unsafe { GetCurrentProcess() }, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY) else {
        return false;
    };
    let w = wide(name);
    let mut luid = LUID { LowPart: 0, HighPart: 0 };
    if unsafe { LookupPrivilegeValueW(std::ptr::null(), w.as_ptr(), &mut luid) } == 0 {
        return false;
    }
    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
    };
    let ok = unsafe { AdjustTokenPrivileges(tok.raw(), 0, &tp, 0, null_mut(), null_mut()) };
    ok != 0 && last_error() != ERROR_NOT_ALL_ASSIGNED
}

/// Enables SeDebugPrivilege once per process; returns whether it is held.
pub fn ensure_se_debug() -> bool {
    static DEBUG: OnceLock<bool> = OnceLock::new();
    *DEBUG.get_or_init(|| enable_privilege("SeDebugPrivilege"))
}

/// Enables SeBackupPrivilege (lets us read some protected files).
pub fn ensure_se_backup() -> bool {
    static BACKUP: OnceLock<bool> = OnceLock::new();
    *BACKUP.get_or_init(|| enable_privilege("SeBackupPrivilege"))
}

/// String SID of the user owning `process`.
pub fn token_user_sid(process: HANDLE) -> Option<String> {
    let tok = process_token(process, TOKEN_QUERY)?;
    let mut buf = vec![0u8; 256];
    let mut ret = 0u32;
    let ok = unsafe { GetTokenInformation(tok.raw(), TokenUser, buf.as_mut_ptr() as *mut _, buf.len() as u32, &mut ret) };
    if ok == 0 {
        return None;
    }
    let tu = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut s: *mut u16 = null_mut();
    if unsafe { ConvertSidToStringSidW(tu.User.Sid, &mut s) } == 0 {
        return None;
    }
    let out = unsafe { from_pwstr(s) };
    unsafe {
        LocalFree(s as _);
    }
    Some(out)
}

pub fn pid_user_sid(pid: u32) -> Option<String> {
    let h = Handle::new(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })?;
    token_user_sid(h.raw())
}

/// SID of the interactive user: owner of `explorer.exe` in the active
/// console session (falls back to any explorer.exe, then to ourselves).
pub fn interactive_user_sid() -> Option<String> {
    static SID: OnceLock<Option<String>> = OnceLock::new();
    SID.get_or_init(|| {
        use windows_sys::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSGetActiveConsoleSessionId};
        let console = unsafe { WTSGetActiveConsoleSessionId() };
        let procs = super::process::snapshot();
        let explorers: Vec<u32> =
            procs.iter().filter(|p| p.name.eq_ignore_ascii_case("explorer.exe")).map(|p| p.pid).collect();
        let mut fallback = None;
        for pid in &explorers {
            let mut sess = u32::MAX;
            unsafe {
                ProcessIdToSessionId(*pid, &mut sess);
            }
            if let Some(sid) = pid_user_sid(*pid) {
                if sess == console {
                    return Some(sid);
                }
                fallback.get_or_insert(sid);
            }
        }
        fallback.or_else(|| token_user_sid(unsafe { GetCurrentProcess() }))
    })
    .clone()
}
