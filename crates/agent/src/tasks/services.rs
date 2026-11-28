//! State / start type of selected services (forensic services that cheaters
//! stop: SysMain, PcaSvc, DPS, EventLog, bam, ...).

use quirk_proto::msg::{ServicesResult, ServicesSpec};

use crate::progress::TaskCtx;

pub fn collect(spec: &ServicesSpec, ctx: &TaskCtx) -> Result<ServicesResult, String> {
    ctx.set(10, "checking services");
    imp::collect(spec)
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn state_name(s: u32) -> &'static str {
    match s {
        1 => "stopped",
        2 => "start_pending",
        3 => "stop_pending",
        4 => "running",
        5 => "continue_pending",
        6 => "pause_pending",
        7 => "paused",
        _ => "unknown",
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn start_type_name(t: u32) -> &'static str {
    match t {
        0 => "boot",
        1 => "system",
        2 => "auto",
        3 => "demand",
        4 => "disabled",
        _ => "unknown",
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::win::{last_error, process, wide};
    use quirk_proto::msg::ServiceState;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatusEx, QUERY_SERVICE_CONFIGW,
        SC_HANDLE, SC_STATUS_PROCESS_INFO, SERVICE_STATUS_PROCESS,
    };

    const SC_MANAGER_CONNECT: u32 = 0x1;
    const SERVICE_QUERY_CONFIG: u32 = 0x1;
    const SERVICE_QUERY_STATUS: u32 = 0x4;
    const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;

    struct Sc(SC_HANDLE);
    impl Drop for Sc {
        fn drop(&mut self) {
            unsafe {
                CloseServiceHandle(self.0);
            }
        }
    }

    pub fn collect(spec: &ServicesSpec) -> Result<ServicesResult, String> {
        let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
        if scm.is_null() {
            return Ok(ServicesResult { services: vec![], error: Some(format!("OpenSCManager failed ({})", last_error())) });
        }
        let scm = Sc(scm);
        let mut res = ServicesResult::default();
        for name in spec.names.iter().take(256) {
            let mut st = ServiceState { name: name.clone(), state: "unknown".into(), start_type: "unknown".into(), ..Default::default() };
            let h = unsafe { OpenServiceW(scm.0, wide(name).as_ptr(), SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG) };
            if h.is_null() {
                let err = last_error();
                st.exists = err != ERROR_SERVICE_DOES_NOT_EXIST;
                if st.exists {
                    st.state = format!("error_{err}");
                }
                res.services.push(st);
                continue;
            }
            let h = Sc(h);
            st.exists = true;
            let mut ssp: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
            let mut needed = 0u32;
            if unsafe {
                QueryServiceStatusEx(
                    h.0,
                    SC_STATUS_PROCESS_INFO,
                    &mut ssp as *mut _ as *mut u8,
                    std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                    &mut needed,
                )
            } != 0
            {
                st.state = state_name(ssp.dwCurrentState).into();
                st.pid = ssp.dwProcessId;
                if st.pid != 0 {
                    st.process_start_unix = process::start_time_pid(st.pid);
                }
            }
            let mut needed = 0u32;
            unsafe { QueryServiceConfigW(h.0, std::ptr::null_mut(), 0, &mut needed) };
            if needed > 0 && needed < 1 << 20 {
                let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
                if unsafe { QueryServiceConfigW(h.0, buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW, needed, &mut needed) } != 0 {
                    let cfg = unsafe { &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
                    st.start_type = start_type_name(cfg.dwStartType).into();
                }
            }
            res.services.push(st);
        }
        Ok(res)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn collect(_spec: &ServicesSpec) -> Result<ServicesResult, String> {
        Err(crate::tasks::UNSUPPORTED.into())
    }
}
