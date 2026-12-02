//! quirk JVM probe.
//!
//! A small library the agent injects into the Minecraft java process. Inside
//! the process it can ask the JVM itself (JNI / JVMTI) what is loaded, which
//! is more precise, faster and deeper than scanning the process memory from
//! outside: every loaded class with its class loader and the jar it came from,
//! classes defined from memory with no jar behind them, constant-pool strings
//! of every non-JDK class, Java agents and the class transformers they
//! registered, and what every thread is executing.
//!
//! Entry points:
//! * Windows: `quirk_probe_run(params)`, started by the agent with
//!   `CreateRemoteThread` after `LoadLibraryW`; the exchange is described in
//!   [`quirk_proto::probe`].
//! * Other platforms: `Agent_OnAttach(vm, request_path)` so the same collector
//!   can be tested against a real JVM with `jcmd <pid> JVMTI.agent_load`; the
//!   report is written next to the request as `<request_path>.out`.

pub mod collect;
pub mod ffi;
pub mod integrity;

pub use collect::{collect, PROBE_VERSION};

#[cfg(windows)]
mod windows_entry {
    use std::ffi::c_void;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{fence, Ordering};

    use quirk_proto::probe::{self, JvmProbeReport, ProbeParams, ProbeRequest};
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows_sys::Win32::System::Memory::{VirtualAlloc, MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE};

    use crate::ffi::RawIface;

    type GetCreatedVms = unsafe extern "system" fn(*mut RawIface, i32, *mut i32) -> i32;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn created_vm() -> Result<RawIface, String> {
        let module = GetModuleHandleW(wide("jvm.dll").as_ptr());
        if module.is_null() {
            return Err("jvm.dll is not loaded in this process".into());
        }
        let f = GetProcAddress(module, c"JNI_GetCreatedJavaVMs".as_ptr() as *const u8).ok_or("JNI_GetCreatedJavaVMs not exported")?;
        let f: GetCreatedVms = std::mem::transmute(f);
        let mut vm: RawIface = null_mut();
        let mut n = 0;
        let rc = f(&mut vm, 1, &mut n);
        if rc != 0 || n < 1 || vm.is_null() {
            return Err(format!("no Java VM found ({rc}, {n})"));
        }
        Ok(vm)
    }

    unsafe fn run(p: &ProbeParams) -> JvmProbeReport {
        let req: Result<ProbeRequest, String> = (|| {
            if p.req_ptr == 0 || p.req_len == 0 || p.req_len > 64 << 20 {
                return Err("no request".to_string());
            }
            let sealed = std::slice::from_raw_parts(p.req_ptr as *const u8, p.req_len as usize);
            let plain = probe::open(&p.key, sealed).map_err(|e| e.to_string())?;
            serde_json::from_slice(&plain).map_err(|e| e.to_string())
        })();
        let req = match req {
            Ok(r) => r,
            Err(e) => return JvmProbeReport { error: Some(format!("bad request: {e}")), ..Default::default() },
        };
        match created_vm() {
            Ok(vm) => crate::collect(vm, &req),
            Err(e) => JvmProbeReport { error: Some(e), ..Default::default() },
        }
    }

    /// Thread start routine. Returns 0 when a report was published.
    ///
    /// # Safety
    /// `param` must point to a [`ProbeParams`] block in this process.
    #[no_mangle]
    pub unsafe extern "system" fn quirk_probe_run(param: *mut c_void) -> u32 {
        let p = param as *mut ProbeParams;
        if p.is_null() || !(*p).valid() {
            return 1;
        }
        std::ptr::write_volatile(&mut (*p).status, probe::STATUS_RUNNING);
        let params = std::ptr::read_volatile(p);
        let report = catch_unwind(AssertUnwindSafe(|| run(&params)))
            .unwrap_or_else(|_| JvmProbeReport { error: Some("probe panicked".into()), ..Default::default() });
        let json = serde_json::to_vec(&report).unwrap_or_default();
        let sealed = probe::seal(&params.key, &json);
        let buf = VirtualAlloc(null(), sealed.len(), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) as *mut u8;
        if buf.is_null() {
            std::ptr::write_volatile(&mut (*p).status, probe::STATUS_FAILED);
            return 2;
        }
        std::ptr::copy_nonoverlapping(sealed.as_ptr(), buf, sealed.len());
        std::ptr::write_volatile(&mut (*p).out_ptr, buf as u64);
        std::ptr::write_volatile(&mut (*p).out_len, sealed.len() as u64);
        fence(Ordering::SeqCst);
        std::ptr::write_volatile(&mut (*p).status, probe::STATUS_DONE);
        0
    }
}

#[cfg(not(windows))]
mod attach_entry {
    use std::ffi::{c_char, c_void, CStr};
    use std::panic::{catch_unwind, AssertUnwindSafe};

    use quirk_proto::probe::{JvmProbeReport, ProbeRequest};

    /// JVMTI dynamic-attach entry (`jcmd <pid> JVMTI.agent_load <lib> <request.json>`),
    /// used to test the collector against a real JVM.
    ///
    /// # Safety
    /// Called by the JVM with a valid `JavaVM*` and option string.
    #[no_mangle]
    pub unsafe extern "C" fn Agent_OnAttach(vm: *mut c_void, options: *const c_char, _reserved: *mut c_void) -> i32 {
        if options.is_null() {
            return 1;
        }
        let path = CStr::from_ptr(options).to_string_lossy().into_owned();
        let report = catch_unwind(AssertUnwindSafe(|| {
            let req: ProbeRequest = match std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()) {
                Some(r) => r,
                None => return JvmProbeReport { error: Some(format!("cannot read request {path}")), ..Default::default() },
            };
            crate::collect(vm as crate::ffi::RawIface, &req)
        }))
        .unwrap_or_else(|_| JvmProbeReport { error: Some("probe panicked".into()), ..Default::default() });
        let tmp = format!("{path}.tmp");
        let ok = std::fs::write(&tmp, serde_json::to_vec(&report).unwrap_or_default()).is_ok() && std::fs::rename(&tmp, format!("{path}.out")).is_ok();
        if ok {
            0
        } else {
            2
        }
    }
}
