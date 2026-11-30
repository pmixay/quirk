//! JVM probe task: loads the probe library (`quirk-jvmprobe`, embedded in the
//! agent at build time) into each Minecraft java process, lets it inspect the
//! JVM from inside and reads its report back.
//!
//! Per process:
//! 1. open the process; refuse 32-bit Java and processes without `jvm.dll`;
//! 2. write the library to a fresh folder under `%ProgramData%` (readable by
//!    the game's user), read it back and compare it with the embedded copy,
//!    and keep it open with write/delete sharing denied until it is unloaded,
//!    so it can't be swapped in between;
//! 3. write the parameter block, the library path and the sealed request into
//!    the target (`VirtualAllocEx` / `WriteProcessMemory`);
//! 4. `CreateRemoteThread(LoadLibraryW)`, find the module base, then
//!    `CreateRemoteThread(base + rva(quirk_probe_run), params)`;
//! 5. wait (bounded), read the sealed report from the buffer the probe
//!    published, free it, `FreeLibrary` the probe, free the block and delete
//!    the file.
//!
//! A probe that does not finish in time is left alone (killing a thread inside
//! the JVM could deadlock the game) and reported as such.

use quirk_proto::msg::{JvmProbeResult, JvmProbeSpec};

use crate::progress::TaskCtx;

/// The probe DLL, embedded by `build.rs` (empty when it was not built first).
pub static PROBE_DLL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/jvmprobe.bin"));

pub fn collect(spec: &JvmProbeSpec, ctx: &TaskCtx) -> Result<JvmProbeResult, String> {
    imp::collect(spec, ctx)
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn collect(_spec: &JvmProbeSpec, _ctx: &TaskCtx) -> Result<JvmProbeResult, String> {
        Err(crate::tasks::UNSUPPORTED.into())
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::time::Instant;

    use quirk_proto::msg::JvmProbeProcess;
    use quirk_proto::probe::{self, JvmProbeReport, ProbeParams, ENTRY_EXPORT};
    use windows_sys::core::BOOL;
    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HMODULE, WAIT_OBJECT_0};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateDirectoryW, CreateFileW, DeleteFileW, ReadFile, RemoveDirectoryW, WriteFile, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows_sys::Win32::System::Memory::{VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE};
    use windows_sys::Win32::System::ProcessStatus::{K32EnumProcessModulesEx, K32GetModuleFileNameExW};
    use windows_sys::Win32::System::Threading::{
        CreateRemoteThread, GetExitCodeThread, GetProcessId, IsWow64Process, WaitForSingleObject, PROCESS_CREATE_THREAD, PROCESS_QUERY_INFORMATION,
        PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
    };

    use super::*;
    use crate::win::process;
    use crate::win::{last_error, wide, Handle};

    const LIST_MODULES_ALL: u32 = 3;
    const MAX_REPORT: u64 = 256 << 20;

    pub fn collect(spec: &JvmProbeSpec, ctx: &TaskCtx) -> Result<JvmProbeResult, String> {
        let mut res = JvmProbeResult { available: !PROBE_DLL.is_empty(), processes: Vec::new() };
        let entry = if PROBE_DLL.is_empty() { None } else { crate::pe::export_rva(PROBE_DLL, ENTRY_EXPORT) };
        let n = spec.pids.len().max(1) as u32;
        for (i, &pid) in spec.pids.iter().enumerate() {
            if ctx.cancelled() {
                break;
            }
            ctx.set(i as u32 * 100 / n, format!("Inspecting the game process {pid}"));
            let mut p = JvmProbeProcess { pid, ..Default::default() };
            let t = Instant::now();
            match entry {
                None if PROBE_DLL.is_empty() => p.error = Some("the probe is not included in this build".into()),
                None => p.error = Some("the probe library has no entry point".into()),
                Some(rva) => {
                    if let Err(e) = probe_process(pid, rva, spec, &mut p) {
                        p.error = Some(e);
                    }
                }
            }
            p.elapsed_ms = t.elapsed().as_millis() as u64;
            res.processes.push(p);
        }
        Ok(res)
    }

    /// Remote memory freed on drop unless the probe may still use it.
    struct Remote<'a> {
        h: &'a Handle,
        base: usize,
        keep: bool,
    }

    impl Drop for Remote<'_> {
        fn drop(&mut self) {
            if !self.keep && self.base != 0 {
                unsafe { VirtualFreeEx(self.h.raw(), self.base as *mut c_void, 0, MEM_RELEASE) };
            }
        }
    }

    /// The probe written to disk, open with write/delete sharing denied.
    struct DllFile {
        dir: Vec<u16>,
        path: Vec<u16>,
        name: String,
        handle: Option<Handle>,
    }

    impl DllFile {
        fn write(bytes: &[u8]) -> Result<Self, String> {
            let base = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
            let tag = hex::encode(quirk_proto::crypto::random_bytes::<6>());
            let dir_s = format!("{base}\\quirk-{tag}");
            let name = format!("qp{tag}.dll");
            let dir = wide(&dir_s);
            let path = wide(&format!("{dir_s}\\{name}"));
            if unsafe { CreateDirectoryW(dir.as_ptr(), null()) } == 0 {
                return Err(format!("cannot create the probe folder (error {})", last_error()));
            }
            let mut file = DllFile { dir, path, name, handle: None };
            unsafe {
                let w = Handle::new(CreateFileW(file.path.as_ptr(), GENERIC_WRITE, 0, null(), CREATE_NEW, FILE_ATTRIBUTE_NORMAL, null_mut()))
                    .ok_or_else(|| format!("cannot write the probe (error {})", last_error()))?;
                let mut done = 0u32;
                if WriteFile(w.raw(), bytes.as_ptr(), bytes.len() as u32, &mut done, null_mut()) == 0 || done as usize != bytes.len() {
                    return Err(format!("cannot write the probe (error {})", last_error()));
                }
                drop(w);
                let r = Handle::new(CreateFileW(file.path.as_ptr(), GENERIC_READ, FILE_SHARE_READ, null(), OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, null_mut()))
                    .ok_or_else(|| format!("cannot reopen the probe (error {})", last_error()))?;
                let mut back = vec![0u8; bytes.len() + 1];
                let mut got = 0u32;
                ReadFile(r.raw(), back.as_mut_ptr(), back.len() as u32, &mut got, null_mut());
                if &back[..got as usize] != bytes {
                    return Err("the probe file was modified on disk".into());
                }
                file.handle = Some(r);
            }
            Ok(file)
        }
    }

    impl Drop for DllFile {
        fn drop(&mut self) {
            self.handle = None;
            unsafe {
                DeleteFileW(self.path.as_ptr());
                RemoveDirectoryW(self.dir.as_ptr());
            }
        }
    }

    fn kernel32_proc(name: &std::ffi::CStr) -> Result<usize, String> {
        unsafe {
            let k = GetModuleHandleW(wide("kernel32.dll").as_ptr());
            GetProcAddress(k, name.as_ptr() as *const u8).map(|f| f as usize).ok_or_else(|| format!("{name:?} not found"))
        }
    }

    /// Runs `start(param)` on a new thread in the target; exit code or error.
    fn run_remote(h: &Handle, start: usize, param: usize, timeout_ms: u32) -> Result<u32, String> {
        unsafe {
            let routine: unsafe extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(start);
            let mut tid = 0u32;
            let t = Handle::new(CreateRemoteThread(h.raw(), null(), 0, Some(routine), param as *const c_void, 0, &mut tid))
                .ok_or_else(|| format!("cannot start a thread in the game process (error {})", last_error()))?;
            // so the memory scan's thread check never reports the probe
            crate::tasks::memory::note_own_thread(GetProcessId(h.raw()), tid, start as u64);
            if WaitForSingleObject(t.raw(), timeout_ms) != WAIT_OBJECT_0 {
                return Err("timeout".into());
            }
            let mut code = 0u32;
            GetExitCodeThread(t.raw(), &mut code);
            Ok(code)
        }
    }

    /// Base address of the first module whose file name satisfies `pred`.
    fn find_module(h: &Handle, pred: impl Fn(&str) -> bool) -> Option<usize> {
        let mut mods: Vec<HMODULE> = vec![null_mut(); 2048];
        let mut needed = 0u32;
        let cb = (mods.len() * std::mem::size_of::<HMODULE>()) as u32;
        if unsafe { K32EnumProcessModulesEx(h.raw(), mods.as_mut_ptr(), cb, &mut needed, LIST_MODULES_ALL) } == 0 {
            return None;
        }
        let count = (needed as usize / std::mem::size_of::<HMODULE>()).min(mods.len());
        let mut buf = vec![0u16; 1024];
        for &m in &mods[..count] {
            let n = unsafe { K32GetModuleFileNameExW(h.raw(), m, buf.as_mut_ptr(), buf.len() as u32) } as usize;
            let path = String::from_utf16_lossy(&buf[..n]);
            let name = path.rsplit(['\\', '/']).next().unwrap_or("");
            if pred(name) {
                return Some(m as usize);
            }
        }
        None
    }

    fn write_remote(h: &Handle, addr: usize, data: &[u8]) -> Result<(), String> {
        let mut done = 0usize;
        let ok = unsafe { WriteProcessMemory(h.raw(), addr as *const c_void, data.as_ptr() as *const c_void, data.len(), &mut done) };
        if ok == 0 || done != data.len() {
            return Err(format!("cannot write to the game process (error {})", last_error()));
        }
        Ok(())
    }

    fn probe_process(pid: u32, entry_rva: u32, spec: &JvmProbeSpec, out: &mut JvmProbeProcess) -> Result<(), String> {
        let access = PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE;
        let h = process::open(pid, access).ok_or_else(|| format!("cannot open the process (error {})", last_error()))?;
        let mut wow: BOOL = 0;
        unsafe { IsWow64Process(h.raw(), &mut wow) };
        if wow != 0 {
            return Err("32-bit Java is not supported by the probe yet".into());
        }
        if find_module(&h, |n| n.eq_ignore_ascii_case("jvm.dll")).is_none() {
            return Err("no Java VM (jvm.dll) in this process".into());
        }
        let load = kernel32_proc(c"LoadLibraryW")?;
        let free = kernel32_proc(c"FreeLibrary")?;

        let file = DllFile::write(PROBE_DLL)?;
        out.module_name = file.name.clone();
        let mut path_w = file.path.clone();
        path_w.truncate(path_w.iter().position(|&c| c == 0).map_or(path_w.len(), |i| i + 1));

        let key: [u8; 32] = quirk_proto::crypto::random_bytes();
        let request = serde_json::to_vec(&spec.request).map_err(|e| e.to_string())?;
        let sealed = probe::seal(&key, &request);
        let path_off = 256usize;
        let req_off = path_off + path_w.len() * 2 + 16;
        let total = req_off + sealed.len();
        let base = unsafe { VirtualAllocEx(h.raw(), null(), total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) } as usize;
        if base == 0 {
            return Err(format!("cannot allocate memory in the game process (error {})", last_error()));
        }
        let mut remote = Remote { h: &h, base, keep: false };
        let mut params = ProbeParams::new(key);
        params.req_ptr = (base + req_off) as u64;
        params.req_len = sealed.len() as u64;
        let params_bytes = unsafe { std::slice::from_raw_parts(&params as *const ProbeParams as *const u8, ProbeParams::SIZE) };
        write_remote(&h, base, params_bytes)?;
        let path_bytes: Vec<u8> = path_w.iter().flat_map(|c| c.to_le_bytes()).collect();
        write_remote(&h, base + path_off, &path_bytes)?;
        write_remote(&h, base + req_off, &sealed)?;

        run_remote(&h, load, base + path_off, 20_000).map_err(|e| format!("loading the probe failed: {e}"))?;
        let module = find_module(&h, |n| n.eq_ignore_ascii_case(&file.name)).ok_or("the probe library did not load")?;
        out.injected = true;

        let result = run_remote(&h, module + entry_rva as usize, base, spec.timeout_ms.max(1000));
        if let Err(e) = &result {
            if e == "timeout" {
                // The probe may still be running: leave its memory and module alone.
                remote.keep = true;
                std::mem::forget(file);
                return Err("the probe did not finish in time".into());
            }
        }
        let report = read_report(&h, base, &key);
        let _ = run_remote(&h, free, module, 15_000);
        drop(remote);
        drop(file);
        out.report = Some(report?);
        Ok(())
    }

    fn read_report(h: &Handle, base: usize, key: &[u8; 32]) -> Result<JvmProbeReport, String> {
        let raw = process::read_exact(h.raw(), base, ProbeParams::SIZE).ok_or("cannot read the probe status")?;
        let p: ProbeParams = unsafe { std::ptr::read_unaligned(raw.as_ptr() as *const ProbeParams) };
        if p.status != probe::STATUS_DONE || p.out_ptr == 0 || p.out_len == 0 || p.out_len > MAX_REPORT {
            return Err(format!("the probe failed (status {})", p.status));
        }
        let sealed = process::read_exact(h.raw(), p.out_ptr as usize, p.out_len as usize);
        unsafe { VirtualFreeEx(h.raw(), p.out_ptr as *mut c_void, 0, MEM_RELEASE) };
        let sealed = sealed.ok_or("cannot read the probe report")?;
        let plain = probe::open(key, &sealed).map_err(|e| format!("probe report: {e}"))?;
        serde_json::from_slice(&plain).map_err(|e| format!("probe report: {e}"))
    }
}

/// Injects the probe into real JVMs (every JDK the machine has: the GitHub
/// Windows runners provide several) and checks the report. Needs the probe
/// DLL embedded (build `quirk-jvmprobe` first) and a JDK; CI runs it with
/// `cargo test --release -p quirk-agent jvm -- --ignored`.
#[cfg(all(test, windows))]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use quirk_proto::msg::ByteSig;
    use quirk_proto::probe::ProbeRequest;

    use super::*;

    fn jdks() -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = Vec::new();
        for var in ["JAVA_HOME_8_X64", "JAVA_HOME_11_X64", "JAVA_HOME_17_X64", "JAVA_HOME_21_X64", "JAVA_HOME_25_X64", "JAVA_HOME"] {
            if let Some(h) = std::env::var_os(var).map(PathBuf::from) {
                if h.join("bin").join("javac.exe").exists() && !out.contains(&h) {
                    out.push(h);
                }
            }
        }
        out
    }

    fn run(cmd: &mut Command) {
        assert!(cmd.status().expect("spawn").success(), "{cmd:?} failed");
    }

    fn probe_one(home: &Path) {
        let bin = |n: &str| home.join("bin").join(format!("{n}.exe"));
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../jvmprobe/tests/java");
        let tmp = std::env::temp_dir().join(format!("quirk-inject-{}-{}", std::process::id(), home.file_name().unwrap().to_string_lossy()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        for dir in ["cheat", "legit", "agent", "main", "redef"] {
            std::fs::create_dir_all(tmp.join(dir)).unwrap(); // javac 8 does not create -d
            let files: Vec<PathBuf> =
                std::fs::read_dir(src.join(dir)).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|x| x == "java")).collect();
            run(Command::new(bin("javac")).arg("-d").arg(tmp.join(dir)).args(files));
        }
        run(Command::new(bin("jar")).arg("cf").arg(tmp.join("legit.jar")).arg("-C").arg(tmp.join("legit")).arg("."));
        run(Command::new(bin("jar")).arg("cfm").arg(tmp.join("agent.jar")).arg(src.join("agent/MANIFEST.MF")).arg("-C").arg(tmp.join("agent")).arg("."));
        std::fs::copy(tmp.join("legit.jar"), tmp.join("gone.jar")).unwrap();
        let mut child = Command::new(bin("java"))
            .arg(format!("-javaagent:{}", tmp.join("agent.jar").display()))
            .arg("-cp")
            .arg(tmp.join("main"))
            .arg("quirktest.ProbeTarget")
            .arg(tmp.join("cheat"))
            .arg(tmp.join("legit.jar"))
            .arg(tmp.join("redef"))
            .arg(tmp.join("gone.jar"))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        assert_eq!(lines.next().unwrap().unwrap().trim(), "READY");

        let spec = JvmProbeSpec {
            pids: vec![child.id()],
            request: ProbeRequest {
                signatures: vec![
                    ByteSig { id: 1, pattern: b"net/ccbluex/liquidbounce".to_vec() },
                    ByteSig { id: 2, pattern: b"LiquidBounce b".to_vec() },
                ],
                jdk_prefixes: ["java.", "javax.", "jdk.", "sun.", "com.sun."].iter().map(|s| s.to_string()).collect(),
                generated_markers: ["$$Lambda", "LambdaForm$", "java.lang.invoke."].iter().map(|s| s.to_string()).collect(),
                game_prefixes: vec!["quirktest.game.".to_string()],
                ..serde_json::from_str("{}").unwrap()
            },
            timeout_ms: 60_000,
        };
        let res = collect(&spec, &TaskCtx::new()).expect("collect");
        let _ = child.kill();
        let _ = child.wait();
        let p = &res.processes[0];
        assert!(res.available && p.injected, "{:?}", p.error);
        assert!(p.error.is_none(), "{:?}", p.error);
        let r = p.report.as_ref().expect("report");
        assert!(r.ok, "{:?}", r.error);
        let cheat = r.packages.iter().find(|p| p.name == "net.ccbluex.liquidbounce.features.module.modules.combat").expect("cheat package");
        assert_eq!(cheat.source, None);
        assert_eq!(r.loaders[cheat.loader as usize].class_name, "quirktest.ProbeTarget$InjectLoader");
        assert!(r.hits.iter().any(|h| h.signature == 2 && h.class.ends_with("KillAura")));
        assert!(r.agents.transformers.iter().any(|t| t.class == "quirktest.agent.TestAgent$TestTransformer"));
        let th = r.threads.iter().find(|t| t.name == "cheat-thread").expect("cheat thread");
        assert!(th.frames.iter().any(|f| f.ends_with("KillAura.run")), "{:?}", th.frames);
        // jvm.dll's JNI / JVMTI tables and entry points: no false hooks on any Java version
        assert!(r.interfaces.checked && r.interfaces.jvm_module.eq_ignore_ascii_case("jvm.dll"), "{:?}", r.interfaces);
        assert!(r.interfaces.hooks.is_empty(), "{:?}", r.interfaces.hooks);
        assert!(r.hook_refs.iter().any(|h| h.class == "quirktest.game.Hooked" && h.target.ends_with("combat.KillAura")), "{:?}", r.hook_refs);
        assert!(r.obsolete_frames.iter().any(|f| f.method == "quirktest.Looper.spin"), "{:?}", r.obsolete_frames);
        assert!(r.missing_sources.iter().any(|&i| r.sources[i as usize].ends_with("gone.jar")), "{:?}", r.sources);
        assert!(r.hidden_classes.iter().all(|c| !c.name.contains("$$Lambda")), "{:?}", r.hidden_classes);
        let version = r.properties.iter().find(|(k, _)| k == "java.version").map(|(_, v)| v.clone()).unwrap_or_default();
        eprintln!("{}: Java {version}, {} classes, {} ms, timings {:?}", home.display(), r.classes_total, p.elapsed_ms, r.timings);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    #[ignore = "needs a JDK and the embedded probe DLL"]
    fn probe_injects_into_real_jvms() {
        assert!(!PROBE_DLL.is_empty(), "the probe DLL is not embedded: build quirk-jvmprobe first");
        let homes = jdks();
        assert!(!homes.is_empty(), "no JDK found");
        for home in homes {
            probe_one(&home);
        }
    }
}
