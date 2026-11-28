//! Virtual machine / sandbox evidence for the `vm_check` task: CPUID and
//! timing, SMBIOS and ACPI tables, present devices, drivers and services,
//! guest tools processes, network adapters, selected registry keys and a few
//! host facts. Raw facts only; the server decides (see docs/vm-detection.md).
//!
//! Every collector is bounded (caps on devices, services, tables and samples)
//! and failures are reported in `errors` instead of failing the task.

mod cpu;
mod firmware;
#[cfg(windows)]
mod windows;

use quirk_proto::vm::{VmCheckResult, VmCheckSpec};

use crate::progress::TaskCtx;

pub const DEFAULT_MAX_DEVICES: usize = 3000;
pub const DEFAULT_MAX_SERVICES: usize = 4000;
pub const DEFAULT_MAX_PROCESSES: usize = 2000;
const MAX_REGISTRY_SPECS: usize = 8;
const MAX_ACPI_TABLES: usize = 64;
const MAX_ACPI_TABLE_BYTES: usize = 4 << 20;

fn cap(v: u32, default: usize) -> usize {
    if v == 0 {
        default
    } else {
        (v as usize).min(default * 4)
    }
}

pub fn collect(spec: &VmCheckSpec, ctx: &TaskCtx) -> Result<VmCheckResult, String> {
    let mut res = VmCheckResult::default();
    ctx.set(5, "reading CPU information");
    res.cpu = cpu::collect();
    ctx.set(10, "measuring CPU timing");
    res.timing = imp::pinned(|| cpu::measure(spec.timing_samples));
    if ctx.cancelled() {
        return Ok(res);
    }
    imp::collect(spec, ctx, &mut res);
    Ok(res)
}

/// Runs the server-requested registry reads with a private progress context
/// (the nested collector reports its own percentages).
#[cfg_attr(not(windows), allow(dead_code))]
fn registry(spec: &VmCheckSpec, ctx: &TaskCtx, res: &mut VmCheckResult) {
    for r in spec.registry.iter().take(MAX_REGISTRY_SPECS) {
        if ctx.cancelled() {
            break;
        }
        match crate::tasks::registry::collect(r, &TaskCtx::new()) {
            Ok(v) => res.registry.push(v),
            Err(e) => res.errors.push(format!("registry: {e}")),
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::*;

    pub use super::windows::pinned;

    pub fn collect(spec: &VmCheckSpec, ctx: &TaskCtx, res: &mut VmCheckResult) {
        use super::windows as w;
        ctx.set(20, "reading firmware tables");
        match w::smbios() {
            Ok(s) => res.smbios = s,
            Err(e) => res.errors.push(format!("smbios: {e}")),
        }
        res.acpi = w::acpi_tables(&spec.acpi_markers, &mut res.errors);
        ctx.set(35, "listing devices");
        match w::devices(cap(spec.max_devices, DEFAULT_MAX_DEVICES)) {
            Ok((d, truncated)) => {
                res.devices = d;
                res.devices_truncated = truncated;
            }
            Err(e) => res.errors.push(format!("devices: {e}")),
        }
        if ctx.cancelled() {
            return;
        }
        ctx.set(60, "listing drivers and services");
        match w::services(cap(spec.max_services, DEFAULT_MAX_SERVICES)) {
            Ok(s) => res.services = s,
            Err(e) => res.errors.push(format!("services: {e}")),
        }
        ctx.set(70, "listing processes");
        res.processes = w::process_names(cap(spec.max_processes, DEFAULT_MAX_PROCESSES));
        ctx.set(75, "reading network adapters");
        match w::adapters() {
            Ok(a) => res.adapters = a,
            Err(e) => res.errors.push(format!("adapters: {e}")),
        }
        ctx.set(85, "reading registry");
        registry(spec, ctx, res);
        res.host = w::host_facts();
    }
}

/// Development / test implementation (Linux): CPUID, timing, DMI and ACPI
/// tables from `/sys/firmware`, PCI ids from sysfs, process names.
#[cfg(not(windows))]
mod imp {
    use super::*;
    use quirk_proto::vm::{HostFacts, PnpDevice};

    pub fn pinned<T>(f: impl FnOnce() -> T) -> T {
        f()
    }

    fn read_hex(path: std::path::PathBuf) -> Option<u16> {
        let s = std::fs::read_to_string(path).ok()?;
        u16::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok()
    }

    pub fn collect(spec: &VmCheckSpec, ctx: &TaskCtx, res: &mut VmCheckResult) {
        ctx.set(20, "reading firmware tables");
        if let Ok(data) = std::fs::read("/sys/firmware/dmi/tables/DMI") {
            let ep = std::fs::read("/sys/firmware/dmi/tables/smbios_entry_point").unwrap_or_default();
            let (major, minor) = if ep.starts_with(b"_SM3_") {
                (ep.get(7).copied().unwrap_or(0), ep.get(8).copied().unwrap_or(0))
            } else {
                (ep.get(6).copied().unwrap_or(0), ep.get(7).copied().unwrap_or(0))
            };
            res.smbios = firmware::parse_smbios(&data, major, minor);
        }
        let matcher = firmware::marker_matcher(&spec.acpi_markers);
        if let Ok(rd) = std::fs::read_dir("/sys/firmware/acpi/tables") {
            for e in rd.flatten().take(MAX_ACPI_TABLES) {
                if e.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    if let Ok(buf) = std::fs::read(e.path()) {
                        let buf = &buf[..buf.len().min(MAX_ACPI_TABLE_BYTES)];
                        res.acpi.extend(firmware::parse_acpi(buf, matcher.as_ref(), &spec.acpi_markers));
                    }
                }
            }
        }
        ctx.set(35, "listing devices");
        if let Ok(rd) = std::fs::read_dir("/sys/bus/pci/devices") {
            for e in rd.flatten().take(cap(spec.max_devices, DEFAULT_MAX_DEVICES)) {
                let (Some(v), Some(d)) = (read_hex(e.path().join("vendor")), read_hex(e.path().join("device"))) else { continue };
                let id = format!("PCI\\VEN_{v:04X}&DEV_{d:04X}");
                res.devices.push(PnpDevice {
                    instance_id: format!("{id}\\{}", e.file_name().to_string_lossy()),
                    hardware_ids: vec![id],
                    ..Default::default()
                });
            }
        }
        ctx.set(70, "listing processes");
        let mut names = std::collections::BTreeSet::new();
        if let Ok(rd) = std::fs::read_dir("/proc") {
            for e in rd.flatten() {
                if names.len() >= cap(spec.max_processes, DEFAULT_MAX_PROCESSES) {
                    break;
                }
                if let Ok(c) = std::fs::read_to_string(e.path().join("comm")) {
                    names.insert(c.trim().to_lowercase());
                }
            }
        }
        res.processes = names.into_iter().filter(|n| !n.is_empty()).collect();
        let ram_kb = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|s| s.lines().find(|l| l.starts_with("MemTotal:")).and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok()))
            .unwrap_or(0);
        let (computer_name, username, _, _) = crate::tasks::system::identity();
        res.host = HostFacts {
            native_arch: std::env::consts::ARCH.into(),
            logical_cpus: std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(0),
            ram_mb: ram_kb / 1024,
            username,
            user_profile: std::env::var("HOME").unwrap_or_default(),
            computer_name,
            ..Default::default()
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quirk_proto::msg::{self, TaskResult, TaskSpec};

    #[test]
    fn collect_roundtrips_through_the_protocol() {
        let spec: TaskSpec = serde_json::from_str(r#"{"kind":"vm_check","timing_samples":32,"acpi_markers":["QEMU0002"]}"#).unwrap();
        let TaskSpec::VmCheck(spec) = spec else { panic!("wrong variant") };
        let res = collect(&spec, &TaskCtx::new()).unwrap();
        assert_eq!(res.cpu.supported, cfg!(target_arch = "x86_64"));
        if cfg!(target_arch = "x86_64") {
            assert_eq!(res.timing.as_ref().map(|t| t.samples), Some(32));
        }
        assert!(res.host.logical_cpus > 0);
        if std::env::var_os("QUIRK_VM_DUMP").is_some() {
            eprintln!("{}", serde_json::to_string_pretty(&res).unwrap());
        }
        let bytes = msg::encode(&TaskResult::VmCheck(res));
        let back: TaskResult = msg::decode(&bytes, msg::MAX_MESSAGE_BYTES).unwrap();
        assert!(matches!(back, TaskResult::VmCheck(_)));
        // Additive protocol: a bare result and a bare spec still parse.
        assert!(matches!(serde_json::from_str::<TaskResult>(r#"{"kind":"vm_check"}"#).unwrap(), TaskResult::VmCheck(_)));
        assert!(matches!(serde_json::from_str::<TaskSpec>(r#"{"kind":"vm_check"}"#).unwrap(), TaskSpec::VmCheck(_)));
    }
}
