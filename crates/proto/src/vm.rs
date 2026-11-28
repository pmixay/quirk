//! Raw evidence for the `vm_check` task (virtual machine / sandbox detection).
//!
//! The agent only reports facts (CPUID registers, firmware strings, present
//! devices, running drivers, ...). Whether they mean "virtual machine" is
//! decided on the server (`server/quirk_server/analysis/vm.py`), so the rules
//! can be tuned without rebuilding the agent. Every field defaults, so both
//! sides stay compatible when fields are added.

use serde::{Deserialize, Serialize};

use crate::msg::{RegistryReadResult, RegistryReadSpec};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VmCheckSpec {
    /// Registry reads (BIOS strings, guest tools, host software). Each entry
    /// is run like a `registry_read` task.
    pub registry: Vec<RegistryReadSpec>,
    /// CPUID / RDTSC timing samples (0 = skip the timing measurement).
    pub timing_samples: u32,
    /// Byte strings searched inside every ACPI table (AML device names and
    /// vendor text that survive patched OEM ids).
    pub acpi_markers: Vec<String>,
    /// Caps (0 = agent default).
    pub max_devices: u32,
    pub max_services: u32,
    pub max_processes: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VmCheckResult {
    pub cpu: CpuidInfo,
    pub timing: Option<TimingInfo>,
    pub smbios: SmbiosInfo,
    pub acpi: Vec<AcpiTable>,
    /// Present PnP devices (all classes).
    pub devices: Vec<PnpDevice>,
    pub devices_truncated: bool,
    /// Every installed driver and service with its current state.
    pub services: Vec<ServiceEntry>,
    /// Unique lower-case image names of running processes.
    pub processes: Vec<String>,
    pub adapters: Vec<NetAdapter>,
    pub registry: Vec<RegistryReadResult>,
    pub host: HostFacts,
    /// Collectors that failed (`devices: SetupDiGetClassDevs failed (5)`).
    pub errors: Vec<String>,
}

/// Raw CPUID data. Hypervisor leaves are reported as raw registers; the
/// server decodes vendor signatures and Hyper-V privilege bits.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CpuidInfo {
    pub supported: bool,
    /// Leaf 0 vendor (`GenuineIntel`, `AuthenticAMD`, ...).
    pub vendor: String,
    /// Leaves 0x80000002..4 brand string.
    pub brand: String,
    pub max_basic_leaf: u32,
    /// Leaf 1 ECX bit 31.
    pub hypervisor_bit: bool,
    /// Leaf 1 and the hypervisor ranges `0x40000000 + n * 0x100`.
    pub leaves: Vec<CpuidLeaf>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CpuidLeaf {
    pub leaf: u32,
    pub subleaf: u32,
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

/// TSC ticks measured around a few instruction sequences. CPUID always
/// exits to the hypervisor under VT-x / AMD-V, so its cost relative to a
/// fixed amount of ordinary work reveals a hypervisor even when CPUID is
/// patched to hide it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TimingInfo {
    pub samples: u32,
    /// Two back-to-back RDTSC reads.
    pub rdtsc: TimingStat,
    /// RDTSC; CPUID(0); RDTSC.
    pub cpuid: TimingStat,
    /// RDTSC; `baseline_ops` dependent multiply-adds; RDTSC.
    pub baseline: TimingStat,
    pub baseline_ops: u32,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TimingStat {
    pub min: u64,
    pub median: u64,
    pub p90: u64,
}

/// Decoded SMBIOS (DMI) table.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SmbiosInfo {
    pub available: bool,
    /// `3.4`
    pub version: String,
    pub table_len: u32,
    pub bios_vendor: String,
    pub bios_version: String,
    pub bios_date: String,
    pub system_manufacturer: String,
    pub system_product: String,
    pub system_version: String,
    pub system_serial: String,
    pub system_uuid: String,
    pub system_sku: String,
    pub system_family: String,
    pub board_manufacturer: String,
    pub board_product: String,
    pub board_version: String,
    pub board_serial: String,
    pub chassis_manufacturer: String,
    pub chassis_type: u8,
    pub processor_manufacturer: String,
    pub processor_version: String,
    pub processor_socket: String,
    /// Populated memory devices (type 17): `manufacturer | part number`.
    pub memory_devices: Vec<String>,
    /// OEM strings (type 11).
    pub oem_strings: Vec<String>,
    /// `(structure type, count)`.
    pub type_counts: Vec<(u8, u32)>,
    /// Every distinct string of every structure (capped).
    pub strings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AcpiTable {
    pub signature: String,
    pub oem_id: String,
    pub oem_table_id: String,
    pub creator_id: String,
    pub length: u32,
    /// `acpi_markers` found anywhere in the table.
    pub markers: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PnpDevice {
    /// `PCI\VEN_80EE&DEV_CAFE&SUBSYS_00000000&REV_00\3&267A616A&0&20`
    pub instance_id: String,
    pub description: String,
    pub friendly_name: String,
    pub class: String,
    /// Bound driver service.
    pub service: String,
    pub manufacturer: String,
    pub hardware_ids: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceEntry {
    pub name: String,
    pub display_name: String,
    /// Kernel / file system driver (otherwise a Win32 service).
    pub driver: bool,
    /// `running`, `stopped`, ...
    pub state: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetAdapter {
    /// `{GUID}`
    pub guid: String,
    pub description: String,
    /// `08-00-27-AB-CD-EF`
    pub mac: String,
    pub if_type: u32,
    /// Has an IPv4 default gateway (carries the default route).
    pub has_gateway: bool,
    /// PnP instance of the adapter (`PCI\...`, `ROOT\...`, `VMBUS\...`).
    pub pnp_instance_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HostFacts {
    /// Native OS architecture: `x64`, `arm64`, `x86` (empty when unknown).
    pub native_arch: String,
    /// `uefi`, `bios` or empty.
    pub firmware_type: String,
    pub logical_cpus: u32,
    pub ram_mb: u64,
    /// Size of the system drive.
    pub system_disk_bytes: u64,
    pub username: String,
    pub user_profile: String,
    pub computer_name: String,
    /// `GetSystemMetrics(SM_REMOTESESSION)`.
    pub remote_session: bool,
    /// `SESSIONNAME` (`Console`, `RDP-Tcp#0`).
    pub session_name: String,
}
