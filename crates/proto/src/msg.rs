//! Messages exchanged between agent and server.
//!
//! The agent is a collector: the server sends [`Task`]s (with the signature
//! lists and limits needed for that task) and the agent answers with raw
//! [`TaskResult`]s. All detection logic and verdicts live on the server.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{Read, Write};

pub use crate::vm::{VmCheckResult, VmCheckSpec};

/// Hard cap on decompressed message size accepted by either side.
pub const MAX_MESSAGE_BYTES: u64 = 96 * 1024 * 1024;

/// Serializes a message to compressed JSON.
pub fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    let json = serde_json::to_vec(value).expect("protocol types serialize");
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(6));
    enc.write_all(&json).expect("in-memory write");
    enc.finish().expect("in-memory write")
}

/// Decompresses and parses a message, refusing anything larger than `limit`.
pub fn decode<T: DeserializeOwned>(data: &[u8], limit: u64) -> Result<T, String> {
    let mut out = Vec::new();
    flate2::read::DeflateDecoder::new(data)
        .take(limit + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("decompress: {e}"))?;
    if out.len() as u64 > limit {
        return Err("message too large".into());
    }
    serde_json::from_slice(&out).map_err(|e| format!("parse: {e}"))
}

// ---------------------------------------------------------------------------
// Handshake
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientHello {
    pub protocol: u32,
    pub agent_version: String,
    pub pin: String,
    /// Per-download token from the embedded slot (base64). `None` when the
    /// agent binary was not downloaded through the server.
    pub download_token: Option<String>,
    /// SHA-256 (hex) and size of the agent's own executable file on disk.
    pub exe_sha256: String,
    pub exe_size: u64,
    pub exe_name: String,
    pub pid: u32,
    pub client_time_unix: i64,
    pub hostname: String,
    pub username: String,
    pub machine_guid: String,
    pub elevated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ServerHello {
    Accepted {
        /// Hex-encoded 16 byte session id.
        session_id: String,
        heartbeat_secs: u32,
        server_time_unix: i64,
        /// Proof that the agent still runs the unmodified binary it was served.
        challenge: Option<BinaryChallenge>,
    },
    Rejected {
        reason: String,
    },
}

/// The agent must hash the given byte ranges of its own executable together
/// with the nonce: `sha256(nonce || exe[off0..off0+len0] || ...)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryChallenge {
    #[serde(with = "crate::b64::bytes")]
    pub nonce: Vec<u8>,
    pub ranges: Vec<(u64, u32)>,
}

// ---------------------------------------------------------------------------
// Session messages
// ---------------------------------------------------------------------------

// Messages are short-lived and moved once; boxing the large variants would
// only add allocations.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMsg {
    /// Answer to [`BinaryChallenge`]; also requests the first task.
    Challenge { digest_hex: String, file_size: u64 },
    /// Requests the next task without delivering a result.
    Next,
    /// Liveness + progress for the task currently running. `fraction` is the
    /// same progress with more precision (0..1, from the collector's work
    /// units); older agents omit it.
    Progress {
        task_id: u32,
        percent: u8,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fraction: Option<f32>,
    },
    Result { task_id: u32, elapsed_ms: u64, result: TaskResult },
    TaskFailed { task_id: u32, elapsed_ms: u64, error: String },
    /// Free-form diagnostic from the agent.
    Log { level: String, message: String },
    /// The agent is shutting down before finishing (Ctrl+C, fatal error).
    Abort { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
// One message per round trip: the size of the largest variant does not matter.
#[allow(clippy::large_enum_variant)]
pub enum ServerMsg {
    Task(Task),
    Ack,
    Done {
        message: String,
        #[serde(default)]
        notices: Vec<Notice>,
    },
    Abort { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Task {
    pub id: u32,
    /// Short label shown to the player while the task runs.
    pub label: String,
    /// Position of this task in the scan plan (1-based) and the plan size,
    /// so the agent can show overall progress. 0 = unknown.
    #[serde(default)]
    pub step: u32,
    #[serde(default)]
    pub total: u32,
    /// Expected duration in seconds of every plan step (index = step - 1),
    /// used by the agent's ETA. Empty when the server does not send them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub weights: Vec<f32>,
    pub spec: TaskSpec,
    /// Notices the scanner shows to the player (e.g. no game running).
    #[serde(default)]
    pub notices: Vec<Notice>,
}

/// A short warning the server wants the player to see, e.g.
/// `{"code": "no_game", "text": "No game instance detected"}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ByteSig {
    pub id: u32,
    #[serde(with = "crate::b64::bytes")]
    pub pattern: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRoot {
    /// Path, may contain `%ENV%` variables and a single `*` path segment
    /// (e.g. `%SystemDrive%\Users\*\Downloads`).
    pub path: String,
    pub max_depth: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TaskSpec {
    SystemInfo,
    Processes(ProcessesSpec),
    MemoryScan(MemoryScanSpec),
    ModScan(ModScanSpec),
    DllScan(DllScanSpec),
    Bam,
    FileCheck(FileCheckSpec),
    Services(ServicesSpec),
    EventLogs(EventLogSpec),
    Prefetch(PrefetchSpec),
    RecycleBin(RecycleBinSpec),
    UserAssist,
    UsnJournal(UsnJournalSpec),
    RegistryRead(RegistryReadSpec),
    ReadFiles(ReadFilesSpec),
    StatPaths(StatPathsSpec),
    JvmProbe(JvmProbeSpec),
    UploadFiles(UploadFilesSpec),
    VmCheck(VmCheckSpec),
}

impl TaskSpec {
    pub fn kind(&self) -> TaskKind {
        match self {
            TaskSpec::SystemInfo => TaskKind::SystemInfo,
            TaskSpec::Processes(_) => TaskKind::Processes,
            TaskSpec::MemoryScan(_) => TaskKind::MemoryScan,
            TaskSpec::ModScan(_) => TaskKind::ModScan,
            TaskSpec::DllScan(_) => TaskKind::DllScan,
            TaskSpec::Bam => TaskKind::Bam,
            TaskSpec::FileCheck(_) => TaskKind::FileCheck,
            TaskSpec::Services(_) => TaskKind::Services,
            TaskSpec::EventLogs(_) => TaskKind::EventLogs,
            TaskSpec::Prefetch(_) => TaskKind::Prefetch,
            TaskSpec::RecycleBin(_) => TaskKind::RecycleBin,
            TaskSpec::UserAssist => TaskKind::UserAssist,
            TaskSpec::UsnJournal(_) => TaskKind::UsnJournal,
            TaskSpec::RegistryRead(_) => TaskKind::RegistryRead,
            TaskSpec::ReadFiles(_) => TaskKind::ReadFiles,
            TaskSpec::StatPaths(_) => TaskKind::StatPaths,
            TaskSpec::JvmProbe(_) => TaskKind::JvmProbe,
            TaskSpec::UploadFiles(_) => TaskKind::UploadFiles,
            TaskSpec::VmCheck(_) => TaskKind::VmCheck,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskKind {
    SystemInfo,
    Processes,
    MemoryScan,
    ModScan,
    DllScan,
    Bam,
    FileCheck,
    Services,
    EventLogs,
    Prefetch,
    RecycleBin,
    UserAssist,
    UsnJournal,
    RegistryRead,
    ReadFiles,
    StatPaths,
    JvmProbe,
    UploadFiles,
    VmCheck,
}

impl TaskKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TaskKind::SystemInfo => "system_info",
            TaskKind::Processes => "processes",
            TaskKind::MemoryScan => "memory_scan",
            TaskKind::ModScan => "mod_scan",
            TaskKind::DllScan => "dll_scan",
            TaskKind::Bam => "bam",
            TaskKind::FileCheck => "file_check",
            TaskKind::Services => "services",
            TaskKind::EventLogs => "event_logs",
            TaskKind::Prefetch => "prefetch",
            TaskKind::RecycleBin => "recycle_bin",
            TaskKind::UserAssist => "user_assist",
            TaskKind::UsnJournal => "usn_journal",
            TaskKind::RegistryRead => "registry_read",
            TaskKind::ReadFiles => "read_files",
            TaskKind::StatPaths => "stat_paths",
            TaskKind::JvmProbe => "jvm_probe",
            TaskKind::UploadFiles => "upload_files",
            TaskKind::VmCheck => "vm_check",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "system_info" => TaskKind::SystemInfo,
            "processes" => TaskKind::Processes,
            "memory_scan" => TaskKind::MemoryScan,
            "mod_scan" => TaskKind::ModScan,
            "dll_scan" => TaskKind::DllScan,
            "bam" => TaskKind::Bam,
            "file_check" => TaskKind::FileCheck,
            "services" => TaskKind::Services,
            "event_logs" => TaskKind::EventLogs,
            "prefetch" => TaskKind::Prefetch,
            "recycle_bin" => TaskKind::RecycleBin,
            "user_assist" => TaskKind::UserAssist,
            "usn_journal" => TaskKind::UsnJournal,
            "registry_read" => TaskKind::RegistryRead,
            "read_files" => TaskKind::ReadFiles,
            "stat_paths" => TaskKind::StatPaths,
            "jvm_probe" => TaskKind::JvmProbe,
            "upload_files" => TaskKind::UploadFiles,
            "vm_check" => TaskKind::VmCheck,
            _ => return None,
        })
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TaskResult {
    SystemInfo(SystemInfo),
    Processes(ProcessList),
    MemoryScan(MemoryScanResult),
    ModScan(ModScanResult),
    DllScan(DllScanResult),
    Bam(BamResult),
    FileCheck(FileCheckResult),
    Services(ServicesResult),
    EventLogs(EventLogResult),
    Prefetch(PrefetchResult),
    RecycleBin(RecycleBinResult),
    UserAssist(UserAssistResult),
    UsnJournal(UsnJournalResult),
    RegistryRead(RegistryReadResult),
    ReadFiles(ReadFilesResult),
    StatPaths(StatPathsResult),
    JvmProbe(JvmProbeResult),
    UploadFiles(UploadFilesResult),
    VmCheck(VmCheckResult),
}

impl TaskResult {
    pub fn kind(&self) -> TaskKind {
        match self {
            TaskResult::SystemInfo(_) => TaskKind::SystemInfo,
            TaskResult::Processes(_) => TaskKind::Processes,
            TaskResult::MemoryScan(_) => TaskKind::MemoryScan,
            TaskResult::ModScan(_) => TaskKind::ModScan,
            TaskResult::DllScan(_) => TaskKind::DllScan,
            TaskResult::Bam(_) => TaskKind::Bam,
            TaskResult::FileCheck(_) => TaskKind::FileCheck,
            TaskResult::Services(_) => TaskKind::Services,
            TaskResult::EventLogs(_) => TaskKind::EventLogs,
            TaskResult::Prefetch(_) => TaskKind::Prefetch,
            TaskResult::RecycleBin(_) => TaskKind::RecycleBin,
            TaskResult::UserAssist(_) => TaskKind::UserAssist,
            TaskResult::UsnJournal(_) => TaskKind::UsnJournal,
            TaskResult::RegistryRead(_) => TaskKind::RegistryRead,
            TaskResult::ReadFiles(_) => TaskKind::ReadFiles,
            TaskResult::StatPaths(_) => TaskKind::StatPaths,
            TaskResult::JvmProbe(_) => TaskKind::JvmProbe,
            TaskResult::UploadFiles(_) => TaskKind::UploadFiles,
            TaskResult::VmCheck(_) => TaskKind::VmCheck,
        }
    }
}

// ---------------------------------------------------------------------------
// System info
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemInfo {
    pub os_product: String,
    pub os_display_version: String,
    pub os_build: String,
    pub hostname: String,
    pub username: String,
    pub elevated: bool,
    pub se_debug: bool,
    pub machine_guid: String,
    pub cpu: String,
    pub cpu_cores: u32,
    pub ram_mb: u64,
    pub uptime_secs: u64,
    pub local_time_unix: i64,
    pub tz_offset_minutes: i32,
    pub debugger_present: bool,
    pub remote_debugger: bool,
    pub agent_path: String,
    pub agent_pid: u32,
    pub parent_pid: u32,
    pub parent_name: String,
    pub system_drive: String,
    pub user_profile: String,
    /// SID of the interactive user (owner of the console session's
    /// explorer.exe), which can differ from the elevated account.
    #[serde(default)]
    pub interactive_user_sid: Option<String>,
    #[serde(default)]
    pub boot_time_unix: Option<i64>,
    /// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\InstallDate`.
    #[serde(default)]
    pub install_date_unix: Option<i64>,
    #[serde(default)]
    pub volumes: Vec<VolumeInfo>,
    /// Names in the DNS Client service's cache (`dnsapi!DnsGetCacheDataTable`),
    /// at most 4096.
    #[serde(default)]
    pub dns_cache: Vec<DnsCacheEntry>,
    /// Why the DNS cache could not be read (`None` when it was).
    #[serde(default)]
    pub dns_cache_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsCacheEntry {
    pub name: String,
    /// DNS record type (1 = A, 5 = CNAME, 28 = AAAA, ...).
    pub rtype: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VolumeInfo {
    /// `C:`
    pub drive: String,
    /// `\Device\HarddiskVolume3`
    pub device: String,
    pub serial: u32,
    pub file_system: String,
    /// `fixed`, `removable`, `network`, ...
    pub drive_type: String,
}

// ---------------------------------------------------------------------------
// Processes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessesSpec {
    /// Lower-case image names for which command line and working directory
    /// are collected (e.g. `javaw.exe`).
    pub detail_names: Vec<String>,
    pub max_processes: u32,
    /// Collect the (truncated) command line of every process, not only of
    /// `detail_names`. Secrets such as `--accessToken <value>` are redacted
    /// by the agent.
    #[serde(default)]
    pub cmdline_all: bool,
    #[serde(default)]
    pub max_cmdline_chars: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessList {
    pub processes: Vec<ProcInfo>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub path: Option<String>,
    pub cmdline: Option<String>,
    pub cwd: Option<String>,
    pub start_time_unix: Option<i64>,
    pub threads: u32,
}

// ---------------------------------------------------------------------------
// Memory scan
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryScanSpec {
    pub pids: Vec<u32>,
    pub signatures: Vec<ByteSig>,
    /// Also search UTF-16LE / UTF-16BE encodings of each signature.
    pub utf16: bool,
    /// Also search the variant with the first ASCII letter's case flipped.
    pub flip_first_case: bool,
    /// Strings searched in small regions to flag injected code.
    pub api_markers: Vec<String>,
    pub api_region_max_bytes: u64,
    pub max_region_bytes: u64,
    pub max_bytes_per_process: u64,
    pub max_hits_per_signature: u32,
    pub context_hits_per_signature: u32,
    pub context_bytes: u32,
    pub chunk_bytes: u32,
    pub threads: u32,
    /// Processes the JVM probe already inspected from inside: their memory
    /// is not searched for signatures again (module, injection and window
    /// checks still run).
    #[serde(default)]
    pub skip_signature_pids: Vec<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MemoryScanResult {
    pub processes: Vec<ProcessMemory>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessMemory {
    pub pid: u32,
    pub name: String,
    pub image_path: String,
    pub opened: bool,
    pub error: Option<String>,
    pub modules: Vec<ModuleInfo>,
    pub regions_total: u32,
    pub regions_scanned: u32,
    pub bytes_scanned: u64,
    pub truncated: bool,
    pub hits: Vec<SigHit>,
    /// `MEM_IMAGE` mappings whose allocation base is not in the loader's
    /// module list.
    pub unlisted_images: Vec<RegionInfo>,
    /// Private executable regions starting with a PE header (manual map).
    pub private_pe: Vec<RegionInfo>,
    /// Small committed regions containing injection-related API names.
    pub api_regions: Vec<ApiRegion>,
    pub scan_ms: u64,
    /// Recently unloaded DLLs (ntdll unload event trace ring buffer).
    #[serde(default)]
    pub unloaded_modules: Vec<UnloadedModule>,
    /// Titles of the process's top-level windows.
    #[serde(default)]
    pub window_titles: Vec<String>,
    /// Threads of the process (Toolhelp snapshot).
    #[serde(default)]
    pub threads_total: u32,
    /// Threads whose start address could not be read.
    #[serde(default)]
    pub threads_unreadable: u32,
    /// Running threads whose start address is not inside a listed module
    /// (or is a `LoadLibrary` entry point), at most 64.
    #[serde(default)]
    pub foreign_threads: Vec<ForeignThread>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ForeignThread {
    pub tid: u32,
    /// `Win32StartAddress` of the thread.
    pub start: u64,
    /// `unbacked` (private or mapped memory), `unlisted_image` (image
    /// mapping missing from the module list), `load_library` (starts at a
    /// `LoadLibrary*` / `LdrLoadDll` entry point) or `freed` (the start
    /// address is no longer committed memory).
    pub kind: String,
    /// Memory region (VirtualQueryEx) holding the start address.
    pub region_base: u64,
    pub region_size: u64,
    pub alloc_base: u64,
    pub protect: u32,
    /// File mapped at the start address, if any (for `freed`: the unloaded
    /// DLL that covered it).
    pub module: Option<String>,
    /// Entry point name for `load_library` (`LoadLibraryW`, ...).
    pub symbol: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UnloadedModule {
    pub name: String,
    pub base: u64,
    pub size: u64,
    pub time_date_stamp: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModuleInfo {
    pub name: String,
    pub path: String,
    pub base: u64,
    pub size: u32,
    /// False when the file has no version resource (empty "Description").
    #[serde(default)]
    pub has_version_info: bool,
    /// JVMTI agent entry points the module exports (`Agent_OnAttach`,
    /// `Agent_OnLoad`, `Agent_OnUnload`), read from its export directory.
    #[serde(default)]
    pub agent_exports: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SigHit {
    pub sig_id: u32,
    /// `ascii`, `ascii_flip`, `utf16le`, `utf16be`, ...
    pub encoding: String,
    pub count: u32,
    pub addresses: Vec<u64>,
    /// Printable context around the first few hits.
    pub contexts: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegionInfo {
    pub base: u64,
    pub size: u64,
    pub protect: u32,
    pub mapped_path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApiRegion {
    pub base: u64,
    pub size: u64,
    pub protect: u32,
    pub markers: Vec<String>,
}

// ---------------------------------------------------------------------------
// Mod scan
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModScanSpec {
    pub roots: Vec<ScanRoot>,
    pub exclude_prefixes: Vec<String>,
    pub exclude_folder_names: Vec<String>,
    pub exclude_path_substrings: Vec<String>,
    pub min_size: u64,
    pub max_jars: u32,
    pub max_hash_bytes: u64,
    /// Lower-case substrings; zip entry names containing one are returned.
    pub entry_hints: Vec<String>,
    pub max_entry_samples: u32,
    pub nested_jar_min_size: u64,
    pub scan_archives: bool,
    /// Jar-in-jar analysis and zip-bomb budgets. Absent (older server): the
    /// agent's built-in defaults. Boxed to keep `TaskSpec` small.
    #[serde(default)]
    pub nested: Box<NestedScanSpec>,
}

/// Recursive analysis of archives inside jars. Every budget is per top-level
/// jar and covers all depths; reaching one stops descending (the agent
/// reports what it skipped), it never fails the scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NestedScanSpec {
    pub enabled: bool,
    /// Last-resort safety net (recursion is caught by content hash first).
    pub max_depth: u32,
    /// Decompressed bytes across all depths.
    pub max_total_bytes: u64,
    /// Decompressed bytes of one nested archive or metadata file.
    pub max_entry_bytes: u64,
    /// Central-directory entries across all depths / in one archive.
    pub max_total_entries: u64,
    pub max_archive_entries: u64,
    /// Nested archives inspected (or reported as duplicates).
    pub max_archives: u32,
    pub jar_time_ms: u64,
    /// Nested-analysis time across the whole scan.
    pub scan_time_ms: u64,
    /// Nested archives reported across the whole scan.
    pub scan_max_nodes: u32,
    /// Measured inflation counts as a bomb only at this size *and* ratio.
    pub ratio_min_bytes: u64,
    pub ratio_max: u32,
    /// Declared (not decompressed) sizes: one entry, and the archive total
    /// (ratio against the archive size).
    pub declared_entry_min: u64,
    pub declared_total_min: u64,
    pub declared_total_ratio: u32,
    /// Identical nested archives in one archive counted as a 42.zip-style fan-out.
    pub fanout_min: u32,
    /// Lower-case entry name suffixes opened as nested archives.
    pub extensions: Vec<String>,
}

impl Default for NestedScanSpec {
    /// Tuned against real mods (docs/nested-jars.md): the largest real values
    /// are depth 3, 122 nested jars, 101 MB decompressed in total, a 53.8 MB
    /// nested jar, 13.3k entries in one archive and 26k in one tree.
    fn default() -> Self {
        NestedScanSpec {
            enabled: true,
            max_depth: 16,
            max_total_bytes: 512 << 20,
            max_entry_bytes: 192 << 20,
            max_total_entries: 400_000,
            max_archive_entries: 200_000,
            max_archives: 2000,
            jar_time_ms: 30_000,
            scan_time_ms: 300_000,
            scan_max_nodes: 50_000,
            ratio_min_bytes: 64 << 20,
            ratio_max: 100,
            declared_entry_min: 512 << 20,
            declared_total_min: 2 << 30,
            declared_total_ratio: 50,
            fanout_min: 8,
            extensions: vec![".jar".into(), ".zip".into(), ".litemod".into()],
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModScanResult {
    pub scanned_dirs: Vec<String>,
    pub jars: Vec<JarInfo>,
    pub archives: Vec<ArchiveInfo>,
    pub archives_total: u32,
    pub truncated: bool,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JarInfo {
    pub path: String,
    pub name: String,
    pub size: u64,
    pub modified_unix: Option<i64>,
    pub created_unix: Option<i64>,
    /// Hex digests of the whole file (None when unreadable / over the cap).
    pub md5: Option<String>,
    pub sha1: Option<String>,
    pub sha512: Option<String>,
    pub zip_ok: bool,
    pub meta: JarMeta,
    pub entry_count: u32,
    pub class_count: u32,
    pub entry_samples: Vec<String>,
    pub nested_jars: Vec<NestedJar>,
    /// Archives inside this jar at any depth, parents before children.
    #[serde(default)]
    pub nested: Vec<NestedArchive>,
    /// Zip-bomb / structure evidence for this jar and its nested archives.
    #[serde(default)]
    pub zip_findings: Vec<ZipFinding>,
    /// Budget use of the nested analysis (None: not run).
    #[serde(default)]
    pub nested_stats: Option<NestedStats>,
}

/// One archive found inside a top-level jar (at any depth).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NestedArchive {
    /// Entry names from the top-level jar down to this archive, e.g.
    /// `["META-INF/jars/lib.jar", "META-INF/jars/inner.jar"]`.
    pub chain: Vec<String>,
    /// Decompressed size (bytes actually read).
    pub size: u64,
    pub compressed_size: u64,
    pub md5: Option<String>,
    pub sha1: Option<String>,
    pub sha512: Option<String>,
    pub zip_ok: bool,
    pub meta: JarMeta,
    pub entry_count: u32,
    pub class_count: u32,
    pub entry_samples: Vec<String>,
    pub nested_jars: Vec<NestedJar>,
    /// Same content as an archive reported earlier in this scan (by
    /// `sha512`): details and children are not repeated.
    pub duplicate: bool,
    /// Why the archive was not (fully) inspected.
    pub skipped: Option<String>,
}

/// Evidence about a zip structure (`chain` empty: the top-level jar itself).
/// Kinds: `overlapping_entries`, `recursive_archive`, `duplicate_fanout`,
/// `hidden_local_entries`, `header_mismatch`, `inflate_ratio`,
/// `declared_entry`, `declared_total`, `declared_impossible`,
/// `entry_count_mismatch`, `too_many_entries`, `deep_nesting`,
/// `duplicate_names`, `crc_mismatch`, and budget stops `budget_bytes`,
/// `budget_entries`, `budget_archives`, `budget_time`, `budget_nodes`,
/// `entry_too_large`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ZipFinding {
    pub kind: String,
    pub chain: Vec<String>,
    pub detail: String,
    pub count: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NestedStats {
    /// Nested archives inspected / reported as duplicates.
    pub archives: u32,
    pub duplicates: u32,
    pub bytes: u64,
    pub entries: u64,
    pub max_depth: u32,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JarMeta {
    pub name: Option<String>,
    pub version: Option<String>,
    pub mod_id: Option<String>,
    pub loader: Option<String>,
    pub authors: Vec<String>,
    pub description: Option<String>,
    pub main_class: Option<String>,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NestedJar {
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArchiveInfo {
    pub path: String,
    pub size: u64,
    pub jars_inside: Vec<NestedJar>,
    pub error: Option<String>,
}

// ---------------------------------------------------------------------------
// DLL scan
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DllScanSpec {
    pub roots: Vec<ScanRoot>,
    pub allow_names: Vec<String>,
    pub allow_prefixes: Vec<String>,
    pub allow_path_hints: Vec<String>,
    pub signatures: Vec<ByteSig>,
    pub read_limit: u32,
    pub max_files_walked: u32,
    pub max_reported: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DllScanResult {
    pub total_dlls: u32,
    pub allowlisted: u32,
    pub truncated: bool,
    pub reported: Vec<DllInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DllInfo {
    pub path: String,
    pub size: u64,
    pub mz: bool,
    pub sig_ids: Vec<u32>,
    pub modified_unix: Option<i64>,
}

// ---------------------------------------------------------------------------
// BAM
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BamResult {
    pub entries: Vec<BamEntry>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BamEntry {
    pub sid: String,
    pub path: String,
    /// Last execution time as a Windows FILETIME (0 if unknown).
    pub filetime: u64,
}

// ---------------------------------------------------------------------------
// File check (extension vs. magic bytes)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileCheckSpec {
    pub roots: Vec<ScanRoot>,
    /// Lower-case extensions (with dot) to inspect, with the header prefixes
    /// (hex) considered normal for each. Files whose first bytes match none
    /// of their extension's prefixes are reported. Headers are read in the
    /// order of this list (files over 64 MiB last within an extension), so
    /// under a time budget the extensions listed first are checked first.
    pub expected: Vec<(String, Vec<String>)>,
    /// Upper bound on files with an inspected extension (the walk stops there).
    pub max_files: u32,
    pub max_reported: u32,
    /// Folders not descended into (matched on the folder name, below a root).
    #[serde(default)]
    pub skip_dirs: Vec<SkipDir>,
    /// Hard time limit for the whole task in milliseconds (0 = none); the
    /// result then reports `stopped = "time_budget"`.
    #[serde(default)]
    pub time_budget_ms: u32,
    /// Parallel header reads (0 = agent default; fewer on a spinning disk).
    #[serde(default)]
    pub threads: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkipDir {
    /// Lower-case folder name, e.g. `node_modules`.
    pub name: String,
    /// Relative path that must exist inside the folder for the skip to apply
    /// (e.g. `HEAD` for `.git`, `../package.json` for `node_modules`), so an
    /// empty folder with a skipped name can't be used to hide files.
    #[serde(default)]
    pub marker: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileCheckResult {
    /// Files whose header was read (or could not be read).
    pub scanned: u32,
    /// The walk ended early or not every mismatch is listed.
    pub truncated: bool,
    pub mismatches: Vec<FileMagic>,
    /// Why the walk ended early: `time_budget`, `max_files` or `cancelled`.
    #[serde(default)]
    pub stopped: Option<String>,
    /// Files with an inspected extension found by the walk.
    #[serde(default)]
    pub candidates: u32,
    /// Regular files seen by the walk, any extension.
    #[serde(default)]
    pub files_seen: u64,
    /// Cloud placeholders (OneDrive Files On-Demand and similar) that were
    /// not opened, because reading them makes the sync client download them.
    #[serde(default)]
    pub cloud_skipped: u32,
    /// Folders not entered: skip list matches and cloud-only folders.
    #[serde(default)]
    pub dirs_skipped: u32,
    /// Files that could not be opened or read (included in `scanned`).
    #[serde(default)]
    pub unreadable: u32,
    /// Every mismatch found; only `max_reported` of them are listed.
    #[serde(default)]
    pub mismatches_total: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileMagic {
    pub path: String,
    pub ext: String,
    pub size: u64,
    pub magic_hex: String,
}

// ---------------------------------------------------------------------------
// Services
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServicesSpec {
    pub names: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServicesResult {
    pub services: Vec<ServiceState>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceState {
    pub name: String,
    pub exists: bool,
    /// `running`, `stopped`, `start_pending`, ...
    pub state: String,
    /// `auto`, `demand`, `disabled`, `boot`, `system`.
    pub start_type: String,
    pub pid: u32,
    /// Process start time of the hosting process, if running.
    pub process_start_unix: Option<i64>,
}

// ---------------------------------------------------------------------------
// Event logs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventLogSpec {
    pub queries: Vec<EventQuery>,
    pub max_per_query: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventQuery {
    /// Channel name, e.g. `Security`, `System`.
    pub channel: String,
    pub event_ids: Vec<u32>,
    /// Optional provider name filter.
    pub provider: Option<String>,
    /// Only events newer than this many hours.
    pub max_age_hours: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EventLogResult {
    pub events: Vec<EventRecord>,
    pub channels: Vec<ChannelInfo>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EventRecord {
    pub channel: String,
    pub provider: String,
    pub event_id: u32,
    pub time_unix: i64,
    /// `name=value` pairs from the event's EventData/UserData.
    pub data: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChannelInfo {
    pub channel: String,
    pub enabled: Option<bool>,
    pub record_count: Option<u64>,
    pub oldest_record_unix: Option<i64>,
}

// ---------------------------------------------------------------------------
// Prefetch
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrefetchSpec {
    pub max_files: u32,
    /// Parse file contents (run times, run count, referenced file names).
    pub parse: bool,
    /// Lower-case substrings; referenced file paths containing one are kept.
    pub reference_hints: Vec<String>,
    pub max_references: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrefetchResult {
    pub directory_exists: bool,
    pub enable_prefetcher: Option<u32>,
    pub files: Vec<PrefetchEntry>,
    pub truncated: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrefetchEntry {
    pub file_name: String,
    pub size: u64,
    pub created_unix: Option<i64>,
    pub modified_unix: Option<i64>,
    pub exe_name: Option<String>,
    pub run_count: Option<u32>,
    pub last_runs_unix: Vec<i64>,
    pub references: Vec<String>,
    pub parse_error: Option<String>,
}

// ---------------------------------------------------------------------------
// Recycle bin
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecycleBinSpec {
    pub max_entries: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecycleBinResult {
    pub entries: Vec<RecycledFile>,
    /// Modification time of each `$Recycle.Bin\<SID>` folder (last change).
    pub bins: Vec<(String, Option<i64>)>,
    pub truncated: bool,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecycledFile {
    pub sid: String,
    pub original_path: String,
    pub size: u64,
    pub deleted_unix: Option<i64>,
}

// ---------------------------------------------------------------------------
// UserAssist (GUI program execution, ROT13 encoded in the registry)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserAssistResult {
    pub entries: Vec<UserAssistEntry>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserAssistEntry {
    pub sid: String,
    /// ROT13-decoded value name (path or known-folder GUID based path).
    pub name: String,
    pub run_count: u32,
    pub focus_ms: u32,
    pub last_run_filetime: u64,
}

// ---------------------------------------------------------------------------
// USN journal (recently deleted / renamed files)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsnJournalSpec {
    /// Volume, e.g. `C:`.
    pub volumes: Vec<String>,
    /// Lower-case file extensions (with dot) to keep.
    pub extensions: Vec<String>,
    /// Lower-case name substrings to keep regardless of extension.
    pub name_hints: Vec<String>,
    pub max_age_hours: u32,
    pub max_records: u32,
    /// Upper bound on journal bytes read per volume.
    pub max_read_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsnJournalResult {
    pub volumes: Vec<UsnVolume>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsnVolume {
    pub volume: String,
    pub journal_id: u64,
    pub first_usn: i64,
    pub next_usn: i64,
    /// Time of the oldest record still present in the journal.
    pub oldest_record_unix: Option<i64>,
    pub records: Vec<UsnRecord>,
    pub truncated: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsnRecord {
    pub time_unix: i64,
    pub name: String,
    /// Parent directory path when it could be resolved.
    pub parent: Option<String>,
    /// Bit names from the USN reason mask (`delete`, `rename_new`, ...).
    pub reasons: Vec<String>,
    pub file_ref: u64,
}

// ---------------------------------------------------------------------------
// Generic collectors: registry keys, file contents, path metadata
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryReadSpec {
    /// Key paths such as `HKLM\SYSTEM\CurrentControlSet\Services\bam`,
    /// `HKU\<SID>\Software\...` or `HKU\<SID>_Classes\...`, where `<SID>`
    /// is replaced by the interactive user's SID.
    pub keys: Vec<String>,
    /// 0 = only the key itself, 1 = plus direct subkeys, ...
    pub max_depth: u32,
    pub max_keys: u32,
    pub max_values_per_key: u32,
    pub max_value_bytes: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegistryReadResult {
    pub user_sid: Option<String>,
    pub keys: Vec<RegKey>,
    pub truncated: bool,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegKey {
    /// Requested-style path with `<SID>` substituted.
    pub path: String,
    pub last_write_filetime: u64,
    pub values: Vec<RegValue>,
    /// e.g. `not_found`, `access_denied`.
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegValue {
    pub name: String,
    /// Registry type (REG_SZ = 1, REG_EXPAND_SZ = 2, REG_BINARY = 3,
    /// REG_DWORD = 4, REG_MULTI_SZ = 7, REG_QWORD = 11).
    pub kind: u32,
    #[serde(with = "crate::b64::bytes")]
    pub data: Vec<u8>,
    /// Full size of the value data (data may be capped).
    pub data_len: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadFilesSpec {
    /// Path patterns with `%ENV%` variables; any segment may contain `*`/`?`
    /// wildcards (e.g. `%APPDATA%\.minecraft\logs\*.log`).
    pub patterns: Vec<String>,
    pub max_files: u32,
    pub max_bytes_per_file: u32,
    pub max_total_bytes: u64,
    /// Per pattern (same index as `patterns`): keep only the N most recently
    /// modified matches (0 or missing = all). Lets the server ask for "the 3
    /// newest crash reports" without old files eating the read budget.
    #[serde(default)]
    pub newest_per_pattern: Vec<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReadFilesResult {
    pub files: Vec<FileBlob>,
    pub truncated: bool,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileBlob {
    pub path: String,
    pub size: u64,
    pub modified_unix: Option<i64>,
    pub created_unix: Option<i64>,
    /// File content; when larger than the cap: first half + last half of
    /// the cap and `truncated = true`.
    #[serde(with = "crate::b64::bytes")]
    pub data: Vec<u8>,
    pub truncated: bool,
    pub sha256: Option<String>,
}

// ---------------------------------------------------------------------------
// JVM probe (see `crate::probe`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JvmProbeSpec {
    /// Java processes to inspect (64-bit HotSpot / OpenJ9).
    pub pids: Vec<u32>,
    pub request: crate::probe::ProbeRequest,
    /// Per process: how long the probe may run before it is abandoned.
    #[serde(default = "default_probe_timeout")]
    pub timeout_ms: u32,
}

fn default_probe_timeout() -> u32 {
    60_000
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JvmProbeResult {
    /// The probe library is part of this agent build.
    #[serde(default)]
    pub available: bool,
    #[serde(default)]
    pub processes: Vec<JvmProbeProcess>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JvmProbeProcess {
    pub pid: u32,
    /// The library was loaded into the process.
    #[serde(default)]
    pub injected: bool,
    /// File name the library was loaded under (random per scan), so the
    /// memory checks can ignore it.
    #[serde(default)]
    pub module_name: String,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub elapsed_ms: u64,
    #[serde(default)]
    pub report: Option<crate::probe::JvmProbeReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatPathsSpec {
    pub paths: Vec<String>,
    /// Hash files up to this size (0 = never hash).
    pub hash_max_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatPathsResult {
    pub entries: Vec<PathStat>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PathStat {
    pub path: String,
    pub exists: bool,
    pub is_dir: bool,
    pub size: u64,
    pub modified_unix: Option<i64>,
    pub created_unix: Option<i64>,
    pub attributes: u32,
    pub sha256: Option<String>,
}

// ---------------------------------------------------------------------------
// Upload of files the server cannot identify by hash (unknown mods), for
// analysis of their bytes on the server.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UploadFilesSpec {
    pub files: Vec<UploadRequest>,
    /// Files larger than this are not read (status `too_large`). 0 = no cap.
    #[serde(default)]
    pub max_file_bytes: u64,
    /// Total bytes of file data in this task's answer (status `over_budget`
    /// for files that no longer fit). 0 = no cap.
    #[serde(default)]
    pub max_total_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UploadRequest {
    pub path: String,
    /// Size the server expects (from `mod_scan`); 0 = not checked.
    #[serde(default)]
    pub size: u64,
    /// Expected lower-case hex digests (any subset). The file is sent only
    /// when its size and every given digest still match (status `changed`
    /// otherwise).
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub sha512: Option<String>,
    #[serde(default)]
    pub sha1: Option<String>,
    #[serde(default)]
    pub md5: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UploadFilesResult {
    #[serde(default)]
    pub files: Vec<UploadedFile>,
    /// Bytes of file data in this answer.
    #[serde(default)]
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UploadedFile {
    pub path: String,
    /// `sent`, `changed`, `missing`, `too_large`, `over_budget`, `error`,
    /// `cancelled`.
    pub status: String,
    /// Current size on disk (0 when unknown).
    #[serde(default)]
    pub size: u64,
    /// Digests of the bytes read (also for `changed`).
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub sha512: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    /// File content, only for `sent`.
    #[serde(default, with = "crate::b64::bytes")]
    pub data: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip() {
        let msg = ClientMsg::Progress { task_id: 3, percent: 42, message: "scanning".into(), fraction: Some(0.425) };
        let bytes = encode(&msg);
        let back: ClientMsg = decode(&bytes, 1024).unwrap();
        match back {
            ClientMsg::Progress { task_id, percent, .. } => assert_eq!((task_id, percent), (3, 42)),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn additive_fields_default() {
        // Messages from older peers lack the newer fields.
        let p: ClientMsg = serde_json::from_str(r#"{"type":"progress","task_id":1,"percent":5,"message":""}"#).unwrap();
        assert!(matches!(p, ClientMsg::Progress { fraction: None, .. }));
        let t: Task = serde_json::from_str(
            r#"{"id":1,"label":"x","spec":{"kind":"file_check","roots":[],"expected":[],"max_files":1,"max_reported":1}}"#,
        )
        .unwrap();
        assert!(t.weights.is_empty());
        match t.spec {
            TaskSpec::FileCheck(s) => assert!(s.skip_dirs.is_empty() && s.time_budget_ms == 0 && s.threads == 0),
            _ => panic!("wrong spec"),
        }
        let r: FileCheckResult = serde_json::from_str(r#"{"scanned":3,"truncated":false,"mismatches":[]}"#).unwrap();
        assert_eq!((r.scanned, r.stopped, r.cloud_skipped), (3, None, 0));
        // Unset optional fields stay off the wire.
        let p = ClientMsg::Progress { task_id: 1, percent: 1, message: String::new(), fraction: None };
        assert!(!serde_json::to_string(&p).unwrap().contains("fraction"));
    }

    #[test]
    fn decode_enforces_limit() {
        let big = ClientMsg::Log { level: "info".into(), message: "x".repeat(10_000) };
        let bytes = encode(&big);
        assert!(decode::<ClientMsg>(&bytes, 1000).is_err());
    }

    #[test]
    fn mod_scan_structures_are_backward_compatible() {
        // a spec from a server that predates jar-in-jar analysis
        let old = r#"{"roots":[],"exclude_prefixes":[],"exclude_folder_names":[],"exclude_path_substrings":[],
            "min_size":1000,"max_jars":3000,"max_hash_bytes":0,"entry_hints":[],"max_entry_samples":64,
            "nested_jar_min_size":10000,"scan_archives":true}"#;
        let spec: ModScanSpec = serde_json::from_str(old).unwrap();
        assert!(spec.nested.enabled && spec.nested.max_depth == 16 && spec.nested.fanout_min == 8);
        // a partial nested block keeps the defaults for the rest
        let partial: NestedScanSpec = serde_json::from_str(r#"{"max_depth":4}"#).unwrap();
        assert_eq!((partial.max_depth, partial.max_total_bytes), (4, 512 << 20));
        // a result from an older agent
        let jar = r#"{"path":"a","name":"a","size":1,"modified_unix":null,"created_unix":null,"md5":null,"sha1":null,
            "sha512":null,"zip_ok":true,"meta":{"name":null,"version":null,"mod_id":null,"loader":null,"authors":[],
            "description":null,"main_class":null,"sources":[]},"entry_count":0,"class_count":0,"entry_samples":[],
            "nested_jars":[]}"#;
        let info: JarInfo = serde_json::from_str(jar).unwrap();
        assert!(info.nested.is_empty() && info.zip_findings.is_empty() && info.nested_stats.is_none());
        let node: NestedArchive = serde_json::from_str(r#"{"chain":["x.jar"]}"#).unwrap();
        assert_eq!(node.chain, vec!["x.jar"]);
    }

    #[test]
    fn task_kind_strings_roundtrip() {
        for k in [
            TaskKind::SystemInfo,
            TaskKind::Processes,
            TaskKind::MemoryScan,
            TaskKind::ModScan,
            TaskKind::DllScan,
            TaskKind::Bam,
            TaskKind::FileCheck,
            TaskKind::Services,
            TaskKind::EventLogs,
            TaskKind::Prefetch,
            TaskKind::RecycleBin,
            TaskKind::UserAssist,
            TaskKind::UsnJournal,
            TaskKind::RegistryRead,
            TaskKind::ReadFiles,
            TaskKind::StatPaths,
            TaskKind::JvmProbe,
            TaskKind::UploadFiles,
            TaskKind::VmCheck,
        ] {
            assert_eq!(TaskKind::parse(k.as_str()), Some(k));
        }
    }

    #[test]
    fn upload_spec_is_additive() {
        // Only `files` and `path` are required; everything else defaults.
        let spec: TaskSpec = serde_json::from_str(r#"{"kind":"upload_files","files":[{"path":"C:\\m.jar"}]}"#).unwrap();
        match spec {
            TaskSpec::UploadFiles(s) => {
                assert_eq!(s.files.len(), 1);
                assert_eq!((s.max_file_bytes, s.files[0].size), (0, 0));
                assert!(s.files[0].sha512.is_none());
            }
            _ => panic!("wrong variant"),
        }
        let r = TaskResult::UploadFiles(UploadFilesResult {
            files: vec![UploadedFile { path: "a".into(), status: "sent".into(), size: 3, data: b"abc".to_vec(), ..Default::default() }],
            total_bytes: 3,
        });
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains(r#""data":"YWJj""#), "{json}");
        let back: TaskResult = serde_json::from_str(r#"{"kind":"upload_files","files":[{"path":"a","status":"missing"}]}"#).unwrap();
        assert!(matches!(back, TaskResult::UploadFiles(ref u) if u.files[0].data.is_empty()));
    }
}
