//! JVM probe: the exchange between the agent and the probe library it injects
//! into a Minecraft java process.
//!
//! The agent writes a [`ProbeParams`] block and an encrypted [`ProbeRequest`]
//! into the target process, loads the probe DLL there and starts its
//! `quirk_probe_run` export with a pointer to the block. The probe attaches to
//! the running JVM through JNI/JVMTI, collects a [`JvmProbeReport`] (loaded
//! classes grouped by package, class loaders, code sources, constant-pool
//! signature hits, Java agents and their class transformers, thread stacks),
//! encrypts it into a buffer it allocates and publishes the buffer in the
//! block. The agent reads it back with `ReadProcessMemory` and forwards it to
//! the server, which does all the judging.
//!
//! Request and report are sealed with ChaCha20-Poly1305 under a key that
//! exists only for one run, so the report can't be altered in transit by
//! anything that doesn't read the key out of the block first.

use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use serde::{Deserialize, Serialize};

use crate::msg::ByteSig;

pub const PARAMS_MAGIC: u64 = u64::from_le_bytes(*b"QRKPRB01");
pub const PARAMS_VERSION: u32 = 1;
/// Name of the probe's entry point export (a thread start routine).
pub const ENTRY_EXPORT: &str = "quirk_probe_run";

pub const STATUS_PENDING: u32 = 0;
pub const STATUS_RUNNING: u32 = 1;
pub const STATUS_DONE: u32 = 2;
pub const STATUS_FAILED: u32 = 3;

/// Parameter block shared by the agent and the probe (same layout on both
/// sides; both are 64-bit).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProbeParams {
    pub magic: u64,
    pub version: u32,
    /// Written by the probe: `STATUS_*`.
    pub status: u32,
    pub key: [u8; 32],
    /// Sealed request in the target process.
    pub req_ptr: u64,
    pub req_len: u64,
    /// Written by the probe: sealed report in a buffer it allocated with
    /// `VirtualAlloc` (the agent frees it with `VirtualFreeEx`).
    pub out_ptr: u64,
    pub out_len: u64,
}

impl ProbeParams {
    pub const SIZE: usize = std::mem::size_of::<ProbeParams>();

    pub fn new(key: [u8; 32]) -> Self {
        Self { magic: PARAMS_MAGIC, version: PARAMS_VERSION, key, ..Default::default() }
    }

    pub fn valid(&self) -> bool {
        self.magic == PARAMS_MAGIC && self.version == PARAMS_VERSION
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BoxError {
    #[error("sealed data too short")]
    Truncated,
    #[error("sealed data could not be decrypted")]
    Decrypt,
}

/// `nonce (12) | ChaCha20-Poly1305(key, nonce, plaintext)`.
pub fn seal(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let nonce: [u8; 12] = crate::crypto::random_bytes();
    let ct = ChaCha20Poly1305::new(key.into())
        .encrypt(&nonce.into(), plaintext)
        .expect("chacha20poly1305 encryption cannot fail for in-memory buffers");
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

pub fn open(key: &[u8; 32], sealed: &[u8]) -> Result<Vec<u8>, BoxError> {
    if sealed.len() < 12 + 16 {
        return Err(BoxError::Truncated);
    }
    let (nonce, ct) = sealed.split_at(12);
    let nonce: [u8; 12] = nonce.try_into().map_err(|_| BoxError::Truncated)?;
    ChaCha20Poly1305::new(key.into()).decrypt(&nonce.into(), ct).map_err(|_| BoxError::Decrypt)
}

/// What the probe should collect.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProbeRequest {
    /// Matched against the constant pools of loaded classes.
    #[serde(default)]
    pub signatures: Vec<ByteSig>,
    /// Classes in these packages loaded by the bootstrap / platform loader are
    /// JDK classes: listed, but their constant pools are not scanned.
    #[serde(default)]
    pub jdk_prefixes: Vec<String>,
    #[serde(default = "default_true")]
    pub scan_constant_pools: bool,
    /// Walk the heap for `InstrumentationImpl` instances when a Java agent is
    /// loaded, to list the class transformers it registered.
    #[serde(default = "default_true")]
    pub inspect_agents: bool,
    #[serde(default = "default_max_hits")]
    pub max_hits_per_signature: u32,
    #[serde(default = "default_max_classes")]
    pub max_classes: u32,
    #[serde(default = "default_stack_depth")]
    pub stack_depth: u32,
    #[serde(default = "default_max_threads")]
    pub max_threads: u32,
    /// Constant-pool scanning stops after this long (classes are still listed).
    #[serde(default = "default_budget")]
    pub time_budget_ms: u32,
}

fn default_true() -> bool {
    true
}
fn default_max_hits() -> u32 {
    20
}
fn default_max_classes() -> u32 {
    250_000
}
fn default_stack_depth() -> u32 {
    24
}
fn default_max_threads() -> u32 {
    400
}
fn default_budget() -> u32 {
    20_000
}

/// Everything the probe saw inside one JVM.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JvmProbeReport {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub probe_version: u32,
    #[serde(default)]
    pub jvmti_version: u32,
    /// Selected system properties (`java.version`, `java.vm.name`,
    /// `sun.java.command`, boot class path appends, ...).
    #[serde(default)]
    pub properties: Vec<(String, String)>,
    /// Names of all system properties (values only for the selected ones).
    #[serde(default)]
    pub property_keys: Vec<String>,
    /// Index 0 is the bootstrap loader.
    #[serde(default)]
    pub loaders: Vec<LoaderInfo>,
    /// Code source locations referenced by index from packages and hits.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Every loaded class (arrays and primitives excluded), grouped.
    #[serde(default)]
    pub packages: Vec<PackageInfo>,
    #[serde(default)]
    pub classes_total: u32,
    /// Classes whose constant pool was scanned.
    #[serde(default)]
    pub classes_scanned: u32,
    #[serde(default)]
    pub hits: Vec<SignatureHit>,
    #[serde(default)]
    pub agents: AgentInfo,
    #[serde(default)]
    pub threads: Vec<ThreadInfo>,
    /// `(phase, milliseconds)`.
    #[serde(default)]
    pub timings: Vec<(String, u64)>,
    #[serde(default)]
    pub warnings: Vec<String>,
    /// A cap or the time budget was hit.
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LoaderInfo {
    pub id: u32,
    /// Binary name of the loader's class (`jdk.internal.loader.ClassLoaders$AppClassLoader`),
    /// empty for the bootstrap loader.
    #[serde(default)]
    pub class_name: String,
    /// `ClassLoader.getName()` (Java 9+).
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub parent: Option<u32>,
    /// Code source of the loader's own class.
    #[serde(default)]
    pub source: Option<u32>,
    #[serde(default)]
    pub classes: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageInfo {
    /// Dotted package name (empty for the default package).
    pub name: String,
    pub loader: u32,
    /// `None`: the classes have no code source (defined from memory, or
    /// bootstrap classes).
    #[serde(default)]
    pub source: Option<u32>,
    /// Simple names of the classes (nested classes keep their `$` suffix).
    #[serde(default)]
    pub classes: Vec<String>,
    /// Hidden classes (lambdas, method handles) are only counted.
    #[serde(default)]
    pub hidden: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignatureHit {
    pub signature: u32,
    /// Binary class name, dotted.
    pub class: String,
    pub loader: u32,
    #[serde(default)]
    pub source: Option<u32>,
    /// Printable text around the match.
    #[serde(default)]
    pub context: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentInfo {
    /// `sun.instrument.InstrumentationImpl` is loaded: a Java agent runs.
    #[serde(default)]
    pub instrumentation_loaded: bool,
    #[serde(default)]
    pub instances: u32,
    #[serde(default)]
    pub transformers: Vec<TransformerInfo>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransformerInfo {
    pub class: String,
    pub loader: u32,
    #[serde(default)]
    pub source: Option<u32>,
    #[serde(default)]
    pub can_retransform: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreadInfo {
    pub name: String,
    #[serde(default)]
    pub daemon: bool,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub context_loader: Option<u32>,
    #[serde(default)]
    pub state: i32,
    /// `package.Class.method`, innermost first.
    #[serde(default)]
    pub frames: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_layout_is_stable() {
        assert_eq!(ProbeParams::SIZE, 8 + 4 + 4 + 32 + 8 * 4);
        assert!(ProbeParams::new([1; 32]).valid());
    }

    #[test]
    fn seal_roundtrip() {
        let key = [7u8; 32];
        let sealed = seal(&key, b"hello");
        assert_eq!(open(&key, &sealed).unwrap(), b"hello");
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(open(&key, &bad), Err(BoxError::Decrypt));
        assert_eq!(open(&[8u8; 32], &sealed), Err(BoxError::Decrypt));
        assert_eq!(open(&key, &sealed[..10]), Err(BoxError::Truncated));
    }

    #[test]
    fn request_defaults() {
        let r: ProbeRequest = serde_json::from_str("{}").unwrap();
        assert!(r.scan_constant_pools && r.inspect_agents);
        assert_eq!(r.stack_depth, 24);
    }
}
