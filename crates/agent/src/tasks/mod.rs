//! Collectors: one module per task kind. Each returns raw facts only.

pub mod bam;
pub mod dlls;
pub mod eventlog;
pub mod filecheck;
pub mod files;
pub mod jvm;
pub mod memory;
pub mod mods;
pub mod prefetch;
pub mod processes;
pub mod recycle;
pub mod registry;
pub mod services;
pub mod system;
pub mod upload;
pub mod userassist;
pub mod usn;
pub mod vm;
pub mod ziptree;

use quirk_proto::msg::{TaskResult, TaskSpec};

use crate::progress::TaskCtx;

#[cfg_attr(windows, allow(dead_code))]
pub const UNSUPPORTED: &str = "unsupported platform";

/// Runs one task. Errors are reported to the server as `TaskFailed`.
pub fn run(spec: &TaskSpec, ctx: &TaskCtx) -> Result<TaskResult, String> {
    Ok(match spec {
        TaskSpec::SystemInfo => TaskResult::SystemInfo(system::collect(ctx)?),
        TaskSpec::Processes(s) => TaskResult::Processes(processes::collect(s, ctx)?),
        TaskSpec::MemoryScan(s) => TaskResult::MemoryScan(memory::collect(s, ctx)?),
        TaskSpec::ModScan(s) => TaskResult::ModScan(mods::collect(s, ctx)?),
        TaskSpec::DllScan(s) => TaskResult::DllScan(dlls::collect(s, ctx)?),
        TaskSpec::Bam => TaskResult::Bam(bam::collect(ctx)?),
        TaskSpec::FileCheck(s) => TaskResult::FileCheck(filecheck::collect(s, ctx)?),
        TaskSpec::Services(s) => TaskResult::Services(services::collect(s, ctx)?),
        TaskSpec::EventLogs(s) => TaskResult::EventLogs(eventlog::collect(s, ctx)?),
        TaskSpec::Prefetch(s) => TaskResult::Prefetch(prefetch::collect(s, ctx)?),
        TaskSpec::RecycleBin(s) => TaskResult::RecycleBin(recycle::collect(s, ctx)?),
        TaskSpec::UserAssist => TaskResult::UserAssist(userassist::collect(ctx)?),
        TaskSpec::UsnJournal(s) => TaskResult::UsnJournal(usn::collect(s, ctx)?),
        TaskSpec::RegistryRead(s) => TaskResult::RegistryRead(registry::collect(s, ctx)?),
        TaskSpec::ReadFiles(s) => TaskResult::ReadFiles(files::read_files(s, ctx)?),
        TaskSpec::StatPaths(s) => TaskResult::StatPaths(files::stat_paths(s, ctx)?),
        TaskSpec::JvmProbe(s) => TaskResult::JvmProbe(jvm::collect(s, ctx)?),
        TaskSpec::UploadFiles(s) => TaskResult::UploadFiles(upload::collect(s, ctx)?),
        TaskSpec::VmCheck(s) => TaskResult::VmCheck(vm::collect(s, ctx)?),
    })
}

/// Aho-Corasick automaton over raw byte patterns (empty patterns dropped).
/// `index[pattern_id]` maps automaton pattern ids back to input positions.
pub struct ByteMatcher {
    pub ac: aho_corasick::AhoCorasick,
    pub index: Vec<usize>,
}

impl ByteMatcher {
    pub fn new(patterns: &[&[u8]]) -> Option<Self> {
        let mut index = Vec::new();
        let mut pats = Vec::new();
        for (i, p) in patterns.iter().enumerate() {
            if !p.is_empty() {
                index.push(i);
                pats.push(*p);
            }
        }
        if pats.is_empty() {
            return None;
        }
        let ac = aho_corasick::AhoCorasick::builder()
            .match_kind(aho_corasick::MatchKind::Standard)
            .build(pats)
            .ok()?;
        Some(Self { ac, index })
    }

    /// Distinct input indices of patterns found anywhere in `data`.
    pub fn distinct(&self, data: &[u8]) -> Vec<usize> {
        let mut seen = vec![false; self.index.len()];
        for m in self.ac.find_overlapping_iter(data) {
            seen[m.pattern().as_usize()] = true;
        }
        seen.iter().enumerate().filter(|(_, &s)| s).map(|(i, _)| self.index[i]).collect()
    }
}
