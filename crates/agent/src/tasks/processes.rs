//! Running processes with parent, image path, start time and (selectively)
//! command line / working directory. Secrets in command lines are redacted.

use quirk_proto::msg::{ProcInfo, ProcessList, ProcessesSpec};

use crate::progress::TaskCtx;

pub fn collect(spec: &ProcessesSpec, ctx: &TaskCtx) -> Result<ProcessList, String> {
    imp::collect(spec, ctx)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn finish_cmdline(raw: String, spec: &ProcessesSpec, detailed: bool) -> String {
    let red = crate::util::redact_cmdline(&raw);
    if detailed {
        // Full command line for detail targets (bounded to 32k chars).
        crate::util::truncate_chars(&red, 32_768)
    } else {
        crate::util::truncate_chars(&red, spec.max_cmdline_chars as usize)
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::win::{privilege, process};

    pub fn collect(spec: &ProcessesSpec, ctx: &TaskCtx) -> Result<ProcessList, String> {
        privilege::ensure_se_debug();
        ctx.set(5, "listing processes");
        let snap = process::snapshot();
        if snap.is_empty() {
            return Err("process snapshot failed".into());
        }
        let detail: Vec<String> = spec.detail_names.iter().map(|s| s.to_lowercase()).collect();
        let max = if spec.max_processes == 0 { usize::MAX } else { spec.max_processes as usize };
        let total = snap.len() as u64;
        let mut out = ProcessList { processes: Vec::with_capacity(snap.len().min(max)), truncated: snap.len() > max };
        for (i, p) in snap.into_iter().take(max).enumerate() {
            if ctx.cancelled() {
                break;
            }
            ctx.set_fraction(i as u64, total, || format!("inspecting {}", p.name));
            let mut info = ProcInfo { pid: p.pid, ppid: p.ppid, name: p.name.clone(), threads: p.threads, ..Default::default() };
            if p.pid > 4 {
                if let Some(h) = process::open_limited(p.pid) {
                    info.path = process::image_path(h.raw());
                    info.start_time_unix = process::start_time(h.raw());
                }
                let is_detail = detail.iter().any(|d| d == &p.name.to_lowercase());
                if is_detail || spec.cmdline_all {
                    let h = process::open_read(p.pid).or_else(|| process::open_limited(p.pid));
                    if let Some(h) = h {
                        info.cmdline = process::command_line(h.raw()).map(|c| finish_cmdline(c, spec, is_detail));
                        if is_detail {
                            info.cwd = process::current_directory(h.raw());
                        }
                    }
                }
            }
            out.processes.push(info);
        }
        Ok(out)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    /// Linux `/proc` implementation, used for development and tests.
    pub fn collect(spec: &ProcessesSpec, ctx: &TaskCtx) -> Result<ProcessList, String> {
        ctx.set(5, "listing processes");
        let detail: Vec<String> = spec.detail_names.iter().map(|s| s.to_lowercase()).collect();
        let max = if spec.max_processes == 0 { usize::MAX } else { spec.max_processes as usize };
        let mut out = ProcessList::default();
        let rd = std::fs::read_dir("/proc").map_err(|e| format!("{}: {e}", super::super::UNSUPPORTED))?;
        for e in rd.flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else { continue };
            if out.processes.len() >= max {
                out.truncated = true;
                break;
            }
            let base = e.path();
            let name = std::fs::read_to_string(base.join("comm")).unwrap_or_default().trim().to_string();
            let stat = std::fs::read_to_string(base.join("stat")).unwrap_or_default();
            let ppid = stat.rsplit(')').next().and_then(|r| r.split_whitespace().nth(1)).and_then(|v| v.parse().ok()).unwrap_or(0);
            let path = std::fs::read_link(base.join("exe")).ok().map(|p| p.display().to_string());
            let is_detail = detail.iter().any(|d| d == &name.to_lowercase());
            let cmdline = if is_detail || spec.cmdline_all {
                std::fs::read(base.join("cmdline"))
                    .ok()
                    .map(|b| String::from_utf8_lossy(&b).replace('\0', " ").trim().to_string())
                    .map(|c| finish_cmdline(c, spec, is_detail))
            } else {
                None
            };
            let cwd = if is_detail { std::fs::read_link(base.join("cwd")).ok().map(|p| p.display().to_string()) } else { None };
            out.processes.push(ProcInfo { pid, ppid, name, path, cmdline, cwd, ..Default::default() });
        }
        Ok(out)
    }
}
