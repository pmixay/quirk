//! Generic registry reader: keys (with `<SID>` = interactive user), values
//! and last-write times, recursing to a bounded depth.

use quirk_proto::msg::{RegistryReadResult, RegistryReadSpec};

use crate::progress::TaskCtx;

pub fn collect(spec: &RegistryReadSpec, ctx: &TaskCtx) -> Result<RegistryReadResult, String> {
    ctx.set(5, "reading registry");
    imp::collect(spec, ctx)
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::win::{privilege, registry::Key};
    use quirk_proto::msg::{RegKey, RegValue};

    pub fn collect(spec: &RegistryReadSpec, ctx: &TaskCtx) -> Result<RegistryReadResult, String> {
        let sid = privilege::interactive_user_sid();
        let mut res = RegistryReadResult { user_sid: sid.clone(), ..Default::default() };
        let max_keys = if spec.max_keys == 0 { usize::MAX } else { spec.max_keys as usize };
        let max_vals = if spec.max_values_per_key == 0 { usize::MAX } else { spec.max_values_per_key as usize };
        let max_bytes = spec.max_value_bytes as usize;
        let n = spec.keys.len().max(1);
        for (i, raw) in spec.keys.iter().enumerate() {
            if ctx.cancelled() {
                break;
            }
            ctx.set(((i * 100) / n) as u32, format!("reading {raw}"));
            let path = if raw.contains("<SID>") {
                match &sid {
                    Some(s) => raw.replace("<SID>", s),
                    None => {
                        res.errors.push(format!("{raw}: interactive user SID unknown"));
                        continue;
                    }
                }
            } else {
                raw.clone()
            };
            // Depth-first; keys are opened lazily by full path to bound open handles.
            let mut stack: Vec<(String, u32)> = vec![(path, 0)];
            while let Some((p, depth)) = stack.pop() {
                if res.keys.len() >= max_keys {
                    res.truncated = true;
                    break;
                }
                let key = match Key::open_path(&p) {
                    Ok(k) => k,
                    Err(e) => {
                        res.keys.push(RegKey { path: p, error: Some(e.code()), ..Default::default() });
                        continue;
                    }
                };
                let vals = key.values_with_len(max_vals.saturating_add(1), max_bytes);
                if vals.len() > max_vals {
                    res.truncated = true;
                }
                let values = vals
                    .into_iter()
                    .take(max_vals)
                    .map(|(v, full)| RegValue { name: v.name, kind: v.kind, data: v.data, data_len: full })
                    .collect();
                res.keys.push(RegKey { path: p.clone(), last_write_filetime: key.last_write(), values, error: None });
                if depth < spec.max_depth {
                    let mut subs = key.subkeys();
                    subs.reverse();
                    for s in subs {
                        stack.push((format!("{p}\\{s}"), depth + 1));
                    }
                }
            }
        }
        Ok(res)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn collect(_spec: &RegistryReadSpec, _ctx: &TaskCtx) -> Result<RegistryReadResult, String> {
        Err(crate::tasks::UNSUPPORTED.into())
    }
}
