//! Sends the bytes of files the server asked for (mods it could not identify
//! by hash), so they can be analysed on the server.
//!
//! Every file is read once into memory and hashed again before it is sent:
//! a file whose size or digests no longer match what the server expects
//! (it changed since the mod scan) is reported as `changed` and not sent.
//! Per-file and per-task byte caps come from the server; the server keeps
//! each task well under the protocol's message size.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use quirk_proto::msg::{UploadFilesResult, UploadFilesSpec, UploadRequest, UploadedFile};

use crate::progress::TaskCtx;

/// Never read more than this per file, whatever the spec says.
const HARD_FILE_CAP: u64 = 64 << 20;
/// Never put more than this into one answer (the message cap is 96 MiB of
/// JSON and file data grows by a third in base64).
const HARD_TOTAL_CAP: u64 = 64 << 20;

pub fn collect(spec: &UploadFilesSpec, ctx: &TaskCtx) -> Result<UploadFilesResult, String> {
    let file_cap = cap(spec.max_file_bytes, HARD_FILE_CAP);
    let total_cap = cap(spec.max_total_bytes, HARD_TOTAL_CAP);
    let mut res = UploadFilesResult::default();
    let want: u64 = spec.files.iter().map(|f| f.size.min(file_cap)).sum::<u64>().max(1);
    let mut done = 0u64;
    for req in &spec.files {
        if ctx.cancelled() {
            res.files.push(UploadedFile { path: req.path.clone(), status: "cancelled".into(), ..Default::default() });
            continue;
        }
        ctx.set_fraction(done, want, || format!("sending {}", file_name(&req.path)));
        let f = one(req, file_cap, total_cap - res.total_bytes);
        done += req.size.min(file_cap);
        res.total_bytes += f.data.len() as u64;
        res.files.push(f);
    }
    Ok(res)
}

fn cap(requested: u64, hard: u64) -> u64 {
    if requested == 0 {
        hard
    } else {
        requested.min(hard)
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn one(req: &UploadRequest, file_cap: u64, budget: u64) -> UploadedFile {
    let mut out = UploadedFile { path: req.path.clone(), ..Default::default() };
    let path = Path::new(&req.path);
    let meta = match std::fs::metadata(path) {
        Ok(m) if m.is_file() => m,
        Ok(_) => {
            out.status = "missing".into();
            return out;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            out.status = "missing".into();
            return out;
        }
        Err(e) => {
            out.status = "error".into();
            out.error = Some(e.to_string());
            return out;
        }
    };
    out.size = meta.len();
    if out.size > file_cap {
        out.status = "too_large".into();
        return out;
    }
    if out.size > budget {
        out.status = "over_budget".into();
        return out;
    }
    let data = match read_at_most(path, file_cap.min(budget)) {
        Ok(Some(d)) => d,
        // grew past the cap while reading
        Ok(None) => {
            out.status = "changed".into();
            return out;
        }
        Err(e) => {
            out.status = "error".into();
            out.error = Some(e.to_string());
            return out;
        }
    };
    out.size = data.len() as u64;
    let d = Digests::of(&data);
    out.sha256 = Some(d.sha256.clone());
    out.sha512 = Some(d.sha512.clone());
    if !d.matches(req, data.len() as u64) {
        out.status = "changed".into();
        return out;
    }
    out.status = "sent".into();
    out.data = data;
    out
}

/// The whole file, or `None` when it is larger than `cap`.
fn read_at_most(path: &Path, cap: u64) -> std::io::Result<Option<Vec<u8>>> {
    let f = File::open(path)?;
    let mut buf = Vec::new();
    f.take(cap + 1).read_to_end(&mut buf)?;
    Ok(if buf.len() as u64 > cap { None } else { Some(buf) })
}

struct Digests {
    md5: String,
    sha1: String,
    sha256: String,
    sha512: String,
}

impl Digests {
    fn of(data: &[u8]) -> Self {
        use md5::Md5;
        use sha1::Sha1;
        use sha2::{Digest, Sha256, Sha512};
        Self {
            md5: hex::encode(Md5::digest(data)),
            sha1: hex::encode(Sha1::digest(data)),
            sha256: hex::encode(Sha256::digest(data)),
            sha512: hex::encode(Sha512::digest(data)),
        }
    }

    fn matches(&self, req: &UploadRequest, size: u64) -> bool {
        let same = |want: &Option<String>, have: &str| want.as_deref().is_none_or(|w| w.trim().eq_ignore_ascii_case(have));
        (req.size == 0 || req.size == size)
            && same(&req.sha256, &self.sha256)
            && same(&req.sha512, &self.sha512)
            && same(&req.sha1, &self.sha1)
            && same(&req.md5, &self.md5)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(path: &Path, data: &[u8]) -> UploadRequest {
        let d = Digests::of(data);
        UploadRequest {
            path: path.display().to_string(),
            size: data.len() as u64,
            sha512: Some(d.sha512.to_uppercase()),
            md5: Some(d.md5),
            ..Default::default()
        }
    }

    #[test]
    fn sends_verified_files_and_reports_the_rest() {
        let tmp = std::env::temp_dir().join(format!("quirk-upload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let (a, b, c, big) = (tmp.join("a.jar"), tmp.join("b.jar"), tmp.join("c.jar"), tmp.join("big.jar"));
        std::fs::write(&a, b"PK\x03\x04aaaa").unwrap();
        std::fs::write(&b, b"PK\x03\x04bbbb").unwrap();
        std::fs::write(&c, b"PK\x03\x04cccccccccccc").unwrap();
        std::fs::write(&big, vec![7u8; 100]).unwrap();
        let mut changed = req(&b, b"PK\x03\x04bbbb");
        changed.sha512 = Some("00".repeat(64));
        let spec = UploadFilesSpec {
            files: vec![
                req(&a, b"PK\x03\x04aaaa"),
                changed,
                UploadRequest { path: tmp.join("gone.jar").display().to_string(), size: 5, ..Default::default() },
                req(&big, &[7u8; 100]),
                req(&c, b"PK\x03\x04cccccccccccc"),
            ],
            max_file_bytes: 50,
            max_total_bytes: 20,
        };
        let r = collect(&spec, &TaskCtx::new()).unwrap();
        let status: Vec<&str> = r.files.iter().map(|f| f.status.as_str()).collect();
        assert_eq!(status, ["sent", "changed", "missing", "too_large", "over_budget"]);
        assert_eq!(r.files[0].data, b"PK\x03\x04aaaa");
        assert_eq!(r.files[0].sha256.as_deref().map(str::len), Some(64));
        assert!(r.files[1].data.is_empty() && r.files[1].sha512.is_some());
        assert_eq!(r.total_bytes, 8);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
