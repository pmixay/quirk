//! Finds .jar files (and archives containing jars) and extracts raw facts:
//! hashes, loader metadata, hinted entry names, nested jars.

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use quirk_proto::msg::{ArchiveInfo, JarInfo, JarMeta, ModScanResult, ModScanSpec, NestedJar};

use crate::fswalk::{self, Flow};
use crate::progress::TaskCtx;
use crate::util;

const MAX_META_BYTES: u64 = 1 << 20;
const MAX_NESTED: usize = 64;
const MAX_ARCHIVES: usize = 500;
const MAX_ARCHIVE_SCAN: u64 = 2 << 30;

pub fn collect(spec: &ModScanSpec, ctx: &TaskCtx) -> Result<ModScanResult, String> {
    let mut res = ModScanResult::default();
    let excl_prefixes: Vec<String> = spec
        .exclude_prefixes
        .iter()
        .filter_map(|p| fswalk::expand_env(p))
        .map(|p| p.replace('/', "\\").to_lowercase())
        .filter(|p| !p.is_empty())
        .collect();
    let excl_names: HashSet<String> = spec.exclude_folder_names.iter().map(|s| s.to_lowercase()).collect();
    let excl_subs: Vec<String> = spec.exclude_path_substrings.iter().map(|s| s.replace('/', "\\").to_lowercase()).collect();

    ctx.set(1, "looking for mods");
    let mut seen_dirs: HashSet<String> = HashSet::new();
    let mut seen_files: HashSet<String> = HashSet::new();
    let mut jars: Vec<(PathBuf, u64)> = Vec::new();
    let mut archives: Vec<(PathBuf, u64)> = Vec::new();
    let max_jars = if spec.max_jars == 0 { usize::MAX } else { spec.max_jars as usize };

    'roots: for root in &spec.roots {
        for dir in fswalk::expand_root(&root.path) {
            if ctx.cancelled() {
                break 'roots;
            }
            let key = util::norm_path(&dir);
            if excl_prefixes.iter().any(|p| key.starts_with(p)) || !seen_dirs.insert(key) {
                continue;
            }
            res.scanned_dirs.push(util::path_string(&dir));
            ctx.set(2, format!("looking for mods in {}", dir.display()));
            fswalk::walk(
                &dir,
                root.max_depth,
                ctx,
                |p, name| {
                    if excl_names.contains(name) {
                        return true;
                    }
                    let n = util::norm_path(p);
                    excl_subs.iter().any(|s| n.contains(s.as_str())) || excl_prefixes.iter().any(|x| n.starts_with(x))
                },
                |p, meta| {
                    let ext = fswalk::extension_lower(p);
                    let size = meta.len();
                    if size < spec.min_size {
                        return Flow::Continue;
                    }
                    let is_jar = ext == ".jar";
                    let is_archive = spec.scan_archives && matches!(ext.as_str(), ".zip" | ".rar" | ".7z");
                    if !is_jar && !is_archive {
                        return Flow::Continue;
                    }
                    if !seen_files.insert(util::norm_path(p)) {
                        return Flow::Continue;
                    }
                    if is_jar {
                        if jars.len() >= max_jars {
                            res.truncated = true;
                            return Flow::Continue;
                        }
                        jars.push((p.to_path_buf(), size));
                    } else {
                        archives.push((p.to_path_buf(), size));
                    }
                    Flow::Continue
                },
            );
        }
    }

    let total = (jars.len() + archives.len()).max(1) as u64;
    for (i, (path, size)) in jars.iter().enumerate() {
        if ctx.cancelled() {
            break;
        }
        ctx.set_fraction(i as u64, total, || format!("checking mod {}", file_name(path)));
        res.jars.push(analyze_jar(path, *size, spec));
    }

    res.archives_total = archives.len() as u32;
    let seven = find_7z();
    for (i, (path, size)) in archives.iter().enumerate() {
        if ctx.cancelled() || res.archives.len() >= MAX_ARCHIVES {
            break;
        }
        ctx.set_fraction((jars.len() + i) as u64, total, || format!("checking archive {}", file_name(path)));
        if *size > MAX_ARCHIVE_SCAN {
            continue;
        }
        let ext = fswalk::extension_lower(path);
        let listed = if ext == ".zip" {
            list_zip_jars(path, spec.nested_jar_min_size)
        } else if let Some(sz) = &seven {
            list_7z_jars(sz, path, spec.nested_jar_min_size)
        } else {
            continue;
        };
        match listed {
            Ok(inside) if inside.is_empty() => {}
            Ok(inside) => res.archives.push(ArchiveInfo {
                path: util::path_string(path),
                size: *size,
                jars_inside: inside,
                error: None,
            }),
            Err(e) => res.archives.push(ArchiveInfo { path: util::path_string(path), size: *size, jars_inside: vec![], error: Some(e) }),
        }
    }
    Ok(res)
}

fn file_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

pub fn analyze_jar(path: &Path, size: u64, spec: &ModScanSpec) -> JarInfo {
    let meta_fs = std::fs::metadata(path).ok();
    let mut info = JarInfo {
        path: util::path_string(path),
        name: file_name(path),
        size,
        modified_unix: meta_fs.as_ref().and_then(|m| util::system_time_unix(m.modified())),
        created_unix: meta_fs.as_ref().and_then(|m| util::system_time_unix(m.created())),
        ..Default::default()
    };
    if spec.max_hash_bytes == 0 || size <= spec.max_hash_bytes {
        if let Ok((md5, sha1, sha512)) = hash_file(path) {
            info.md5 = Some(md5);
            info.sha1 = Some(sha1);
            info.sha512 = Some(sha512);
        }
    }
    let hints: Vec<String> = spec.entry_hints.iter().map(|h| h.to_lowercase()).filter(|h| !h.is_empty()).collect();
    if let Ok(f) = File::open(path) {
        if let Ok(mut zip) = zip::ZipArchive::new(BufReader::new(f)) {
            info.zip_ok = true;
            inspect_zip(&mut zip, &mut info, spec, &hints);
        }
    }
    info
}

fn hash_file(path: &Path) -> std::io::Result<(String, String, String)> {
    use md5::Md5;
    use sha1::Sha1;
    use sha2::{Digest, Sha512};
    let mut f = File::open(path)?;
    let (mut a, mut b, mut c) = (Md5::new(), Sha1::new(), Sha512::new());
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        a.update(&buf[..n]);
        b.update(&buf[..n]);
        c.update(&buf[..n]);
    }
    Ok((hex::encode(a.finalize()), hex::encode(b.finalize()), hex::encode(c.finalize())))
}

fn read_entry<R: Read + std::io::Seek>(zip: &mut zip::ZipArchive<R>, name: &str) -> Option<String> {
    let idx = zip.index_for_name(name)?;
    let entry = zip.by_index(idx).ok()?;
    let mut buf = Vec::new();
    entry.take(MAX_META_BYTES).read_to_end(&mut buf).ok()?;
    let s = String::from_utf8_lossy(&buf).into_owned();
    Some(s.trim_start_matches('\u{feff}').to_string())
}

fn inspect_zip<R: Read + std::io::Seek>(zip: &mut zip::ZipArchive<R>, info: &mut JarInfo, spec: &ModScanSpec, hints: &[String]) {
    info.entry_count = zip.len() as u32;
    let max_samples = spec.max_entry_samples as usize;
    let mut names: Vec<String> = Vec::new();
    // Matches per hint, so one noisy hint (hundreds of xaero classes) can't
    // push an injected cheat package out of the sample.
    let mut per_hint: Vec<Vec<String>> = vec![Vec::new(); hints.len()];
    for i in 0..zip.len() {
        let Ok(e) = zip.by_index_raw(i) else { continue };
        let name = entry_name(&e);
        let size = e.size();
        drop(e);
        let lower = name.to_lowercase();
        if lower.ends_with(".class") {
            info.class_count += 1;
        }
        if lower.ends_with(".jar") && size >= spec.nested_jar_min_size && info.nested_jars.len() < MAX_NESTED {
            info.nested_jars.push(NestedJar { name: name.clone(), size });
        }
        if let Some(h) = hints.iter().position(|h| lower.contains(h.as_str())) {
            if per_hint[h].len() < max_samples {
                per_hint[h].push(name.clone());
            }
        }
        if is_meta_candidate(&lower) {
            names.push(name);
        }
    }
    info.entry_samples = round_robin(per_hint, max_samples);
    info.meta = read_metadata(zip, &names);
}

/// Entry name; names zip can't decode (bad UTF-8 / code page) are kept
/// lossily instead of being dropped, so obfuscated jars still get inspected.
fn entry_name<R: Read>(e: &zip::read::ZipFile<'_, R>) -> String {
    e.name().map(|n| n.into_owned()).unwrap_or_else(|_| String::from_utf8_lossy(e.name_raw()).into_owned())
}

/// Takes one match per hint in turn until `max` samples are collected.
fn round_robin(per_hint: Vec<Vec<String>>, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut iters: Vec<_> = per_hint.into_iter().map(|v| v.into_iter()).collect();
    while out.len() < max {
        let mut progressed = false;
        for it in iters.iter_mut() {
            if out.len() >= max {
                break;
            }
            if let Some(n) = it.next() {
                out.push(n);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    out
}

fn is_meta_candidate(lower: &str) -> bool {
    matches!(lower, "fabric.mod.json" | "quilt.mod.json" | "mcmod.info" | "meta-inf/manifest.mf")
        || lower.ends_with("mods.toml")
}

fn json_str(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        _ => None,
    }
}

fn parse_json_lenient(s: &str) -> Option<serde_json::Value> {
    serde_json::from_str(s).ok().or_else(|| {
        // Some mods ship control characters inside strings.
        let cleaned: String = s.chars().map(|c| if c.is_control() && c != '\n' { ' ' } else { c }).collect();
        serde_json::from_str(&cleaned).ok()
    })
}

/// Reads loader metadata with the same precedence as the old checker:
/// fabric → quilt → forge/neoforge mods.toml → mcmod.info → MANIFEST.MF.
pub fn read_metadata<R: Read + std::io::Seek>(zip: &mut zip::ZipArchive<R>, names: &[String]) -> JarMeta {
    let mut m = JarMeta::default();
    let find = |want: &str| names.iter().find(|n| n.eq_ignore_ascii_case(want)).cloned();

    if let Some(n) = find("fabric.mod.json") {
        if let Some(v) = read_entry(zip, &n).and_then(|s| parse_json_lenient(&s)) {
            m.name = v.get("name").and_then(json_str);
            m.version = v.get("version").and_then(json_str);
            m.mod_id = v.get("id").and_then(json_str);
            m.description = v.get("description").and_then(json_str);
            if let Some(a) = v.get("authors").and_then(|a| a.as_array()) {
                m.authors = a
                    .iter()
                    .filter_map(|x| json_str(x).or_else(|| x.get("name").and_then(json_str)))
                    .take(16)
                    .collect();
            }
            m.loader = Some("Fabric".into());
            m.sources.push("fabric.mod.json".into());
        }
    }
    if let Some(n) = find("quilt.mod.json") {
        if let Some(v) = read_entry(zip, &n).and_then(|s| parse_json_lenient(&s)) {
            let ql = v.get("quilt_loader");
            let md = ql.and_then(|q| q.get("metadata"));
            if m.name.is_none() {
                m.name = md.and_then(|x| x.get("name")).and_then(json_str);
            }
            if m.version.is_none() {
                m.version = ql.and_then(|q| q.get("version")).and_then(json_str);
            }
            if m.mod_id.is_none() {
                m.mod_id = ql.and_then(|q| q.get("id")).and_then(json_str);
            }
            if m.description.is_none() {
                m.description = md.and_then(|x| x.get("description")).and_then(json_str);
            }
            m.loader = Some("Quilt".into());
            m.sources.push("quilt.mod.json".into());
        }
    }
    let toml_name = find("META-INF/mods.toml")
        .or_else(|| find("META-INF/neoforge.mods.toml"))
        .or_else(|| names.iter().find(|n| n.to_lowercase().ends_with("mods.toml")).cloned());
    if let Some(n) = toml_name {
        if let Some(t) = read_entry(zip, &n) {
            let (id, display, version) = parse_mods_toml(&t);
            if m.name.is_none() {
                m.name = display;
            }
            if m.version.is_none() {
                m.version = version;
            }
            if m.mod_id.is_none() {
                m.mod_id = id;
            }
            if m.loader.is_none() {
                m.loader = Some(if n.to_lowercase().contains("neoforge") { "NeoForge" } else { "Forge" }.into());
            }
            m.sources.push(n.rsplit('/').next().unwrap_or(&n).to_string());
        }
    }
    if let Some(n) = find("mcmod.info") {
        if let Some(v) = read_entry(zip, &n).and_then(|s| parse_json_lenient(&s)) {
            let first = v
                .as_array()
                .and_then(|a| a.first().cloned())
                .or_else(|| v.get("modList").and_then(|l| l.as_array()).and_then(|a| a.first().cloned()));
            if let Some(f) = first {
                if m.name.is_none() {
                    m.name = f.get("name").and_then(json_str);
                }
                if m.version.is_none() {
                    m.version = f.get("version").and_then(json_str);
                }
                if m.mod_id.is_none() {
                    m.mod_id = f.get("modid").and_then(json_str);
                }
                if m.description.is_none() {
                    m.description = f.get("description").and_then(json_str);
                }
                if m.loader.is_none() {
                    m.loader = Some("Forge (legacy)".into());
                }
                m.sources.push("mcmod.info".into());
            }
        }
    }
    if let Some(n) = find("META-INF/MANIFEST.MF") {
        if let Some(mf) = read_entry(zip, &n) {
            let attrs = parse_manifest(&mf);
            let get = |k: &str| attrs.iter().find(|(a, _)| a.eq_ignore_ascii_case(k)).map(|(_, v)| v.clone());
            if m.name.is_none() {
                m.name = get("Implementation-Title");
            }
            if m.version.is_none() {
                m.version = get("Implementation-Version");
            }
            m.main_class = get("Main-Class");
            m.sources.push("MANIFEST.MF".into());
        }
    }
    if let Some(d) = &mut m.description {
        *d = util::truncate_chars(d, 300);
    }
    m
}

/// Extracts `modId`, `displayName`, `version` from the first `[[mods]]`
/// block of a Forge/NeoForge `mods.toml`.
pub fn parse_mods_toml(t: &str) -> (Option<String>, Option<String>, Option<String>) {
    let mut in_mods = false;
    let (mut id, mut name, mut ver) = (None, None, None);
    for line in t.lines() {
        let l = line.trim();
        if l.starts_with("[[") {
            if in_mods && (id.is_some() || name.is_some()) {
                break;
            }
            in_mods = l.trim_start_matches('[').trim_end_matches(']').trim() == "mods";
            continue;
        }
        if l.starts_with('[') {
            if in_mods {
                break;
            }
            continue;
        }
        let Some((k, v)) = l.split_once('=') else { continue };
        let k = k.trim();
        let v = v.trim();
        let v = v.split(" #").next().unwrap_or(v).trim();
        let val = v.trim_matches('"').trim_matches('\'').trim().to_string();
        if val.is_empty() {
            continue;
        }
        if in_mods {
            match k {
                "modId" => id = id.or(Some(val)),
                "displayName" => name = name.or(Some(val)),
                "version" => ver = ver.or(Some(val)),
                _ => {}
            }
        }
    }
    (id, name, ver)
}

/// Parses MANIFEST.MF attributes, handling 72-byte line continuations.
pub fn parse_manifest(mf: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in mf.lines() {
        if let Some(cont) = line.strip_prefix(' ') {
            if let Some(last) = out.last_mut() {
                last.1.push_str(cont);
            }
            continue;
        }
        if line.trim().is_empty() {
            // Only the main section matters.
            if !out.is_empty() {
                break;
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            out.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    out
}

fn list_zip_jars(path: &Path, min: u64) -> Result<Vec<NestedJar>, String> {
    let f = File::open(path).map_err(|e| e.to_string())?;
    let mut zip = zip::ZipArchive::new(BufReader::new(f)).map_err(|e| format!("zip: {e}"))?;
    let mut out = Vec::new();
    for i in 0..zip.len() {
        let Ok(e) = zip.by_index_raw(i) else { continue };
        let name = entry_name(&e);
        if name.to_lowercase().ends_with(".jar") && e.size() >= min {
            out.push(NestedJar { name, size: e.size() });
            if out.len() >= MAX_NESTED {
                break;
            }
        }
    }
    Ok(out)
}

fn find_7z() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    for var in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
        if let Ok(v) = std::env::var(var) {
            candidates.push(Path::new(&v).join("7-Zip").join("7z.exe"));
        }
    }
    let exe = if cfg!(windows) { "7z.exe" } else { "7z" };
    if let Some(paths) = std::env::var_os("PATH") {
        for d in std::env::split_paths(&paths) {
            candidates.push(d.join(exe));
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn list_7z_jars(seven: &Path, archive: &Path, min: u64) -> Result<Vec<NestedJar>, String> {
    let out = run_with_timeout(seven, &["l", "-slt", "-ba", "-p-", "--"], archive, Duration::from_secs(20))?;
    Ok(parse_7z_slt(&out, min))
}

/// Parses `7z l -slt` output (blocks of `Key = Value` lines).
pub fn parse_7z_slt(out: &str, min: u64) -> Vec<NestedJar> {
    let mut res = Vec::new();
    let mut path: Option<String> = None;
    let mut size: u64 = 0;
    let flush = |path: &mut Option<String>, size: &mut u64, res: &mut Vec<NestedJar>| {
        if let Some(p) = path.take() {
            if p.to_lowercase().ends_with(".jar") && *size >= min && res.len() < MAX_NESTED {
                res.push(NestedJar { name: p, size: *size });
            }
        }
        *size = 0;
    };
    for line in out.lines() {
        if let Some(v) = line.strip_prefix("Path = ") {
            flush(&mut path, &mut size, &mut res);
            path = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Size = ") {
            size = v.trim().parse().unwrap_or(0);
        }
    }
    flush(&mut path, &mut size, &mut res);
    res
}

fn run_with_timeout(exe: &Path, args: &[&str], file: &Path, timeout: Duration) -> Result<String, String> {
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(exe);
    cmd.args(args).arg(file).stdout(Stdio::piped()).stderr(Stdio::null()).stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn().map_err(|e| format!("7z: {e}"))?;
    let mut stdout = child.stdout.take().ok_or("7z: no stdout")?;
    let reader = std::thread::spawn(move || {
        let mut s = Vec::new();
        let _ = (&mut stdout).take(8 << 20).read_to_end(&mut s);
        s
    });
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("7z: timed out".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(format!("7z: {e}")),
        }
    }
    let bytes = reader.join().unwrap_or_default();
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    #[test]
    fn samples_are_fair_across_hints() {
        let noisy: Vec<String> = (0..100).map(|i| format!("xaero/C{i}.class")).collect();
        let cheat = vec!["net/wurstclient/WurstClient.class".to_string()];
        let out = super::round_robin(vec![noisy, cheat], 8);
        assert_eq!(out.len(), 8);
        assert!(out.contains(&"net/wurstclient/WurstClient.class".to_string()));
    }

    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn make_jar(path: &Path, entries: &[(&str, &[u8])]) {
        let f = File::create(path).unwrap();
        let mut z = zip::ZipWriter::new(f);
        for (n, d) in entries {
            z.start_file(*n, SimpleFileOptions::default()).unwrap();
            z.write_all(d).unwrap();
        }
        z.finish().unwrap();
    }

    fn spec(root: &Path) -> ModScanSpec {
        ModScanSpec {
            roots: vec![quirk_proto::msg::ScanRoot { path: root.display().to_string(), max_depth: 3 }],
            exclude_prefixes: vec![],
            exclude_folder_names: vec!["libraries".into()],
            exclude_path_substrings: vec![],
            min_size: 10,
            max_jars: 100,
            max_hash_bytes: 0,
            entry_hints: vec!["net/wurstclient".into()],
            max_entry_samples: 8,
            nested_jar_min_size: 10,
            scan_archives: true,
        }
    }

    #[test]
    fn scan_jars_and_archives() {
        let tmp = std::env::temp_dir().join(format!("quirk-mods-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("mods")).unwrap();
        std::fs::create_dir_all(tmp.join("libraries")).unwrap();
        let fabric = br#"{"schemaVersion":1,"id":"wurst","version":"7.0","name":"Wurst Client","authors":["Alexander01998",{"name":"x"}]}"#;
        make_jar(
            &tmp.join("mods/cool.jar"),
            &[
                ("fabric.mod.json", fabric),
                ("net/wurstclient/WurstClient.class", b"\xca\xfe\xba\xbe0000"),
                ("META-INF/jars/lib.jar", &[0u8; 64]),
            ],
        );
        make_jar(&tmp.join("libraries/ignored.jar"), &[("a.class", b"\xca\xfe\xba\xbe0000")]);
        make_jar(&tmp.join("pack.zip"), &[("inner/cheat.jar", &[1u8; 100])]);

        let ctx = TaskCtx::new();
        let res = collect(&spec(&tmp), &ctx).unwrap();
        assert_eq!(res.jars.len(), 1);
        let j = &res.jars[0];
        assert!(j.zip_ok);
        assert_eq!(j.meta.name.as_deref(), Some("Wurst Client"));
        assert_eq!(j.meta.mod_id.as_deref(), Some("wurst"));
        assert_eq!(j.meta.loader.as_deref(), Some("Fabric"));
        assert_eq!(j.meta.authors, vec!["Alexander01998", "x"]);
        assert_eq!(j.class_count, 1);
        assert_eq!(j.entry_samples, vec!["net/wurstclient/WurstClient.class"]);
        assert_eq!(j.nested_jars.len(), 1);
        assert_eq!(j.md5.as_ref().map(|s| s.len()), Some(32));
        assert_eq!(j.sha512.as_ref().map(|s| s.len()), Some(128));
        assert_eq!(res.archives.len(), 1);
        assert_eq!(res.archives[0].jars_inside[0].name, "inner/cheat.jar");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn toml_and_manifest() {
        let t = "modLoader=\"javafml\"\n[[mods]]\nmodId=\"examplemod\"\nversion=\"1.2.3\" # comment\ndisplayName=\"Example Mod\"\n[[dependencies.examplemod]]\nmodId=\"forge\"\n";
        assert_eq!(
            parse_mods_toml(t),
            (Some("examplemod".into()), Some("Example Mod".into()), Some("1.2.3".into()))
        );
        let mf = "Manifest-Version: 1.0\r\nImplementation-Title: Very Long Title That Wraps\r\n Continued\r\nMain-Class: a.b.Main\r\n\r\nName: x\r\nFoo: bar\r\n";
        let a = parse_manifest(mf);
        assert!(a.contains(&("Implementation-Title".into(), "Very Long Title That WrapsContinued".into())));
        assert!(a.contains(&("Main-Class".into(), "a.b.Main".into())));
        assert!(!a.iter().any(|(k, _)| k == "Foo"));
    }

    #[test]
    fn slt_parsing() {
        let out = "Path = mods/a.jar\nSize = 20000\nPacked Size = 1\n\nPath = readme.txt\nSize = 5\n\nPath = small.jar\nSize = 3\n";
        let r = parse_7z_slt(out, 10_000);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].name, "mods/a.jar");
    }
}
