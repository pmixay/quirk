//! Test-only synthetic user profile for the file-type check: tens of
//! thousands of files of mixed types laid out like a real Windows profile
//! (downloads, photo library, projects with `node_modules` / `.git` /
//! `target` / `.venv`, a `.minecraft` folder), with disguised files planted
//! in it. Deterministic, so runs and benchmarks are comparable.

use std::fs;
use std::path::{Path, PathBuf};

pub const MZ: &[u8] = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00";
pub const ZIP: &[u8] = b"PK\x03\x04\x14\x00\x08\x00";
pub const CLASS: &[u8] = b"\xca\xfe\xba\xbe\x00\x00\x00\x34";
pub const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00";
pub const JPG: &[u8] = b"\xff\xd8\xff\xe0\x00\x10JFIF";
pub const GIF: &[u8] = b"GIF89a\x01\x00";
pub const PDF: &[u8] = b"%PDF-1.7\n%";
pub const MP3: &[u8] = b"ID3\x04\x00\x00\x00\x00";
pub const TEXT: &[u8] = b"just some text\n";

/// The plan.py expected-magic table (extension, hex prefixes).
pub fn expected_table() -> Vec<(String, Vec<String>)> {
    let t: &[(&str, &[&str])] = &[
        (".exe", &["4d5a"]),
        (".dll", &["4d5a"]),
        (".jar", &["504b0304", "504b0506", "504b0708"]),
        (".zip", &["504b0304", "504b0506", "504b0708"]),
        (".class", &["cafebabe"]),
        (".png", &["89504e47"]),
        (".jpg", &["ffd8ff"]),
        (".jpeg", &["ffd8ff"]),
        (".gif", &["47494638"]),
        (".pdf", &["25504446"]),
        (".mp3", &["494433", "fffb", "fff3", "fff2", "fffa"]),
    ];
    t.iter().map(|(e, p)| (e.to_string(), p.iter().map(|s| s.to_string()).collect())).collect()
}

/// splitmix64: tiny deterministic generator.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    pub fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len() as u64) as usize]
    }
}

/// Header that a genuine file with this extension starts with.
pub fn header_for(ext: &str) -> &'static [u8] {
    match ext {
        "exe" | "dll" | "pyd" => MZ,
        "jar" | "zip" | "docx" | "xlsx" => ZIP,
        "class" => CLASS,
        "png" => PNG,
        "jpg" | "jpeg" => JPG,
        "gif" => GIF,
        "pdf" => PDF,
        "mp3" => MP3,
        _ => TEXT,
    }
}

pub struct Builder {
    rng: Rng,
    pub files: usize,
    pub dirs: usize,
}

impl Builder {
    pub fn new(seed: u64) -> Self {
        Self { rng: Rng::new(seed), files: 0, dirs: 0 }
    }

    pub fn file(&mut self, path: &Path, header: &[u8]) {
        if let Some(parent) = path.parent() {
            if !parent.exists() {
                fs::create_dir_all(parent).unwrap();
                self.dirs += 1;
            }
        }
        let pad = self.rng.below(600) as usize;
        let mut data = Vec::with_capacity(header.len() + pad);
        data.extend_from_slice(header);
        data.extend((0..pad).map(|i| (i as u8).wrapping_mul(31)));
        fs::write(path, data).unwrap();
        self.files += 1;
    }

    /// `n` files with extensions drawn from `exts` under `dir`, spread over
    /// `subdirs` sub folders (0 = all directly in `dir`).
    pub fn spread(&mut self, dir: &Path, n: usize, exts: &[&str], subdirs: usize, prefix: &str) {
        for i in 0..n {
            let ext = *self.rng.pick(exts);
            let sub = if subdirs == 0 { dir.to_path_buf() } else { dir.join(format!("{prefix}{}", self.rng.below(subdirs as u64))) };
            let name = if ext.is_empty() { format!("{prefix}{i:05x}{:08x}", self.rng.next() as u32) } else { format!("{prefix}{i}.{ext}") };
            let header = header_for(ext);
            self.file(&sub.join(name), header);
        }
    }
}

/// Planted disguised files: (path relative to the profile, header, size
/// override). Kept outside skipped trees except the last one.
pub fn planted() -> Vec<(&'static str, &'static [u8], Option<u64>)> {
    vec![
        ("Downloads/hitbox.mp3", MZ, None),
        ("Downloads/Telegram Desktop/autobuy.png", MZ, None),
        ("Downloads/a/b/c/loader.pdf", CLASS, None),
        ("Downloads/notreally.exe", TEXT, None),
        ("Desktop/song.mp3", ZIP, None),
        ("Documents/My Games/cfg/config.png", MZ, None),
        ("Documents/x.dll", ZIP, None),
        ("Documents/Office/report.jpg", MZ, Some(9_400_174)),
        ("OneDrive/Desktop/wallpaper.jpg", MZ, None),
        ("AppData/Roaming/.minecraft/screenshots/2024-01-01_12.00.00.png", MZ, None),
        ("AppData/Roaming/.minecraft/mods/sodium-extra.jar", MZ, None),
        ("AppData/Roaming/.minecraft/resourcepacks/pack.zip", CLASS, None),
        // Inside a dependency tree that the server's skip list prunes.
        ("Documents/Projects/web0/node_modules/left-pad/dist/hitbox.png", MZ, None),
    ]
}

/// Builds the synthetic profile under `root` (`scale` 1.0 = about 55 000
/// files). Returns the number of files written.
pub fn build_profile(root: &Path, scale: f64) -> usize {
    let n = |x: usize| ((x as f64 * scale).round() as usize).max(1);
    let mut b = Builder::new(0x5eed_f11e);
    let dl = root.join("Downloads");
    let dl_exts = ["exe", "exe", "zip", "zip", "jar", "png", "png", "jpg", "pdf", "pdf", "mp3", "txt", "docx", "mp4", "msi", "iso", "rar", "7z", "torrent", "html"];
    b.spread(&dl, n(2500), &dl_exts, 0, "dl");
    b.spread(&dl.join("Telegram Desktop"), n(900), &dl_exts, 0, "tg");
    b.spread(&dl.join("Compressed"), n(600), &dl_exts, 12, "c");
    b.spread(&root.join("Desktop"), n(300), &["lnk", "lnk", "png", "txt", "exe", "url", "jpg"], 0, "d");
    b.spread(&root.join("OneDrive/Desktop"), n(400), &["lnk", "png", "jpg", "docx", "pdf", "txt"], 3, "o");

    let docs = root.join("Documents");
    for year in 2019..2025 {
        b.spread(&docs.join(format!("Photos/{year}")), n(1300), &["jpg", "jpg", "jpg", "png", "jpeg", "gif", "mp4"], 12, "m");
    }
    for p in 0..3 {
        let proj = docs.join(format!("Projects/web{p}"));
        b.file(&proj.join("package.json"), b"{}");
        b.spread(&proj.join("src"), n(200), &["js", "ts", "css", "png", "svg", "json"], 6, "s");
        for k in 0..n(300) {
            let pkg = proj.join(format!("node_modules/pkg{k}"));
            b.spread(&pkg, 20, &["js", "js", "js", "json", "md", "ts", "map", "png", "gif", "txt"], 0, "f");
            b.spread(&pkg.join("dist"), 4, &["js", "exe", "node", "dll"], 0, "b");
        }
        b.file(&proj.join(".git/HEAD"), b"ref: refs/heads/main\n");
        b.spread(&proj.join(".git/objects"), n(1500), &[""], 256, "");
    }
    let tool = docs.join("Projects/tool");
    b.file(&tool.join("Cargo.toml"), b"[package]\n");
    b.file(&tool.join("target/CACHEDIR.TAG"), b"Signature: 8a477f597d28d172789f06886806bc55\n");
    b.spread(&tool.join("target/debug/deps"), n(1500), &["rlib", "d", "exe", "dll", "pdb", "o", "rmeta"], 0, "t");
    let venv = docs.join("Projects/py/.venv");
    b.file(&venv.join("pyvenv.cfg"), b"home = C:\\Python\n");
    b.spread(&venv.join("Lib/site-packages"), n(2500), &["py", "py", "py", "pyc", "pyd", "dll", "exe", "txt", "png"], 60, "sp");
    b.spread(&docs.join("My Games"), n(300), &["ini", "sav", "png", "txt", "cfg"], 6, "g");
    b.spread(&docs.join("Office"), n(1500), &["pdf", "docx", "xlsx", "txt", "pptx", "jpg"], 10, "of");

    let mc = root.join("AppData/Roaming/.minecraft");
    b.spread(&mc.join("assets/objects"), n(3000), &[""], 256, "");
    b.spread(&mc.join("assets/indexes"), 8, &["json"], 0, "i");
    for v in ["1.8.9", "1.12.2", "1.16.5", "1.20.1", "1.21.4"] {
        b.file(&mc.join(format!("versions/{v}/{v}.jar")), ZIP);
        b.file(&mc.join(format!("versions/{v}/{v}.json")), b"{}");
    }
    b.spread(&mc.join("mods"), n(80), &["jar"], 0, "mod");
    b.spread(&mc.join("resourcepacks"), n(25), &["zip"], 0, "rp");
    b.spread(&mc.join("screenshots"), n(600), &["png"], 0, "shot");
    b.spread(&mc.join("logs"), n(50), &["gz", "log"], 0, "log");
    b.spread(&mc.join("saves/World/region"), n(200), &["mca"], 0, "r");
    b.spread(&mc.join("libraries/org/lwjgl/lwjgl/3.3.1"), n(40), &["jar"], 0, "lib");

    for (rel, header, size) in planted() {
        let p = root.join(rel);
        b.file(&p, header);
        if let Some(sz) = size {
            // Sparse: only the header occupies disk space.
            fs::OpenOptions::new().write(true).open(&p).unwrap().set_len(sz).unwrap();
        }
    }
    b.files
}

/// Server-style roots (Windows separators, `%ENV%` variables) for a profile
/// whose `USERPROFILE` / `APPDATA` point into the synthetic tree.
pub fn set_profile_env(root: &Path) {
    std::env::set_var("USERPROFILE", root);
    std::env::set_var("APPDATA", root.join("AppData/Roaming"));
}

pub fn profile_dir(name: &str) -> PathBuf {
    if let Ok(dir) = std::env::var("QUIRK_BENCH_DIR") {
        return PathBuf::from(dir).join(name);
    }
    std::env::temp_dir().join(format!("quirk-{name}-{}", std::process::id()))
}
