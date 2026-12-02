//! Windows resources for `quirk.exe`, compiled from one generated resource
//! script (rc.exe on MSVC, windres on GNU):
//! * icon group 1 — `assets/quirk.ico` (16–256 px), shown in Explorer, the
//!   taskbar and the window;
//! * the application manifest (`assets/quirk.manifest`, RT_MANIFEST 1):
//!   `requireAdministrator`, Common Controls v6, per-monitor v2 DPI awareness.
//!
//! Exactly one manifest ends up in the binary.
//!
//! It also embeds the JVM probe DLL (`quirk-jvmprobe`, built first; path from
//! `QUIRK_PROBE_DLL` or `<target>/<profile>/quirk_jvmprobe.dll`). Without it
//! the agent still builds and reports the probe as unavailable.

use std::path::{Path, PathBuf};

fn rc_path(p: &Path) -> String {
    // Resource-script string literal: escape backslashes (Windows paths).
    p.display().to_string().replace('\\', "\\\\")
}

/// Writes `OUT_DIR/jvmprobe.bin`: the probe DLL for Windows targets, empty otherwise.
fn embed_probe(out: &Path) {
    println!("cargo:rerun-if-env-changed=QUIRK_PROBE_DLL");
    println!("cargo:rerun-if-env-changed=QUIRK_REQUIRE_PROBE");
    let required = std::env::var_os("QUIRK_REQUIRE_PROBE").is_some();
    let mut bytes = Vec::new();
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        // OUT_DIR is somewhere below <target>/<profile> (the depth depends on
        // the cargo version's build-dir layout): take the first ancestor that
        // holds the DLL, else <profile> under the old layout for the message.
        let default = out
            .ancestors()
            .map(|p| p.join("quirk_jvmprobe.dll"))
            .find(|p| p.is_file())
            .or_else(|| out.ancestors().nth(3).map(|p| p.join("quirk_jvmprobe.dll")));
        let path = std::env::var_os("QUIRK_PROBE_DLL").map(PathBuf::from).or(default);
        if let Some(path) = path {
            println!("cargo:rerun-if-changed={}", path.display());
            match std::fs::read(&path) {
                Ok(b) => {
                    // The agent's embed slot marker must exist exactly once in quirk.exe.
                    assert!(!b.windows(16).any(|w| w == b"QUIRK-EMBED-SLOT"), "probe DLL contains the embed marker");
                    bytes = b;
                }
                Err(_) if required => panic!("JVM probe DLL not found at {} (QUIRK_REQUIRE_PROBE is set)", path.display()),
                Err(_) => println!(
                    "cargo:warning=JVM probe DLL not found at {}: build quirk-jvmprobe first (cargo build --release -p quirk-jvmprobe) or set QUIRK_PROBE_DLL",
                    path.display()
                ),
            }
        }
    }
    std::fs::write(out.join("jvmprobe.bin"), bytes).expect("write jvmprobe.bin");
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    embed_probe(&PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR")));
    println!("cargo:rerun-if-changed=assets/quirk.ico");
    println!("cargo:rerun-if-changed=assets/quirk.manifest");
    println!("cargo:rerun-if-env-changed=QUIRK_SERVER_URL");
    println!("cargo:rerun-if-env-changed=QUIRK_SERVER_PUBKEY");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let rc = out.join("quirk.rc");
    let script = format!(
        "1 ICON \"{icon}\"\n1 24 \"{manifest}\"\n",
        icon = rc_path(&dir.join("assets").join("quirk.ico")),
        manifest = rc_path(&dir.join("assets").join("quirk.manifest")),
    );
    std::fs::write(&rc, script).expect("write quirk.rc");
    embed_resource::compile(&rc, embed_resource::NONE)
        .manifest_required()
        .expect("compile Windows resources (icon + manifest)");
}
