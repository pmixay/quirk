//! Windows resources for `quirk.exe`, compiled from one generated resource
//! script (rc.exe on MSVC, windres on GNU):
//! * icon group 1 — `assets/quirk.ico` (16–256 px), shown in Explorer, the
//!   taskbar and the window;
//! * the application manifest (`assets/quirk.manifest`, RT_MANIFEST 1):
//!   `requireAdministrator`, Common Controls v6, per-monitor v2 DPI awareness.
//!
//! Exactly one manifest ends up in the binary.

use std::path::{Path, PathBuf};

fn rc_path(p: &Path) -> String {
    // Resource-script string literal: escape backslashes (Windows paths).
    p.display().to_string().replace('\\', "\\\\")
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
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
