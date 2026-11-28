//! Embeds the Windows application manifest:
//! * `requireAdministrator` — the agent only runs elevated (memory forensics,
//!   BAM/USN/event log access need it; the agent also refuses to scan when
//!   the manifest is bypassed, e.g. with `__COMPAT_LAYER=RunAsInvoker`);
//! * Common Controls v6 (themed edit control) — part of the default manifest;
//! * per-monitor (v2) DPI awareness so the window is sharp on scaled displays.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=QUIRK_SERVER_URL");
    println!("cargo:rerun-if-env-changed=QUIRK_SERVER_PUBKEY");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        use embed_manifest::manifest::{DpiAwareness, ExecutionLevel};
        use embed_manifest::{embed_manifest, new_manifest};
        embed_manifest(
            new_manifest("quirk.agent")
                .dpi_awareness(DpiAwareness::PerMonitorV2)
                .requested_execution_level(ExecutionLevel::RequireAdministrator),
        )
        .expect("unable to embed manifest");
    }
}
