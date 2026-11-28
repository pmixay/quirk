//! Embeds a Windows application manifest requesting administrator rights
//! (memory forensics, BAM/USN/event log access need elevation).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=QUIRK_SERVER_URL");
    println!("cargo:rerun-if-env-changed=QUIRK_SERVER_PUBKEY");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        use embed_manifest::manifest::ExecutionLevel;
        use embed_manifest::{embed_manifest, new_manifest};
        embed_manifest(
            new_manifest("quirk.agent")
                .requested_execution_level(ExecutionLevel::RequireAdministrator),
        )
        .expect("unable to embed manifest");
    }
}
