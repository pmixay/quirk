//! quirk agent: collects raw forensic data for a Minecraft screenshare check
//! and sends it, encrypted, to the moderator's server. It holds no cheat
//! signatures and shows no results — the server decides everything.

// Non-Windows builds exist only for development and tests; many Windows-only
// code paths are compiled but unused there.
#![cfg_attr(not(windows), allow(dead_code))]

mod config;
#[cfg(test)]
mod e2e_tests;
mod fswalk;
mod progress;
mod runner;
mod session;
mod tasks;
mod ui;
mod util;
#[cfg(windows)]
mod win;

use std::path::PathBuf;
use std::process::ExitCode;

use quirk_proto::msg::ClientHello;
use quirk_proto::PROTOCOL_VERSION;

fn main() -> ExitCode {
    ui::init();
    let args = match config::parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}\n\n{}", config::USAGE);
            return ExitCode::from(2);
        }
    };
    if args.help {
        println!("{}", config::USAGE);
        return ExitCode::SUCCESS;
    }
    if args.version {
        println!("quirk {} (protocol {PROTOCOL_VERSION})", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let no_wait = args.no_wait;
    let code = match run(&args) {
        Ok(true) => {
            ui::finished();
            ExitCode::SUCCESS
        }
        Ok(false) => ExitCode::from(3),
        Err(e) => {
            ui::error(&e);
            ExitCode::FAILURE
        }
    };
    ui::wait_enter(no_wait);
    code
}

/// Returns `Ok(true)` when the scan completed, `Ok(false)` when it was
/// stopped (by the server or the player).
fn run(args: &config::Args) -> Result<bool, String> {
    let exe: PathBuf = std::env::current_exe().map_err(|e| format!("cannot locate own executable: {e}"))?;
    let exe_name = exe.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let cfg = config::resolve(args, &exe_name, ui::prompt_pin)?;
    ui::header(&cfg.pin, &cfg.server_url);
    if !cfg.patched {
        ui::println("  (agent not downloaded through the server: using command-line configuration)");
    }

    let (exe_sha256, exe_size) = {
        let size = std::fs::metadata(&exe).map(|m| m.len()).unwrap_or(0);
        (util::sha256_file(&exe).map_err(|e| format!("cannot read own executable: {e}"))?, size)
    };
    let (hostname, username, machine_guid, elevated) = tasks::system::identity();
    if !elevated && cfg!(windows) {
        ui::println("  Warning: not running as administrator — the check will be incomplete.");
    }
    let hello = ClientHello {
        protocol: PROTOCOL_VERSION,
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        pin: cfg.pin.clone(),
        download_token: cfg.token.clone(),
        exe_sha256,
        exe_size,
        exe_name,
        pid: std::process::id(),
        client_time_unix: util::now_unix(),
        hostname,
        username,
        machine_guid,
        elevated,
    };

    ui::println("  Connecting...");
    let transport = session::Transport::new(&cfg.server_url);
    let (session, accepted) = match session::Session::handshake(transport, cfg.server_pk, &hello)? {
        session::HelloOutcome::Accepted(s, a) => (s, a),
        session::HelloOutcome::Rejected(reason) => return Err(format!("the server refused this check: {reason}")),
    };
    ui::println("  Connected. Checking your PC...");
    ui::println("");
    match runner::run(session, accepted, &exe)? {
        runner::Outcome::Done => Ok(true),
        runner::Outcome::Aborted(reason) => {
            ui::error(&format!("the check was stopped: {reason}"));
            Ok(false)
        }
    }
}
