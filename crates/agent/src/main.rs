//! quirk agent: collects raw forensic data for a Minecraft screenshare check
//! and sends it, encrypted, to the moderator's server. It holds no cheat
//! signatures and shows no results: the server decides everything.
//!
//! Windows builds are a GUI application (progress window, PIN entry when the
//! PIN is unknown) that only runs elevated. Other builds keep a console UI
//! for development and end-to-end tests.

#![cfg_attr(windows, windows_subsystem = "windows")]
// Non-Windows builds exist only for development and tests; many Windows-only
// code paths are compiled but unused there.
#![cfg_attr(not(windows), allow(dead_code))]

mod config;
#[cfg(not(windows))]
mod console;
#[cfg(test)]
mod e2e_tests;
mod fswalk;
mod pe;
#[cfg(windows)]
mod gui;
mod progress;
mod runner;
mod session;
mod tasks;
mod ui;
mod util;
#[cfg(windows)]
mod win;

use std::process::ExitCode;

use quirk_proto::msg::ClientHello;
use quirk_proto::PROTOCOL_VERSION;

/// How a scan ended when the session itself worked.
pub enum ScanEnd {
    Done,
    /// Stopped by the server (moderator revoked the PIN, timeout) or the player.
    Stopped(String),
}

pub enum ScanError {
    /// The server refused the hello (bad / used / expired PIN, ...).
    Rejected(String),
    /// The server could not be reached before the check started (retrying
    /// is safe: the PIN was not used yet).
    Unreachable(String),
    /// The connection broke during the check (partial results are on the
    /// server; a new attempt would be refused).
    ConnectionLost(String),
    /// The server's identity could not be verified: this copy does not
    /// belong to this server.
    Identity,
    /// The server answered with an error or an invalid message.
    Server(String),
    /// Unexpected local error.
    Failed(String),
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScanError::Rejected(r) => write!(f, "the server refused this check: {r}"),
            ScanError::Unreachable(e) => write!(f, "cannot reach the check server ({e})"),
            ScanError::ConnectionLost(e) => write!(f, "the connection to the check server was lost ({e})"),
            ScanError::Identity => write!(f, "this copy of quirk does not match the server; download it again"),
            ScanError::Server(e) | ScanError::Failed(e) => write!(f, "{e}"),
        }
    }
}

impl ScanError {
    fn from_session(e: session::SessionError, started: bool) -> Self {
        use session::SessionError as E;
        match e {
            E::Network(e) if started => ScanError::ConnectionLost(e),
            E::Network(e) => ScanError::Unreachable(e),
            E::Identity => ScanError::Identity,
            E::Status(..) | E::Protocol(_) => ScanError::Server(e.to_string()),
        }
    }
}

fn main() -> ExitCode {
    let args = match config::parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            // On Windows the window always opens and explains the problem.
            #[cfg(windows)]
            return gui::run(Err(e));
            #[cfg(not(windows))]
            {
                notify(&format!("{e}\n\n{}", config::USAGE), true);
                return ExitCode::from(2);
            }
        }
    };
    if args.help {
        notify(config::USAGE, false);
        return ExitCode::SUCCESS;
    }
    if args.version {
        notify(&format!("quirk {} (protocol {PROTOCOL_VERSION})", env!("CARGO_PKG_VERSION")), false);
        return ExitCode::SUCCESS;
    }
    #[cfg(windows)]
    {
        gui::run(Ok(args))
    }
    #[cfg(not(windows))]
    {
        console_main(args)
    }
}

fn notify(text: &str, error: bool) {
    #[cfg(windows)]
    gui::message_box(text, error);
    #[cfg(not(windows))]
    if error {
        eprintln!("{text}");
    } else {
        println!("{text}");
    }
}

/// File name of the running executable (carries the PIN: `quirk-A8SJ3X.exe`).
pub fn exe_name() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default()
}

#[cfg(not(windows))]
fn console_main(args: config::Args) -> ExitCode {
    let code = match config::resolve(&args, &exe_name(), console::prompt_pin) {
        Err(e) => {
            console::error(&e.to_string());
            ExitCode::FAILURE
        }
        Ok(cfg) => {
            console::header(&cfg.pin, &cfg.server_url);
            if !cfg.patched {
                console::println("  (not downloaded with a code: using the default server settings)");
            }
            match scan(&cfg) {
                Ok(ScanEnd::Done) => {
                    console::finished();
                    ExitCode::SUCCESS
                }
                Ok(ScanEnd::Stopped(reason)) => {
                    console::error(&format!("the check was stopped: {reason}"));
                    ExitCode::from(3)
                }
                Err(e) => {
                    console::error(&e.to_string());
                    ExitCode::FAILURE
                }
            }
        }
    };
    console::wait_enter(args.no_wait);
    code
}

/// Runs one complete check: hello, binary challenge, task loop.
pub fn scan(cfg: &config::Config) -> Result<ScanEnd, ScanError> {
    let exe = std::env::current_exe().map_err(|e| ScanError::Failed(format!("cannot locate own executable: {e}")))?;
    let exe_name = exe.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let exe_size = std::fs::metadata(&exe).map(|m| m.len()).unwrap_or(0);
    let exe_sha256 = util::sha256_file(&exe).map_err(|e| ScanError::Failed(format!("cannot read own executable: {e}")))?;
    let (hostname, username, machine_guid, elevated) = tasks::system::identity();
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

    ui::status("Connecting…");
    let transport = session::Transport::new(&cfg.server_url);
    let server_pk = match cfg.server_pk {
        Some(pk) => pk,
        // Copies not downloaded through the site learn the key over HTTPS
        // (config only leaves it unset for HTTPS or local servers).
        None => transport.fetch_server_key(ui::retrying).map_err(|e| ScanError::from_session(e, false))?,
    };
    let outcome = session::Session::handshake(transport, server_pk, &hello).map_err(|e| ScanError::from_session(e, false))?;
    let (session, accepted) = match outcome {
        session::HelloOutcome::Accepted(s, a) => (s, a),
        session::HelloOutcome::Rejected(reason) => return Err(ScanError::Rejected(reason)),
    };
    ui::status("Connected. Checking your PC…");
    match runner::run(session, accepted, &exe).map_err(|e| ScanError::from_session(e, true))? {
        runner::Outcome::Done => Ok(ScanEnd::Done),
        runner::Outcome::Aborted(reason) => Ok(ScanEnd::Stopped(reason)),
    }
}
