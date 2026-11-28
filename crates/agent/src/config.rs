//! Agent configuration: embedded slot (patched per download by the server),
//! then command-line flags / file name / compile-time defaults / prompt.
//! The server URL is the API base: endpoints are `{base}/agent/hello` etc.

use quirk_proto::embed::{self, EmbedPayload, MARKER_LEN, SLOT_SIZE};
use quirk_proto::{b64, pin};

/// The per-download slot. Initialised with the marker followed by zeros; the
/// server patches the bytes after the marker in each downloaded copy.
#[repr(C, align(16))]
struct Slot([u8; SLOT_SIZE]);

const fn slot_init() -> [u8; SLOT_SIZE] {
    let mut b = [0u8; SLOT_SIZE];
    let mut i = 0;
    while i < MARKER_LEN {
        b[i] = embed::MARKER[i];
        i += 1;
    }
    b
}

#[used]
static SLOT: Slot = Slot(slot_init());

/// Reads the slot with volatile loads so the compiler can't constant-fold
/// the (patched at download time) contents.
fn read_slot() -> Vec<u8> {
    let base = SLOT.0.as_ptr();
    (0..SLOT_SIZE).map(|i| unsafe { std::ptr::read_volatile(base.add(i)) }).collect()
}

/// Decodes the slot (`marker | len u16 LE | JSON payload`) without
/// referencing any other `embed` code. Note: the server requires the marker
/// to occur exactly once in the binary, which holds for release builds
/// (unused proto code is discarded); debug builds may carry a second copy.
pub fn embedded() -> Option<EmbedPayload> {
    let slot = read_slot();
    let len = u16::from_le_bytes([slot[MARKER_LEN], slot[MARKER_LEN + 1]]) as usize;
    if len == 0 || MARKER_LEN + 2 + len > SLOT_SIZE {
        return None;
    }
    serde_json::from_slice(&slot[MARKER_LEN + 2..MARKER_LEN + 2 + len]).ok()
}

/// API base of the check server (endpoints are `{base}/agent/...`). Builds
/// can point elsewhere with `QUIRK_SERVER_URL`, runs with `--server`.
pub const DEFAULT_SERVER: &str = match option_env!("QUIRK_SERVER_URL") {
    Some(url) => url,
    None => "https://check.arbuz.lol/api",
};

#[derive(Debug, Clone)]
pub struct Config {
    pub pin: String,
    pub token: Option<String>,
    /// API base URL without a trailing slash.
    pub server_url: String,
    /// Server public key. `None` only for copies not downloaded through the
    /// site and run without `--pubkey`: the key is then fetched from
    /// `{base}/agent/pubkey`, which [`key_fetch_allowed`] limits to HTTPS.
    pub server_pk: Option<[u8; 32]>,
    pub patched: bool,
}

/// Whether the server key may be fetched from `url`: only over HTTPS, or
/// plain HTTP to this machine for development.
pub fn key_fetch_allowed(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("https://") {
        return !rest.is_empty();
    }
    let Some(rest) = lower.strip_prefix("http://") else { return false };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    let host = authority.rsplit_once(':').map_or(authority, |(h, port)| {
        if port.chars().all(|c| c.is_ascii_digit()) {
            h
        } else {
            authority
        }
    });
    matches!(host, "127.0.0.1" | "localhost")
}

#[derive(Default, Debug)]
pub struct Args {
    pub server: Option<String>,
    pub pubkey: Option<String>,
    pub pin: Option<String>,
    pub no_wait: bool,
    pub help: bool,
    pub version: bool,
}

pub const USAGE: &str = "\
quirk - Minecraft screenshare agent

Run the file you downloaded with your PIN (quirk-XXXXXX.exe) and keep the
window open until it says the scan is finished.

Options (normally not needed):
  --pin <PIN>          PIN given by the moderator (6 characters)
  --server <URL>       server API base URL (default https://check.arbuz.lol/api)
  --pubkey <BASE64>    server public key (fetched over HTTPS when omitted)
  --no-wait            do not wait for Enter before exiting
  -h, --help           show this help
  -V, --version        show the version
";

pub fn parse_args(it: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut a = Args::default();
    let mut it = it.into_iter();
    while let Some(arg) = it.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let mut value = |name: &str| -> Result<String, String> {
            inline.clone().or_else(|| it.next()).ok_or_else(|| format!("{name} needs a value"))
        };
        match flag.as_str() {
            "--server" => a.server = Some(value("--server")?),
            "--pubkey" => a.pubkey = Some(value("--pubkey")?),
            "--pin" => a.pin = Some(value("--pin")?),
            "--no-wait" => a.no_wait = true,
            "-h" | "--help" | "/?" => a.help = true,
            "-V" | "--version" => a.version = true,
            other => return Err(format!("unknown option {other}")),
        }
    }
    Ok(a)
}

/// Why the configuration could not be resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// The server URL is not an `http://` or `https://` URL.
    NoServer,
    /// `--pubkey` is invalid, or it is missing and the server key can't be
    /// fetched safely (plain HTTP to another machine).
    NoServerKey,
    /// The embedded slot is damaged.
    Corrupt,
    /// `--pin` differs from the PIN this copy was downloaded for.
    WrongPin,
    /// A PIN was given but is not 6 letters/digits.
    InvalidPin,
    /// No PIN anywhere and none was entered.
    NoPin,
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ConfigError::NoServer => "the server address is not a valid http:// or https:// URL (--server)",
            ConfigError::NoServerKey => "the server key is invalid, or it can't be fetched safely over plain HTTP; use an https:// server or pass --pubkey",
            ConfigError::Corrupt => "this copy of quirk is damaged; download it again",
            ConfigError::WrongPin => "this agent was downloaded for a different PIN",
            ConfigError::InvalidPin => "invalid PIN: it must be 6 letters/digits",
            ConfigError::NoPin => "no PIN entered",
        })
    }
}

/// Resolves configuration. `prompt_pin` is called only when no PIN is known.
pub fn resolve(args: &Args, exe_name: &str, prompt_pin: impl FnOnce() -> Option<String>) -> Result<Config, ConfigError> {
    if let Some(p) = embedded() {
        let pk = b64::decode_32(&p.pk).ok_or(ConfigError::Corrupt)?;
        let pin = pin::normalize(&p.pin).ok_or(ConfigError::Corrupt)?;
        if let Some(cli) = &args.pin {
            if pin::normalize(cli).as_deref() != Some(pin.as_str()) {
                return Err(ConfigError::WrongPin);
            }
        }
        let server_url = p.url.trim().trim_end_matches('/').to_string();
        return Ok(Config { pin, token: Some(p.token), server_url, server_pk: Some(pk), patched: true });
    }

    let server_url = args.server.as_deref().unwrap_or(DEFAULT_SERVER).trim().trim_end_matches('/').to_string();
    let lower = server_url.to_ascii_lowercase();
    let rest = lower.strip_prefix("https://").or_else(|| lower.strip_prefix("http://"));
    if rest.is_none_or(|r| r.is_empty() || r.starts_with('/')) {
        return Err(ConfigError::NoServer);
    }
    let pk_b64 = args.pubkey.clone().or_else(|| option_env!("QUIRK_SERVER_PUBKEY").map(str::to_string));
    let server_pk = match pk_b64 {
        Some(k) => Some(b64::decode_32(k.trim()).ok_or(ConfigError::NoServerKey)?),
        None if key_fetch_allowed(&server_url) => None,
        None => return Err(ConfigError::NoServerKey),
    };

    let pin = match args.pin.as_deref() {
        Some(p) => pin::normalize(p).ok_or(ConfigError::InvalidPin)?,
        None => match pin::from_file_name(exe_name) {
            Some(p) => p,
            None => {
                let entered = prompt_pin().ok_or(ConfigError::NoPin)?;
                pin::normalize(&entered).ok_or(ConfigError::InvalidPin)?
            }
        },
    };
    Ok(Config { pin, token: None, server_url, server_pk, patched: false })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_unpatched_in_tests() {
        assert!(embedded().is_none());
        let s = read_slot();
        assert_eq!(&s[..MARKER_LEN], &embed::MARKER);
    }

    #[test]
    fn args_and_resolution() {
        let a = parse_args(["--server=http://x".into(), "--pubkey".into(), b64::encode(&[7u8; 32]), "--no-wait".into()]).unwrap();
        assert!(a.no_wait);
        let c = resolve(&a, "quirk-A8SJ3X.exe", || None).unwrap();
        assert_eq!(c.pin, "A8SJ3X");
        assert_eq!(c.server_url, "http://x");
        assert!(!c.patched);
        let c = resolve(&a, "quirk.exe", || Some("b2c3d4".into())).unwrap();
        assert_eq!(c.pin, "B2C3D4");
        assert!(resolve(&a, "quirk.exe", || Some("bad".into())).is_err());
        assert!(parse_args(["--bogus".into()]).is_err());
    }

    #[test]
    fn default_server_and_key_fetch() {
        let c = resolve(&Args::default(), "quirk-A8SJ3X.exe", || None).unwrap();
        assert_eq!(c.server_url, DEFAULT_SERVER.trim_end_matches('/'));
        if option_env!("QUIRK_SERVER_PUBKEY").is_none() {
            assert!(c.server_pk.is_none(), "unpatched copy fetches the key");
            let insecure = Args { server: Some("http://check.example.com/api".into()), ..Args::default() };
            assert_eq!(resolve(&insecure, "quirk-A8SJ3X.exe", || None).unwrap_err(), ConfigError::NoServerKey);
            let dev = Args { server: Some("http://127.0.0.1:8000/api/".into()), ..Args::default() };
            let c = resolve(&dev, "quirk-A8SJ3X.exe", || None).unwrap();
            assert_eq!(c.server_url, "http://127.0.0.1:8000/api");
            assert!(c.server_pk.is_none());
        }
        let bad = Args { server: Some("ftp://x".into()), ..Args::default() };
        assert_eq!(resolve(&bad, "quirk-A8SJ3X.exe", || None).unwrap_err(), ConfigError::NoServer);
        let bad_key = Args { pubkey: Some("nope".into()), ..Args::default() };
        assert_eq!(resolve(&bad_key, "quirk-A8SJ3X.exe", || None).unwrap_err(), ConfigError::NoServerKey);
    }

    #[test]
    fn key_fetch_policy() {
        assert!(key_fetch_allowed("https://check.arbuz.lol/api"));
        assert!(key_fetch_allowed("HTTPS://check.arbuz.lol/api"));
        assert!(key_fetch_allowed("http://127.0.0.1:8000/api"));
        assert!(key_fetch_allowed("http://localhost/api"));
        assert!(key_fetch_allowed("http://localhost"));
        assert!(!key_fetch_allowed("http://check.arbuz.lol/api"));
        assert!(!key_fetch_allowed("http://127.0.0.1.evil.com/api"));
        assert!(!key_fetch_allowed("http://localhost@evil.com/api"));
        assert!(!key_fetch_allowed("http://localhost:80@evil.com"));
        assert!(!key_fetch_allowed("ftp://localhost"));
        assert!(!key_fetch_allowed("https://"));
    }
}
