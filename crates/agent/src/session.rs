//! Encrypted session with the server over HTTP(S).

use std::time::Duration;

use quirk_proto::crypto::{self, ClientHandshake, SessionId, SessionKeys};
use quirk_proto::msg::{self, ClientHello, ClientMsg, ServerHello, ServerMsg};

const MAX_BODY: u64 = 32 << 20;
/// Backoff schedule for retrying a request after a network failure (~60 s).
const RETRY_DELAYS: [u64; 8] = [1, 2, 3, 5, 8, 10, 15, 15];

pub enum PostError {
    /// Transport failure: safe to retry with the identical body.
    Network(String),
    /// The server answered with an error status.
    Status(u16, String),
}

impl std::fmt::Display for PostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PostError::Network(e) => write!(f, "network error: {e}"),
            PostError::Status(c, body) if body.is_empty() => write!(f, "server error {c}"),
            PostError::Status(c, body) => write!(f, "server error {c}: {body}"),
        }
    }
}

/// HTTP(S) client for one server. `base` is the API base URL (for example
/// `https://check.arbuz.lol/api`); requests go to `{base}/agent/...`.
pub struct Transport {
    agent: ureq::Agent,
    base: String,
}

impl Transport {
    pub fn new(base: &str) -> Self {
        let tls = ureq::tls::TlsConfig::builder()
            // OS trust store (Windows certificate store); TLS-intercepting
            // antivirus roots keep working. The payload is end-to-end
            // encrypted on top of TLS anyway.
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .build();
        let config = ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(15)))
            .timeout_send_request(Some(Duration::from_secs(180)))
            .timeout_send_body(Some(Duration::from_secs(180)))
            .timeout_recv_response(Some(Duration::from_secs(180)))
            .timeout_recv_body(Some(Duration::from_secs(180)))
            .user_agent(format!("quirk-agent/{}", env!("CARGO_PKG_VERSION")))
            // Non-2xx answers are inspected below instead of becoming errors.
            .http_status_as_error(false)
            .tls_config(tls)
            .build();
        Self { agent: ureq::Agent::new_with_config(config), base: base.trim_end_matches('/').to_string() }
    }

    fn post(&self, path: &str, body: &[u8]) -> Result<Vec<u8>, PostError> {
        let url = format!("{}{}", self.base, path);
        let resp = self
            .agent
            .post(&url)
            .header("Content-Type", "application/octet-stream")
            .send(body)
            .map_err(|e| PostError::Network(e.to_string()))?;
        Self::read(resp)
    }

    fn get(&self, path: &str) -> Result<Vec<u8>, PostError> {
        let url = format!("{}{}", self.base, path);
        let resp = self.agent.get(&url).call().map_err(|e| PostError::Network(e.to_string()))?;
        Self::read(resp)
    }

    fn read(mut resp: ureq::http::Response<ureq::Body>) -> Result<Vec<u8>, PostError> {
        let code = resp.status().as_u16();
        let bytes = resp
            .body_mut()
            .with_config()
            .limit(MAX_BODY)
            .read_to_vec()
            .map_err(|e| PostError::Network(e.to_string()))?;
        if code == 200 {
            return Ok(bytes);
        }
        let text: String = String::from_utf8_lossy(&bytes).chars().filter(|c| !c.is_control()).take(300).collect();
        Err(PostError::Status(code, text.trim().to_string()))
    }

    /// Posts with retries on network failures and gateway errors, always
    /// re-sending the identical body (the server de-duplicates replays).
    pub fn post_retry(&self, path: &str, body: &[u8], on_retry: impl FnMut(u32, &str)) -> Result<Vec<u8>, PostError> {
        Self::retry(|| self.post(path, body), on_retry)
    }

    /// Fetches the server public key (`GET {base}/agent/pubkey`, base64
    /// text) for copies that were not downloaded through the site. The
    /// caller only allows this over HTTPS (see `config::key_fetch_allowed`).
    pub fn fetch_server_key(&self, on_retry: impl FnMut(u32, &str)) -> Result<[u8; 32], SessionError> {
        let body = Self::retry(|| self.get("/agent/pubkey"), on_retry)?;
        let text = std::str::from_utf8(&body).map_err(|_| SessionError::Identity)?;
        quirk_proto::b64::decode_32(text.trim()).ok_or(SessionError::Identity)
    }

    fn retry(mut send: impl FnMut() -> Result<Vec<u8>, PostError>, mut on_retry: impl FnMut(u32, &str)) -> Result<Vec<u8>, PostError> {
        let mut attempt = 0u32;
        loop {
            match send() {
                Ok(b) => return Ok(b),
                Err(e) => {
                    let retryable = match &e {
                        PostError::Network(_) => true,
                        PostError::Status(c, _) => matches!(c, 502..=504),
                    };
                    if !retryable || attempt as usize >= RETRY_DELAYS.len() {
                        return Err(e);
                    }
                    on_retry(attempt + 1, &e.to_string());
                    std::thread::sleep(Duration::from_secs(RETRY_DELAYS[attempt as usize]));
                    attempt += 1;
                }
            }
        }
    }
}

/// Why a session request failed, so the window can explain it.
#[derive(Debug)]
pub enum SessionError {
    /// Network failure that persisted through all retries (connection
    /// refused, DNS, timeout, TLS).
    Network(String),
    /// The server answered with an error status (and a short text).
    Status(u16, String),
    /// The reply could not be authenticated with the server key: this copy
    /// of the agent does not belong to this server.
    Identity,
    /// Malformed message or a local I/O problem.
    Protocol(String),
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::Network(e) => write!(f, "network error: {e}"),
            SessionError::Status(c, t) if t.is_empty() => write!(f, "server error {c}"),
            SessionError::Status(c, t) => write!(f, "server error {c}: {t}"),
            SessionError::Identity => write!(f, "server identity check failed (wrong server key?)"),
            SessionError::Protocol(e) => write!(f, "{e}"),
        }
    }
}

impl From<PostError> for SessionError {
    fn from(e: PostError) -> Self {
        match e {
            PostError::Network(e) => SessionError::Network(e),
            PostError::Status(c, t) => SessionError::Status(c, t),
        }
    }
}

pub struct Accepted {
    pub heartbeat_secs: u32,
    pub challenge: Option<msg::BinaryChallenge>,
}

pub struct Session {
    transport: Transport,
    keys: SessionKeys,
    sid: SessionId,
    seq: u64,
}

pub enum HelloOutcome {
    Accepted(Session, Accepted),
    Rejected(String),
}

impl Session {
    pub fn handshake(transport: Transport, server_pk: [u8; 32], hello: &ClientHello) -> Result<HelloOutcome, SessionError> {
        let (hs, body) = ClientHandshake::start(server_pk, &msg::encode(hello)).map_err(|_| SessionError::Identity)?;
        let reply = transport.post_retry("/agent/hello", &body, crate::ui::retrying)?;
        let (keys, pt) = hs.finish(&reply).map_err(|_| SessionError::Identity)?;
        match msg::decode::<ServerHello>(&pt, msg::MAX_MESSAGE_BYTES).map_err(SessionError::Protocol)? {
            ServerHello::Rejected { reason } => Ok(HelloOutcome::Rejected(reason)),
            ServerHello::Accepted { session_id, heartbeat_secs, challenge, .. } => {
                let sid: SessionId = hex::decode(&session_id)
                    .ok()
                    .and_then(|v| v.try_into().ok())
                    .ok_or_else(|| SessionError::Protocol("malformed session id from server".into()))?;
                Ok(HelloOutcome::Accepted(
                    Session { transport, keys, sid, seq: 0 },
                    Accepted { heartbeat_secs: heartbeat_secs.max(2), challenge },
                ))
            }
        }
    }

    /// Sends one message and returns the server's reply.
    pub fn send(&mut self, m: &ClientMsg) -> Result<ServerMsg, SessionError> {
        self.seq += 1;
        let seq = self.seq;
        let body = crypto::seal_request(&self.keys, &self.sid, seq, &msg::encode(m));
        let resp = self.transport.post_retry("/agent/msg", &body, crate::ui::retrying)?;
        let pt = crypto::open_response(&self.keys, &self.sid, seq, &resp)
            .map_err(|_| SessionError::Protocol("invalid response from server".into()))?;
        msg::decode::<ServerMsg>(&pt, msg::MAX_MESSAGE_BYTES).map_err(SessionError::Protocol)
    }
}
