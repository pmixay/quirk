//! Encrypted session with the server over HTTP(S).

use std::io::Read;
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

pub struct Transport {
    agent: ureq::Agent,
    base: String,
}

impl Transport {
    pub fn new(base: &str) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            .timeout_read(Duration::from_secs(180))
            .timeout_write(Duration::from_secs(180))
            .user_agent(&format!("quirk-agent/{}", env!("CARGO_PKG_VERSION")))
            .build();
        Self { agent, base: base.trim_end_matches('/').to_string() }
    }

    fn post(&self, path: &str, body: &[u8]) -> Result<Vec<u8>, PostError> {
        let url = format!("{}{}", self.base, path);
        let resp = self.agent.post(&url).set("Content-Type", "application/octet-stream").send_bytes(body);
        match resp {
            Ok(r) => {
                let mut out = Vec::new();
                r.into_reader().take(MAX_BODY).read_to_end(&mut out).map_err(|e| PostError::Network(e.to_string()))?;
                Ok(out)
            }
            Err(ureq::Error::Status(code, r)) => {
                let text = r.into_string().unwrap_or_default();
                let text: String = text.chars().filter(|c| !c.is_control()).take(300).collect();
                Err(PostError::Status(code, text.trim().to_string()))
            }
            Err(ureq::Error::Transport(t)) => Err(PostError::Network(t.to_string())),
        }
    }

    /// Posts with retries on network failures and gateway errors, always
    /// re-sending the identical body (the server de-duplicates replays).
    pub fn post_retry(&self, path: &str, body: &[u8], mut on_retry: impl FnMut(u32, &str)) -> Result<Vec<u8>, PostError> {
        let mut attempt = 0u32;
        loop {
            match self.post(path, body) {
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
    pub fn handshake(transport: Transport, server_pk: [u8; 32], hello: &ClientHello) -> Result<HelloOutcome, String> {
        let (hs, body) = ClientHandshake::start(server_pk, &msg::encode(hello)).map_err(|e| e.to_string())?;
        let reply = transport
            .post_retry("/api/agent/hello", &body, crate::ui::retrying)
            .map_err(|e| e.to_string())?;
        let (keys, pt) = hs.finish(&reply).map_err(|_| "server identity check failed (wrong server key?)".to_string())?;
        match msg::decode::<ServerHello>(&pt, msg::MAX_MESSAGE_BYTES)? {
            ServerHello::Rejected { reason } => Ok(HelloOutcome::Rejected(reason)),
            ServerHello::Accepted { session_id, heartbeat_secs, challenge, .. } => {
                let sid: SessionId = hex::decode(&session_id)
                    .ok()
                    .and_then(|v| v.try_into().ok())
                    .ok_or("malformed session id from server")?;
                Ok(HelloOutcome::Accepted(
                    Session { transport, keys, sid, seq: 0 },
                    Accepted { heartbeat_secs: heartbeat_secs.max(2), challenge },
                ))
            }
        }
    }

    /// Sends one message and returns the server's reply.
    pub fn send(&mut self, m: &ClientMsg) -> Result<ServerMsg, String> {
        self.seq += 1;
        let seq = self.seq;
        let body = crypto::seal_request(&self.keys, &self.sid, seq, &msg::encode(m));
        let resp = self
            .transport
            .post_retry("/api/agent/msg", &body, crate::ui::retrying)
            .map_err(|e| e.to_string())?;
        let pt = crypto::open_response(&self.keys, &self.sid, seq, &resp).map_err(|_| "invalid response from server".to_string())?;
        msg::decode::<ServerMsg>(&pt, msg::MAX_MESSAGE_BYTES)
    }
}
