//! End-to-end test of handshake, binary challenge, task loop and heartbeat
//! against a minimal in-process HTTP server speaking the quirk protocol.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use quirk_proto::crypto::{self, ServerHandshake, ServerIdentity, SessionKeys};
use quirk_proto::msg::{self, BinaryChallenge, ClientHello, ClientMsg, ServerHello, ServerMsg, Task, TaskResult, TaskSpec};
use sha2::{Digest, Sha256};

use crate::{runner, session};

#[derive(Default)]
struct State {
    keys: Option<SessionKeys>,
    sid: [u8; 16],
    last_seq: u64,
    challenge_ok: Option<bool>,
    results: Vec<String>,
    progress_msgs: usize,
    replays: usize,
    last_req: Vec<u8>,
    last_resp: Vec<u8>,
    drop_first_msg: bool,
}

fn read_request(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut r = BufReader::new(stream.try_clone().ok()?);
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let path = line.split_whitespace().nth(1)?.to_string();
    let mut len = 0usize;
    loop {
        let mut h = String::new();
        r.read_line(&mut h).ok()?;
        if h == "\r\n" || h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().ok()?;
            }
        }
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).ok()?;
    Some((path, body))
}

fn respond(stream: &mut TcpStream, code: u16, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {code} X\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}

fn handle(stream: &mut TcpStream, id: &ServerIdentity, st: &Arc<Mutex<State>>, exe: &[u8], tmpdir: &str) {
    let Some((path, body)) = read_request(stream) else { return };
    let mut s = st.lock().unwrap();
    match path.as_str() {
        "/api/agent/pubkey" => {
            let text = format!("{}\n", quirk_proto::b64::encode(&id.public_bytes()));
            respond(stream, 200, text.as_bytes());
        }
        "/api/agent/hello" => {
            let Ok((hs, pt)) = ServerHandshake::open_hello(id, &body) else {
                respond(stream, 400, b"bad handshake");
                return;
            };
            let hello: ClientHello = msg::decode(&pt, 1 << 20).unwrap();
            if hello.pin != "A8SJ3X" {
                respond(stream, 200, &hs.reject(&msg::encode(&ServerHello::Rejected { reason: "bad pin".into() })));
                return;
            }
            assert_eq!(hello.exe_sha256.len(), 64);
            s.sid = crypto::random_bytes::<16>();
            let challenge = BinaryChallenge { nonce: b"nonce".to_vec(), ranges: vec![(0, 4), (exe.len() as u64 - 3, 100)] };
            let reply = ServerHello::Accepted {
                session_id: hex::encode(s.sid),
                heartbeat_secs: 2,
                server_time_unix: 0,
                challenge: Some(challenge),
            };
            let (keys, out) = hs.reply(&msg::encode(&reply)).unwrap();
            s.keys = Some(keys);
            respond(stream, 200, &out);
        }
        "/api/agent/msg" => {
            let (sid, seq, ct) = crypto::parse_request(&body).unwrap();
            assert_eq!(sid, s.sid);
            let keys = s.keys.clone().unwrap();
            if seq == s.last_seq && body == s.last_req {
                s.replays += 1;
                let resp = s.last_resp.clone();
                respond(stream, 200, &resp);
                return;
            }
            assert!(seq > s.last_seq, "sequence must increase");
            let pt = crypto::open_request(&keys, &sid, seq, ct).unwrap();
            let m: ClientMsg = msg::decode(&pt, msg::MAX_MESSAGE_BYTES).unwrap();
            let reply = match m {
                ClientMsg::Challenge { digest_hex, file_size } => {
                    let mut h = Sha256::new();
                    h.update(b"nonce");
                    h.update(&exe[..4]);
                    h.update(&exe[exe.len() - 3..]);
                    s.challenge_ok = Some(digest_hex == hex::encode(h.finalize()) && file_size == exe.len() as u64);
                    ServerMsg::Task(Task {
                        id: 1,
                        label: "system".into(),
                        step: 1,
                        total: 2,
                        weights: vec![1.0, 2.0],
                        spec: TaskSpec::SystemInfo,
                        notices: vec![],
                    })
                }
                ClientMsg::Progress { .. } => {
                    s.progress_msgs += 1;
                    ServerMsg::Ack
                }
                ClientMsg::Result { task_id, result, .. } => {
                    s.results.push(format!("{task_id}:{}", result.kind().as_str()));
                    match (task_id, &result) {
                        (1, TaskResult::SystemInfo(_)) => ServerMsg::Task(Task {
                            id: 2,
                            label: "files".into(),
                            step: 2,
                            total: 2,
                            weights: vec![1.0, 2.0],
                            spec: TaskSpec::StatPaths(msg::StatPathsSpec { paths: vec![tmpdir.to_string()], hash_max_bytes: 0 }),
                            notices: vec![msg::Notice { code: "no_game".into(), text: "No game instance detected".into() }],
                        }),
                        _ => ServerMsg::Done { message: "ok".into(), notices: vec![] },
                    }
                }
                ClientMsg::TaskFailed { task_id, error, .. } => {
                    s.results.push(format!("{task_id}:failed:{error}"));
                    ServerMsg::Done { message: "ok".into(), notices: vec![] }
                }
                _ => ServerMsg::Ack,
            };
            let out = crypto::seal_response(&keys, &sid, seq, &msg::encode(&reply));
            s.last_seq = seq;
            s.last_req = body.clone();
            s.last_resp = out.clone();
            if s.drop_first_msg {
                // Simulate a lost response: process, then drop the connection.
                s.drop_first_msg = false;
                return;
            }
            respond(stream, 200, &out);
        }
        _ => respond(stream, 404, b"not found"),
    }
}

#[test]
fn full_session_against_mock_server() {
    let tmp = std::env::temp_dir().join(format!("quirk-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let exe_path = tmp.join("quirk-A8SJ3X.exe");
    let exe: Vec<u8> = (0..5000u32).map(|i| (i * 7 % 251) as u8).collect();
    std::fs::write(&exe_path, &exe).unwrap();

    let id = Arc::new(ServerIdentity::generate());
    let pk = id.public_bytes();
    let st = Arc::new(Mutex::new(State { drop_first_msg: true, ..Default::default() }));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    {
        let (id, st, exe, tmpdir) = (id.clone(), st.clone(), exe.clone(), tmp.display().to_string());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                handle(&mut stream, &id, &st, &exe, &tmpdir);
            }
        });
    }

    let hello = ClientHello {
        protocol: quirk_proto::PROTOCOL_VERSION,
        agent_version: "test".into(),
        pin: "A8SJ3X".into(),
        download_token: None,
        exe_sha256: crate::util::sha256_file(&exe_path).unwrap(),
        exe_size: exe.len() as u64,
        exe_name: "quirk-A8SJ3X.exe".into(),
        pid: 1,
        client_time_unix: 0,
        hostname: "h".into(),
        username: "u".into(),
        machine_guid: "g".into(),
        elevated: false,
    };
    // The agent is configured with the API base; the server serves
    // `/api/agent/...` behind it (no doubled `/api`).
    let base = format!("http://{addr}/api/");
    assert!(crate::config::key_fetch_allowed(&base));
    let t = session::Transport::new(&base);
    assert_eq!(t.fetch_server_key(|_, _| {}).ok(), Some(pk), "key served at {{base}}/agent/pubkey");
    let (sess, acc) = match session::Session::handshake(t, pk, &hello).unwrap() {
        session::HelloOutcome::Accepted(s, a) => (s, a),
        session::HelloOutcome::Rejected(r) => panic!("rejected: {r}"),
    };
    let out = runner::run(sess, acc, &exe_path).unwrap();
    assert!(matches!(out, runner::Outcome::Done));
    let s = st.lock().unwrap();
    assert_eq!(s.challenge_ok, Some(true));
    assert_eq!(s.results, vec!["1:system_info", "2:stat_paths"]);
    assert_eq!(s.replays, 1, "lost response must be recovered by an identical replay");
    drop(s);

    // Wrong PIN → authenticated rejection.
    let t = session::Transport::new(&base);
    let bad = ClientHello { pin: "ZZZZZZ".into(), ..hello };
    match session::Session::handshake(t, pk, &bad).unwrap() {
        session::HelloOutcome::Rejected(r) => assert_eq!(r, "bad pin"),
        _ => panic!("expected rejection"),
    }
    // Wrong server key → identity check fails.
    let t = session::Transport::new(&base);
    let other = ServerIdentity::generate().public_bytes();
    assert!(session::Session::handshake(t, other, &bad).is_err());
    // A base without the `/api` prefix hits nothing: no silent fallback.
    let t = session::Transport::new(&format!("http://{addr}"));
    assert!(matches!(t.fetch_server_key(|_, _| {}), Err(session::SessionError::Status(404, _))));
    let _ = std::fs::remove_dir_all(&tmp);
}
