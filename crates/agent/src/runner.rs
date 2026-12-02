//! Task loop: answers the binary challenge, runs tasks, sends heartbeats.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use quirk_proto::msg::{BinaryChallenge, ClientMsg, ServerMsg, Task};
use sha2::{Digest, Sha256};

use crate::progress::{TaskCtx, USER_ABORT};
use crate::session::{Accepted, Session, SessionError};
use crate::{tasks, ui};

pub enum Outcome {
    Done,
    Aborted(String),
}

/// `sha256(nonce || exe[off..off+len] ...)`, ranges clamped to the file.
pub fn challenge_digest(exe: &Path, ch: &BinaryChallenge) -> std::io::Result<(String, u64)> {
    let mut f = std::fs::File::open(exe)?;
    let size = f.metadata()?.len();
    let mut h = Sha256::new();
    h.update(&ch.nonce);
    let mut buf = Vec::new();
    for &(off, len) in ch.ranges.iter().take(4096) {
        if off >= size {
            continue;
        }
        let len = (len as u64).min(size - off).min(64 << 20);
        f.seek(SeekFrom::Start(off))?;
        buf.clear();
        (&mut f).take(len).read_to_end(&mut buf)?;
        h.update(&buf);
    }
    Ok((hex::encode(h.finalize()), size))
}

pub fn run(session: Session, accepted: Accepted, exe: &Path) -> Result<Outcome, SessionError> {
    let session = Arc::new(Mutex::new(session));
    let first = match &accepted.challenge {
        Some(ch) => {
            let (digest_hex, file_size) = challenge_digest(exe, ch).map_err(|e| SessionError::Protocol(format!("cannot read own executable: {e}")))?;
            ClientMsg::Challenge { digest_hex, file_size }
        }
        None => ClientMsg::Next,
    };
    let mut reply = lock(&session).send(&first)?;
    let hb = Duration::from_secs(accepted.heartbeat_secs as u64);
    loop {
        match reply {
            ServerMsg::Task(task) => {
                ui::notices(&task.notices);
                let msg = run_task(&session, task, hb);
                if USER_ABORT.load(Ordering::Relaxed) {
                    let _ = lock(&session).send(&ClientMsg::Abort { reason: "cancelled by the player".into() });
                    return Ok(Outcome::Aborted("cancelled".into()));
                }
                reply = lock(&session).send(&msg)?;
            }
            ServerMsg::Done { notices, .. } => {
                ui::notices(&notices);
                return Ok(Outcome::Done);
            }
            ServerMsg::Abort { reason } => return Ok(Outcome::Aborted(reason)),
            ServerMsg::Ack => {
                reply = lock(&session).send(&ClientMsg::Next)?;
            }
        }
    }
}

fn lock(s: &Arc<Mutex<Session>>) -> std::sync::MutexGuard<'_, Session> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}

fn run_task(session: &Arc<Mutex<Session>>, task: Task, hb: Duration) -> ClientMsg {
    let ctx = Arc::new(TaskCtx::new());
    ctx.set(0, task.label.clone());
    ui::plan_weights(&task.weights);
    ui::task_started(task.id, &task.label, task.step, task.total);
    let stop = Arc::new(AtomicBool::new(false));
    let abort_reason: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    let heartbeat = {
        let (ctx, stop, session, abort_reason, label, id) =
            (ctx.clone(), stop.clone(), session.clone(), abort_reason.clone(), task.label.clone(), task.id);
        std::thread::spawn(move || {
            let mut last_sent = Instant::now();
            let mut last_version = u64::MAX;
            let mut last_ui = u64::MAX;
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(250));
                if USER_ABORT.load(Ordering::Relaxed) {
                    ctx.cancel();
                }
                let (pct, message, version) = ctx.snapshot();
                let fraction = ctx.fraction();
                if version != last_ui {
                    ui::progress(id, &label, pct, &message);
                    ui::task_fraction(fraction);
                    last_ui = version;
                }
                let due = last_sent.elapsed() >= hb / 2;
                let changed = version != last_version && last_sent.elapsed() >= Duration::from_secs(1);
                if !(due || changed) {
                    continue;
                }
                let Ok(mut s) = session.try_lock() else { continue };
                let reply = s.send(&ClientMsg::Progress { task_id: id, percent: pct, message: message.clone(), fraction: Some(fraction) });
                drop(s);
                last_sent = Instant::now();
                last_version = version;
                if let Ok(ServerMsg::Abort { reason }) = reply {
                    *abort_reason.lock().unwrap_or_else(|e| e.into_inner()) = Some(reason);
                    ctx.cancel();
                }
            }
        })
    };

    let started = Instant::now();
    let spec = task.spec.clone();
    let ctx2 = ctx.clone();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || tasks::run(&spec, &ctx2)));
    let elapsed_ms = started.elapsed().as_millis() as u64;
    stop.store(true, Ordering::Relaxed);
    let _ = heartbeat.join();
    ui::task_finished(task.id, &task.label);

    if let Some(reason) = abort_reason.lock().unwrap_or_else(|e| e.into_inner()).take() {
        return ClientMsg::TaskFailed { task_id: task.id, elapsed_ms, error: format!("aborted by server: {reason}") };
    }
    match result {
        Ok(Ok(r)) => ClientMsg::Result { task_id: task.id, elapsed_ms, result: r },
        Ok(Err(e)) => ClientMsg::TaskFailed { task_id: task.id, elapsed_ms, error: e },
        Err(p) => {
            let what = p
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| p.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown".into());
            ClientMsg::TaskFailed { task_id: task.id, elapsed_ms, error: format!("internal error (panic): {what}") }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_clamps_ranges() {
        let tmp = std::env::temp_dir().join(format!("quirk-ch-{}", std::process::id()));
        std::fs::write(&tmp, b"0123456789").unwrap();
        let ch = BinaryChallenge { nonce: b"n".to_vec(), ranges: vec![(2, 3), (8, 100), (50, 4)] };
        let (d, size) = challenge_digest(&tmp, &ch).unwrap();
        assert_eq!(size, 10);
        let mut h = Sha256::new();
        h.update(b"n234");
        h.update(b"89");
        assert_eq!(d, hex::encode(h.finalize()));
        let _ = std::fs::remove_file(&tmp);
    }
}
