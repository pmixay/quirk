"""Encrypted agent endpoints: handshake and session messages.

Anti-tampering checks performed here (all results are re-analysed
server-side; the agent never sends verdicts):

* handshake must decrypt with the server's static key; the reply is
  authenticated, so a fake server can't drive the agent;
* PIN must exist, be activatable, not expired/revoked and single-use;
* the per-download token embedded in the binary must belong to this PIN;
* SHA-256 of the agent's own executable must equal the copy we served;
* binary challenge: hash of random ranges of the served file + nonce;
* strictly increasing sequence numbers, AEAD bound to session + seq;
  replays are refused and flagged (an identical retry gets the cached reply);
* results must answer the task currently issued (id and kind), in order;
* timing plausibility (agent-reported vs. server-measured durations, scan
  throughput), consistency (hostname/user/PID across stages, agent visible in
  its own process list, memory scan covers the requested PIDs);
* agents not running as administrator are refused;
* client IP changes, clock skew, debugger attached, heartbeat loss
  (``lost``), the PIN deadline (15 min + 15 min once started), moderator
  revocation.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import random
import re
import time
from dataclasses import dataclass
from typing import Any

from . import pins as P
from . import eta, health, protocol, store
from .analysis.context import AnalysisContext, pack_raw
from .embed import Challenge, token_hash
from .plan import PLAN, PLAN_KINDS, _arg_value, java_processes, looks_like_minecraft, skipped_report
from .plan import notices as plan_notices
from .store import add_event, integrity

log = logging.getLogger("quirk.agent")

HELLO_LIMIT = 64 * 1024
CLOCK_SKEW_WARN_SECS = 300


@dataclass(slots=True)
class Reply:
    status: int
    body: bytes
    text: bool = False

    @classmethod
    def error(cls, status: int, message: str) -> Reply:
        return cls(status, message.encode(), True)


def _str(d: dict, key: str, max_len: int, *, required: bool = True) -> str | None:
    v = d.get(key)
    if v is None and not required:
        return None
    if not isinstance(v, str) or len(v) > max_len:
        raise protocol.ProtocolError(f"invalid field {key}")
    return v


def _int(d: dict, key: str) -> int:
    v = d.get(key)
    if not isinstance(v, int) or isinstance(v, bool):
        raise protocol.ProtocolError(f"invalid field {key}")
    return v


class AgentService:
    def __init__(self, core: Any) -> None:
        self.core = core
        self.db = core.db
        self.settings = core.settings

    # ------------------------------------------------------------------
    # Handshake
    # ------------------------------------------------------------------

    def hello(self, body: bytes, ip: str) -> Reply:
        hello_hash = hashlib.sha256(body).digest()
        cached = self.db.query_one("SELECT hello_reply FROM sessions WHERE hello_hash = ?", (hello_hash,))
        if cached and cached["hello_reply"]:
            return Reply(200, cached["hello_reply"])  # identical retry of an accepted hello
        if not self.core.limiter.allow(f"hello:{ip}", 30, 600):
            return Reply.error(429, "too many attempts, try again later")
        try:
            hs = protocol.ServerHandshake(self.core.identity, body)
        except protocol.ProtocolError:
            return Reply.error(400, "invalid handshake (wrong server key or corrupted agent)")

        def reject(reason: str) -> Reply:
            _, out = hs.reply(protocol.encode({"status": "rejected", "reason": reason}))
            return Reply(200, out)

        try:
            hello = protocol.decode(hs.plaintext, HELLO_LIMIT)
            if not isinstance(hello, dict):
                raise protocol.ProtocolError("hello must be an object")
            fields = {
                "agent_version": _str(hello, "agent_version", 64),
                "pin": _str(hello, "pin", 16),
                "download_token": _str(hello, "download_token", 128, required=False),
                "exe_sha256": _str(hello, "exe_sha256", 64),
                "exe_name": _str(hello, "exe_name", 260),
                "hostname": _str(hello, "hostname", 256),
                "username": _str(hello, "username", 256),
                "machine_guid": _str(hello, "machine_guid", 64),
            }
            proto_ver = _int(hello, "protocol")
            exe_size = _int(hello, "exe_size")
            agent_pid = _int(hello, "pid")
            client_time = _int(hello, "client_time_unix")
            elevated = bool(hello.get("elevated"))
        except protocol.ProtocolError as e:
            return reject(f"malformed hello: {e}")

        if proto_ver != protocol.PROTOCOL_VERSION:
            return reject("This agent version is outdated. Download it again from the website.")
        if not elevated:
            return reject("quirk must be run as administrator.")
        pin = P.normalize(fields["pin"])
        if pin is None:
            return reject("Invalid PIN format.")

        now = store.now()
        with self.db.tx() as c:
            row = c.execute("SELECT * FROM pins WHERE pin = ?", (pin,)).fetchone()
            if row is None:
                return reject("Unknown PIN. Ask your moderator for a new one.")
            pin_id = row["id"]
            status = row["status"]
            if status == P.REVOKED:
                return reject("This PIN was revoked by the moderator.")
            if status in P.ACTIVATABLE and row["expires_at"] < now:
                c.execute("UPDATE pins SET status = ? WHERE id = ?", (P.EXPIRED, pin_id))
                add_event(self.db, pin_id, "info", "PIN expired before activation")
                return reject("This PIN has expired. Ask your moderator for a new one.")
            if status not in P.ACTIVATABLE:
                integrity(
                    self.db, pin_id, "warning", f"reactivation:{ip}",
                    f"Another agent tried to activate this already used PIN from {ip} "
                    f"(host {fields['hostname']!r}, user {fields['username']!r}).",
                )
                return reject("This PIN was already used. Ask your moderator for a new one.")

            download = None
            if fields["download_token"]:
                download = c.execute(
                    "SELECT * FROM downloads WHERE token_hash = ?", (token_hash(fields["download_token"]),)
                ).fetchone()
                if download is None or download["pin_id"] != pin_id:
                    integrity(self.db, pin_id, "detect", "foreign_token",
                              f"Agent from {ip} presented a download token that does not belong to this PIN.")
                    return reject("This agent copy was not downloaded for this PIN. Download it again.")
            elif not self.settings.allow_unpatched_agents:
                return reject("Download the scanner from the website using your code.")

            # -- accept ------------------------------------------------------
            sid = os.urandom(protocol.SESSION_ID_LEN)
            challenge: Challenge | None = None
            if download is not None:
                pool = [Challenge.from_json(x) for x in json.loads(download["challenges"])]
                if pool:
                    challenge = pool.pop(random.randrange(len(pool)))
                    c.execute(
                        "UPDATE downloads SET challenges = ? WHERE id = ?",
                        (json.dumps([x.to_json() for x in pool]), download["id"]),
                    )
            accepted = {
                "status": "accepted",
                "session_id": sid.hex(),
                "heartbeat_secs": self.settings.heartbeat_secs,
                "server_time_unix": now,
                "challenge": challenge.wire() if challenge else None,
            }
            keys, out = hs.reply(protocol.encode(accepted))
            c.execute(
                "INSERT INTO sessions (id, pin_id, download_id, key_c2s, key_s2c, ip, agent_pid, challenge, "
                "challenge_state, created_at, hello_hash, hello_reply) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    sid.hex(), pin_id, download["id"] if download else None, keys.c2s, keys.s2c, ip, agent_pid,
                    json.dumps(challenge.to_json()) if challenge else None,
                    "pending" if challenge else "none", now, hello_hash, out,
                ),
            )
            c.execute(
                "UPDATE pins SET status = ?, activated_at = ?, last_seen_at = ?, client_ip = ?, agent_version = ?, "
                "hostname = ?, username = ?, machine_guid = ?, progress_pct = 0, progress_msg = 'Connected', "
                "expires_at = expires_at + ? WHERE id = ?",
                (P.IN_PROGRESS, now, now, ip, fields["agent_version"], fields["hostname"], fields["username"],
                 fields["machine_guid"], self.settings.scan_extension_minutes * 60, pin_id),
            )
            add_event(self.db, pin_id, "info", "Scanner started on the player's PC.")

            # -- integrity checks on the hello -------------------------------
            if download is None:
                integrity(self.db, pin_id, "warning", "unpatched_agent",
                          "Agent was not downloaded through this server (development mode); binary integrity can't be verified.")
            else:
                if fields["exe_sha256"].lower() != download["exe_sha256"] or exe_size != download["exe_size"]:
                    integrity(self.db, pin_id, "detect", "exe_hash",
                              "The agent executable differs from the copy downloaded for this PIN (modified agent).")
                pin_in_name = P.normalize((re.search(r"quirk-([0-9a-z]{6})", fields["exe_name"], re.I) or [None, None])[1])
                if pin_in_name and pin_in_name != pin:
                    add_event(self.db, pin_id, "info", f"Agent file name {fields['exe_name']!r} carries another PIN.")
            skew = client_time - now
            if abs(skew) > CLOCK_SKEW_WARN_SECS:
                integrity(self.db, pin_id, "warning", "clock_skew",
                          f"Player clock differs from server time by {skew:+d} s (file timestamps may be misleading).")
            if fields["machine_guid"]:
                for prev in c.execute(
                    "SELECT pin, created_at, verdict FROM pins WHERE machine_guid = ? AND id != ? ORDER BY id DESC LIMIT 5",
                    (fields["machine_guid"], pin_id),
                ).fetchall():
                    when = time.strftime("%Y-%m-%d %H:%M", time.gmtime(prev["created_at"]))
                    add_event(self.db, pin_id, "info",
                              f"Same PC was checked before: PIN {prev['pin']} on {when} UTC "
                              f"(verdict: {store.VERDICT_LABELS.get(prev['verdict'], prev['verdict'])}).")
        log.info("pin %s activated from %s", pin, ip)
        return Reply(200, out)

    # ------------------------------------------------------------------
    # Session messages
    # ------------------------------------------------------------------

    def message(self, body: bytes, ip: str) -> Reply:
        try:
            sid, seq, ct = protocol.parse_request(body)
        except protocol.ProtocolError:
            return Reply.error(400, "malformed message")
        submit: list[tuple[int, str]] = []
        with self.db.tx() as c:
            sess = c.execute("SELECT * FROM sessions WHERE id = ?", (sid.hex(),)).fetchone()
            if sess is None:
                return Reply.error(404, "unknown session")
            pin_id = sess["pin_id"]
            keys = protocol.SessionKeys(sess["key_c2s"], sess["key_s2c"])
            req_hash = hashlib.sha256(body).digest()
            if seq == sess["last_seq"] and sess["last_req_hash"] == req_hash and sess["last_response"]:
                return Reply(200, sess["last_response"])  # identical retry
            if sess["closed"]:
                return Reply.error(410, "session closed")
            # Gaps are fine (a heartbeat whose retries all failed still used its
            # number); going backwards is a replay.
            if seq <= sess["last_seq"]:
                integrity(self.db, pin_id, "detect", "sequence",
                          f"Replayed or out-of-order agent message (seq {seq}, last accepted {sess['last_seq']}).")
                return Reply.error(409, "bad sequence number")
            try:
                plaintext = protocol.open_request(keys, sid, seq, ct)
                msg = protocol.decode(plaintext)
                if not isinstance(msg, dict) or not isinstance(msg.get("type"), str):
                    raise protocol.ProtocolError("message must be an object with a type")
            except protocol.ProtocolError as e:
                integrity(self.db, pin_id, "detect", "bad_message", f"Agent message failed authentication or parsing: {e}")
                return Reply.error(400, "invalid message")

            pin = c.execute("SELECT * FROM pins WHERE id = ?", (pin_id,)).fetchone()
            now = store.now()
            if ip != sess["ip"]:
                integrity(self.db, pin_id, "warning", f"ip_change:{ip}",
                          f"Agent IP changed during the scan: {sess['ip']} → {ip}.")
            if pin["status"] == P.LOST:
                gap = now - (pin["last_seen_at"] or now)
                add_event(self.db, pin_id, "info", f"Agent reconnected after {gap} s without contact.")
                c.execute("UPDATE pins SET status = ? WHERE id = ?", (P.IN_PROGRESS, pin_id))
            c.execute("UPDATE pins SET last_seen_at = ? WHERE id = ?", (now, pin_id))

            actx = AnalysisContext(self.db, self.settings, pin_id)
            if pin["status"] == P.REVOKED:
                reply = self._close(c, sess, pin_id, None, {"type": "abort", "reason": "The moderator cancelled this check."})
            elif now > pin["expires_at"]:
                add_event(self.db, pin_id, "error", "Time limit reached: the scan was stopped (partial results are kept).")
                reply = self._close(c, sess, pin_id, P.FAILED, {"type": "abort", "reason": "Time limit reached."})
            else:
                reply = self._dispatch(c, sess, pin, msg, actx, submit)

            out = protocol.seal_response(keys, sid, seq, protocol.encode(reply))
            c.execute(
                "UPDATE sessions SET last_seq = ?, last_req_hash = ?, last_response = ? WHERE id = ?",
                (seq, req_hash, out, sess["id"]),
            )
        for pin_id_, kind in submit:
            self.core.analysis.submit(pin_id_, kind)
        if reply.get("type") == "done":
            self.core.analysis.finalize(pin_id)
        return Reply(200, out)

    # ------------------------------------------------------------------

    def _dispatch(self, c, sess, pin, msg: dict, actx: AnalysisContext, submit: list) -> dict:
        pin_id = pin["id"]
        t = msg["type"]
        current = sess["task_id"]

        if t == "challenge":
            if sess["challenge_state"] != "pending":
                integrity(self.db, pin_id, "warning", "challenge_unexpected", "Agent answered a binary challenge that was not pending.")
            else:
                expected = json.loads(sess["challenge"])["expected"]
                ok = isinstance(msg.get("digest_hex"), str) and msg["digest_hex"].lower() == expected
                c.execute("UPDATE sessions SET challenge_state = ? WHERE id = ?", ("passed" if ok else "failed", sess["id"]))
                if ok:
                    add_event(self.db, pin_id, "info", "Scanner integrity verified.")
                else:
                    integrity(self.db, pin_id, "detect", "challenge_failed",
                              "Binary integrity challenge failed: the running agent is not the unmodified copy that was downloaded.")
            if current is not None:
                return {"type": "ack"}
            return self._next_task(c, sess, pin_id, actx)

        if t == "next":
            if sess["challenge_state"] == "pending":
                integrity(self.db, pin_id, "detect", "challenge_skipped", "Agent skipped the binary integrity challenge.")
                c.execute("UPDATE sessions SET challenge_state = 'skipped' WHERE id = ?", (sess["id"],))
            if current is not None:
                integrity(self.db, pin_id, "warning", "next_while_busy", "Agent requested a new task without finishing the current one.")
                return {"type": "ack"}
            return self._next_task(c, sess, pin_id, actx)

        if t == "progress":
            if msg.get("task_id") == current:
                step_idx = max(sess["plan_index"] - 1, 0)
                pct = msg.get("percent") if isinstance(msg.get("percent"), int) else 0
                fraction = eta.task_fraction(msg.get("fraction"), pct, sess["task_fraction"])
                skipped = eta.skipped_steps(self.db, pin_id, PLAN_KINDS)
                overall = eta.overall_pct(sess["plan_weights"], len(PLAN), skipped, step_idx + 1, fraction)
                text = str(msg.get("message", ""))[:200]
                c.execute(
                    "UPDATE pins SET progress_pct = ?, progress_msg = ? WHERE id = ?",
                    (overall, f"{PLAN[step_idx].label}: {text}" if text else PLAN[step_idx].label, pin_id),
                )
                c.execute("UPDATE sessions SET task_fraction = ? WHERE id = ?", (fraction, sess["id"]))
            return {"type": "ack"}

        if t in ("result", "task_failed"):
            task_id = msg.get("task_id")
            if current is None or task_id != current:
                integrity(self.db, pin_id, "detect", "unexpected_result",
                          f"Agent sent a result for task {task_id!r} while task {current!r} was active.")
                return self._close(c, sess, pin_id, P.FAILED, {"type": "abort", "reason": "Protocol violation."})
            kind = sess["task_kind"]
            elapsed = msg.get("elapsed_ms") if isinstance(msg.get("elapsed_ms"), int) else None
            server_ms = int((time.time() - (sess["task_issued_at"] or time.time())) * 1000)
            if t == "result":
                result = msg.get("result")
                if not isinstance(result, dict) or result.get("kind") != kind:
                    integrity(self.db, pin_id, "detect", "wrong_result_kind",
                              f"Agent returned a {result.get('kind') if isinstance(result, dict) else '?'} result for a {kind} task.")
                    return self._close(c, sess, pin_id, P.FAILED, {"type": "abort", "reason": "Protocol violation."})
                self._sanitize(kind, result)
                self._check_result(pin, sess, kind, result, elapsed, server_ms, actx)
                if kind == "upload_files":
                    # stores the files, keeps only their metadata (all chunks merged)
                    from .modcheck.uploads import ingest

                    result = ingest(self.db, self.settings, pin_id, result, actx.stage_raw("upload_files"),
                                    actx.stage_raw("mod_scan"))
                c.execute(
                    "INSERT OR REPLACE INTO results (pin_id, task_id, kind, received_at, elapsed_ms, server_ms, raw) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (pin_id, task_id, kind, store.now(), elapsed, server_ms, pack_raw(result)),
                )
            else:
                error = str(msg.get("error", "unknown error"))[:2000]
                # a failed later upload chunk keeps what the earlier ones delivered
                if not (kind == "upload_files" and actx.stage_raw("upload_files")):
                    c.execute(
                        "INSERT OR REPLACE INTO results (pin_id, task_id, kind, received_at, elapsed_ms, server_ms, error) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (pin_id, task_id, kind, store.now(), elapsed, server_ms, error),
                    )
                add_event(self.db, pin_id, "error", f"Task {kind} failed on the agent: {error}")
            if elapsed is not None and elapsed > server_ms + 5000:
                integrity(self.db, pin_id, "warning", f"elapsed:{kind}",
                          f"Agent claims {kind} took {elapsed} ms but only {server_ms} ms passed on the server.")
            actx._cache.pop(kind, None)
            if kind in ("processes", "jvm_probe"):
                # these define the scanner's own traces: rebuild the filter
                actx._self = None
                actx._cache.clear()
            submit.append((pin_id, kind))
            c.execute("UPDATE sessions SET task_id = NULL, task_kind = NULL WHERE id = ?", (sess["id"],))
            step_idx = sess["plan_index"] - 1
            if t == "result" and 0 <= step_idx < len(PLAN) and PLAN[step_idx].kind == kind and PLAN[step_idx].repeat:
                c.execute("UPDATE sessions SET plan_index = ? WHERE id = ?", (step_idx, sess["id"]))  # build it again
            return self._next_task(c, sess, pin_id, actx)

        if t == "log":
            add_event(self.db, pin_id, "agent", f"[{str(msg.get('level', 'info'))[:10]}] {str(msg.get('message', ''))[:1000]}")
            return {"type": "ack"}

        if t == "abort":
            reason = str(msg.get("reason", ""))[:500]
            add_event(self.db, pin_id, "error", f"Agent aborted the scan: {reason}")
            integrity(self.db, pin_id, "warning", "agent_abort", f"The scan was interrupted on the player's PC ({reason}).")
            return self._close(c, sess, pin_id, P.FAILED, {"type": "abort", "reason": "ok"})

        integrity(self.db, pin_id, "warning", f"unknown_type:{t[:32]}", f"Agent sent an unknown message type {t[:32]!r}.")
        return {"type": "ack"}

    def _next_task(self, c, sess, pin_id: int, actx: AnalysisContext) -> dict:
        row = c.execute("SELECT plan_index, next_task_id, plan_weights FROM sessions WHERE id = ?", (sess["id"],)).fetchone()
        idx, task_id = row["plan_index"], row["next_task_id"]
        # Step weights are fixed for the whole scan, so agent and panel agree.
        weights_json = row["plan_weights"]
        if weights_json is None:
            weights_json = json.dumps(eta.plan_weights(PLAN_KINDS, self.db))
            c.execute("UPDATE sessions SET plan_weights = ? WHERE id = ?", (weights_json, sess["id"]))
        while idx < len(PLAN):
            step = PLAN[idx]
            idx += 1
            error = None
            try:
                spec = step.build(actx)
            except Exception as e:  # a broken builder must not stall the scan
                log.exception("plan step %s failed", step.kind)
                add_event(self.db, pin_id, "error", f"Could not prepare task {step.kind}: {e}")
                spec, error = None, str(e)
            if spec is None:
                if step.repeat and c.execute("SELECT 1 FROM results WHERE pin_id = ? AND kind = ? AND task_id > 0",
                                             (pin_id, step.kind)).fetchone():
                    continue  # a repeated step that is done
                rep = skipped_report(step.kind, error)
                c.execute(
                    "INSERT OR REPLACE INTO results (pin_id, task_id, kind, received_at, error, analysis, analyzed_at) "
                    "VALUES (?, 0, ?, ?, ?, ?, ?)",
                    (pin_id, step.kind, store.now(), error, json.dumps(rep.to_dict()), store.now()),
                )
                continue
            c.execute(
                "UPDATE sessions SET plan_index = ?, next_task_id = ?, task_id = ?, task_kind = ?, task_issued_at = ?, "
                "task_fraction = 0 WHERE id = ?",
                (idx, task_id + 1, task_id, step.kind, time.time(), sess["id"]),
            )
            skipped = eta.skipped_steps(self.db, pin_id, PLAN_KINDS)
            c.execute(
                "UPDATE pins SET current_task = ?, progress_pct = ?, progress_msg = ? WHERE id = ?",
                (step.kind, eta.overall_pct(weights_json, len(PLAN), skipped, idx, 0.0), step.label, pin_id),
            )
            return {"type": "task", "id": task_id, "label": step.label, "step": idx, "total": len(PLAN),
                    "weights": json.loads(weights_json), "spec": spec, "notices": plan_notices(actx)}
        c.execute("UPDATE sessions SET plan_index = ? WHERE id = ?", (idx, sess["id"]))
        failed = health.failures(self.db, pin_id)
        kind = health.justification(failed)
        if failed:
            add_event(self.db, pin_id, "error", f"Scan ended with errors ({health.LABELS[kind].lower()}): " + "; ".join(
                f"{f['title']} ({health.LABELS[f['type']].lower()}): {f['reason']}" for f in failed)[:2000])
        else:
            add_event(self.db, pin_id, "info", "Scan finished.")
        c.execute("UPDATE pins SET error_kind = ? WHERE id = ?", (kind, pin_id))
        return self._close(c, sess, pin_id, P.ERROR if failed else P.FINISHED,
                           {"type": "done", "message": "Scan finished. Results were sent to your moderator.",
                            "notices": plan_notices(actx)})

    def _close(self, c, sess, pin_id: int, status: str | None, reply: dict) -> dict:
        c.execute("UPDATE sessions SET closed = 1, task_id = NULL, task_kind = NULL WHERE id = ?", (sess["id"],))
        if status is not None:
            fields = "status = ?, finished_at = ?, current_task = NULL"
            params: list[Any] = [status, store.now()]
            if status in P.COMPLETED:
                fields += ", progress_pct = 100, progress_msg = 'Finished'"
            c.execute(f"UPDATE pins SET {fields} WHERE id = ?", (*params, pin_id))
        return reply

    # ------------------------------------------------------------------
    # Result sanity / consistency
    # ------------------------------------------------------------------

    @staticmethod
    def _sanitize(kind: str, result: dict) -> None:
        if kind == "processes":
            for p in result.get("processes") or []:
                if isinstance(p, dict) and isinstance(p.get("cmdline"), str):
                    p["cmdline"] = store.redact_cmdline(p["cmdline"])

    def _check_result(self, pin, sess, kind: str, r: dict, elapsed: int | None, server_ms: int, actx: AnalysisContext) -> None:
        pin_id = pin["id"]
        if kind == "system_info":
            if r.get("hostname") and pin["hostname"] and r["hostname"] != pin["hostname"]:
                integrity(self.db, pin_id, "detect", "host_mismatch",
                          f"Hostname changed between handshake ({pin['hostname']}) and system info ({r['hostname']}).")
            if r.get("agent_pid") and sess["agent_pid"] and r["agent_pid"] != sess["agent_pid"]:
                integrity(self.db, pin_id, "detect", "pid_mismatch", "Agent PID differs between handshake and system info.")
            if r.get("debugger_present") or r.get("remote_debugger"):
                integrity(self.db, pin_id, "detect", "debugger", "A debugger is attached to the agent process.")
        elif kind == "processes":
            procs = [p for p in r.get("processes") or [] if isinstance(p, dict)]
            for p in java_processes(r):
                if looks_like_minecraft(p.get("cmdline")):
                    store.set_player_name(self.db, pin_id, _arg_value(p.get("cmdline") or "", "--username"))
            if sess["agent_pid"] and procs and not r.get("truncated"):
                if not any(p.get("pid") == sess["agent_pid"] for p in procs):
                    integrity(self.db, pin_id, "detect", "agent_not_listed",
                              "The agent's own process is missing from the reported process list (fabricated or filtered list).")
            if procs and len(procs) < 15:
                integrity(self.db, pin_id, "warning", "few_processes",
                          f"Only {len(procs)} processes reported, implausibly few for a Windows desktop.")
        elif kind == "memory_scan":
            requested = set()
            spec_pids = [p["pid"] for p in (actx.stage_raw("processes") or {}).get("processes", [])
                         if (p.get("name") or "").lower() in ("java.exe", "javaw.exe")]
            requested.update(spec_pids[:16])
            got = {p.get("pid") for p in r.get("processes") or [] if isinstance(p, dict)}
            missing = requested - got
            if missing:
                integrity(self.db, pin_id, "warning", "memory_pids_missing",
                          f"Memory scan skipped requested Java process(es): {sorted(missing)}.")
            scanned = sum(int(p.get("bytes_scanned") or 0) for p in r.get("processes") or [] if isinstance(p, dict))
            if server_ms > 0 and scanned / (server_ms / 1000) > 30 * 1024**3:
                integrity(self.db, pin_id, "warning", "memory_too_fast",
                          f"Memory scan reported {scanned >> 20} MiB in {server_ms} ms, faster than plausible.")
