"""Progress weighting and ETA: the model shared with the agent, learned step
weights, the schema migration and the panel's ETA."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

import pytest

from quirk_server import eta
from quirk_server.db import Database
from quirk_server.plan import PLAN_KINDS
from test_flow import FakeAgent, benign_result, download, env, new_pin  # noqa: F401  (env is a fixture)

VECTORS = json.loads(Path(__file__).with_name("eta_vectors.json").read_text())


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_same_model_as_agent(case):
    # crates/agent/src/progress.rs runs the same vectors.
    rem, overall = eta.estimate(case["weights"], case["known"], case["step"], case["skipped"], case["fraction"],
                                case["step_elapsed"], case["total_elapsed"])
    if case["remaining"] is None:
        assert rem is None
    else:
        assert rem == pytest.approx(case["remaining"], abs=1e-6)
    assert overall == pytest.approx(case["overall"], abs=1e-9)


def _timeline(weights, real, step_progress=None):
    """Model estimates every 0.5 s over a simulated scan: (t, truth, estimate)."""
    total = sum(real)
    t, out = 0.0, []
    for i, dur in enumerate(real):
        start = t
        while t < start + dur:
            e = t - start
            f = (step_progress or (lambda i, e, d: e / d))(i, e, dur)
            rem, _ = eta.estimate(weights, True, i + 1, [], f, e, t)
            out.append((t, total - t, rem))
            t += 0.5
    return out


def test_slow_last_step_converges():
    weights = [eta.default_weight(k) for k in PLAN_KINDS]
    real = list(weights)
    fc = PLAN_KINDS.index("file_check")
    real[fc] = weights[fc] * 8  # this PC has far more files than usual
    tl = _timeline(weights, real)
    assert all(r is not None and r > 0 for t, truth, r in tl if t >= eta.MIN_ELAPSED_SECS and truth > 0.5)
    start = sum(real[:fc])
    t, truth, rem = next(p for p in tl if p[0] >= start + real[fc] / 2)
    assert abs(rem - truth) <= 0.2 * truth, (rem, truth)
    # The old equal-slices model was off by far more at the same point.
    old = t * (len(real) - fc - 1.5) / (fc + 0.5)
    assert abs(old - truth) > 2 * abs(rem - truth)


def test_stall_raises_estimate():
    weights = [10.0, 10.0, 10.0]
    before = eta.estimate(weights, True, 2, [], 0.5, 5.0, 15.0)[0]
    during = eta.estimate(weights, True, 2, [], 0.5, 60.0, 70.0)[0]
    assert during > before > 0


def test_no_progress_reports_settle():
    # A step that reports nothing does not make the ETA explode.
    weights = [10.0, 10.0]
    rems = [eta.estimate(weights, True, 1, [], 0.0, e, e)[0] for e in (5, 20, 60, 200)]
    assert all(r is not None and r < 40 for r in rems), rems


def _pin(db: Database, code: str) -> int:
    db.execute("INSERT INTO pins (pin, created_at, expires_at, status) VALUES (?, 0, 0, 'finished')", (code,))
    return db.scalar("SELECT id FROM pins WHERE pin = ?", (code,))


def test_learned_weights(tmp_path: Path):
    db = Database(tmp_path / "q.db")
    for i, ms in enumerate([20_000, 30_000, 25_000, 40_000, 35_000, 9_000_000]):
        pid = _pin(db, f"AAAA{i:02d}")
        db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, server_ms) VALUES (?, 3, 'file_check', 0, ?)", (pid, ms))
        # Too few samples for dll_scan; skipped and failed steps never count.
        if i < 2:
            db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, server_ms) VALUES (?, 2, 'dll_scan', 0, 1000)", (pid,))
        db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, server_ms) VALUES (?, 0, 'memory_scan', 0, 1)", (pid,))
        db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, server_ms, error) VALUES (?, 4, 'usn_journal', 0, 1, 'x')", (pid,))
    w = dict(zip(PLAN_KINDS, eta.plan_weights(PLAN_KINDS, db)))
    assert w["file_check"] == 32.5  # median, robust to the 2.5 h outlier
    assert w["dll_scan"] == eta.default_weight("dll_scan")
    assert w["memory_scan"] == eta.default_weight("memory_scan")
    assert w["usn_journal"] == eta.default_weight("usn_journal")
    assert eta.plan_weights(["vm_check"]) == [eta.DEFAULT_WEIGHT]


def test_old_database_gets_eta_columns(tmp_path: Path):
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE sessions (
            id TEXT PRIMARY KEY, pin_id INTEGER NOT NULL UNIQUE, download_id INTEGER, key_c2s BLOB NOT NULL,
            key_s2c BLOB NOT NULL, last_seq INTEGER NOT NULL DEFAULT 0, hello_hash BLOB UNIQUE, hello_reply BLOB,
            last_req_hash BLOB, last_response BLOB, ip TEXT, agent_pid INTEGER, challenge TEXT,
            challenge_state TEXT NOT NULL DEFAULT 'none', plan_index INTEGER NOT NULL DEFAULT 0,
            next_task_id INTEGER NOT NULL DEFAULT 1, task_id INTEGER, task_kind TEXT, task_issued_at REAL,
            created_at INTEGER NOT NULL, closed INTEGER NOT NULL DEFAULT 0
        );
    """)
    con.close()
    db = Database(path)
    cols = {r[1] for r in db.query("PRAGMA table_info(sessions)")}
    assert {"plan_weights", "task_fraction"} <= cols
    Database(path)  # idempotent


def test_task_fraction():
    assert eta.task_fraction(0.25, 20, None) == 0.25
    assert eta.task_fraction(None, 40, None) == 0.4  # older agents send only the percent
    assert eta.task_fraction(0.1, 10, 0.3) == 0.3  # never backwards
    assert eta.task_fraction(True, 50, None) == 0.5
    assert eta.task_fraction(float("nan"), 7, None) == 0.07
    assert eta.task_fraction(3.0, 0, None) == 1.0


def test_weights_sent_and_panel_eta(env):
    client, core = env
    pin = new_pin(client)
    exe, payload = download(client, pin)
    agent = FakeAgent(client, exe, payload)
    agent.hello()
    task = agent.answer_challenge()
    weights = task["weights"]
    assert weights == [eta.default_weight(k) for k in PLAN_KINDS]
    total = sum(weights)
    # Run up to the memory scan and report it half done.
    mem = PLAN_KINDS.index("memory_scan")
    while task["spec"]["kind"] != "memory_scan":
        task = agent.send({"type": "result", "task_id": task["id"], "elapsed_ms": 5, "result": benign_result(task)})
        assert task["weights"] == weights, "weights are fixed for the scan"
    assert task["step"] == mem + 1
    agent.send({"type": "progress", "task_id": task["id"], "percent": 50, "message": "x", "fraction": 0.5})
    pid = core.db.scalar("SELECT id FROM pins WHERE pin = ?", (pin,))
    core.db.execute("UPDATE pins SET activated_at = ? WHERE id = ?", (int(time.time()) - 40, pid))
    core.db.execute("UPDATE sessions SET task_issued_at = ? WHERE pin_id = ?", (time.time() - 20, pid))
    d = client.get(f"/api/panel/pins/{pin}").json()
    assert d["progress_pct"] == int((sum(weights[:mem]) + 0.5 * weights[mem]) / total * 100)
    want, _ = eta.estimate(weights, True, mem + 1, [], 0.5, 20.0, 40.0)
    assert d["eta"]["remaining"] == pytest.approx(want, abs=3.0)
    # Percent-only progress (older agents) never moves the task backwards.
    agent.send({"type": "progress", "task_id": task["id"], "percent": 10, "message": "x"})
    assert core.db.scalar("SELECT task_fraction FROM sessions WHERE pin_id = ?", (pid,)) == 0.5
    # Finished scans have no ETA.
    while task["type"] == "task":
        task = agent.send({"type": "result", "task_id": task["id"], "elapsed_ms": 5, "result": benign_result(task)})
    d = client.get(f"/api/panel/pins/{pin}").json()
    assert d["status"] == "finished" and d["eta"] is None and d["progress_pct"] == 100
