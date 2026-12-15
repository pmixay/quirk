"""A scan with a critical check that did not fully run ends as ``error``, not
``finished``, with a justification: failed, partial, unsupported or skipped.

Windows-setup problems (a disabled journal, an event log channel, no prefetch
folder) stay findings of their stage and never make the scan an error.
"""

from __future__ import annotations

import json
from pathlib import Path

from quirk_server import health, store
from quirk_server.analysis.context import pack_raw
from quirk_server.db import Database
from quirk_server.report import StageReport

from test_flow import FakeAgent, benign_result, download, env, new_pin, wait_analysis  # noqa: F401


def _run(agent: FakeAgent, fail: set[str] = frozenset(), mutate=None) -> dict:
    reply = agent.answer_challenge()
    while reply["type"] == "task":
        task = reply
        kind = task["spec"]["kind"]
        if kind in fail:
            reply = agent.send({"type": "task_failed", "task_id": task["id"], "elapsed_ms": 10, "error": f"{kind} collector crashed"})
            continue
        result = benign_result(task)
        if mutate:
            mutate(result)
        reply = agent.send({"type": "result", "task_id": task["id"], "elapsed_ms": 10, "result": result})
    return reply


def _scan(client, core, **kw) -> tuple[str, dict]:
    pin = new_pin(client)
    exe, payload = download(client, pin)
    agent = FakeAgent(client, exe, payload)
    agent.hello()
    final = _run(agent, **kw)
    assert final["type"] == "done"
    wait_analysis(core, pin)
    return pin, client.get(f"/api/panel/pins/{pin}").json()


def test_failed_collector_is_an_error(env):
    client, core = env
    pin, d = _scan(client, core, fail={"memory_scan", "usn_journal"})
    assert d["status"] == "error" and d["status_label"] == "Error"
    assert (d["error_kind"], d["error_label"]) == ("failed", "Failed")
    assert [(f["kind"], f["type"]) for f in d["failures"]] == [("memory_scan", "failed"), ("usn_journal", "failed")]
    assert "memory_scan collector crashed" in d["failures"][0]["reason"]
    assert d["verdict"] != "clean"  # an incomplete scan is never called clean
    assert any("Scan ended with errors" in e["message"] for e in d["events"])
    # the scan is final: it cannot be revoked any more
    assert client.post(f"/api/panel/pins/{pin}/revoke").status_code == 409
    assert pin in [p["pin"] for p in client.get("/api/panel/pins?status=error").json()["pins"]]


def test_windows_setup_problems_are_not_errors(env):
    client, core = env

    def mutate(r):
        if r["kind"] == "usn_journal":
            for v in r["volumes"]:
                v.update(records=[], error="The volume change journal is not active (USN_JOURNAL_NOT_ACTIVE)")
        elif r["kind"] == "event_logs":
            r["errors"] = ["Microsoft-Windows-Windows Defender/Operational: EvtQuery failed (15007)"]
        elif r["kind"] == "prefetch":
            r.update(directory_exists=False, files=[], error="C:\\Windows\\Prefetch: access denied")
        elif r["kind"] == "system_info":
            r.update(dns_cache=None, dns_cache_error="the DNS Client service did not return its cache (error 1753)")

    _, d = _scan(client, core, mutate=mutate)
    assert d["status"] == "finished", d["failures"]
    assert d["failures"] == [] and d["error_kind"] is None


def test_unsupported_collector(env):
    client, core = env

    def run(agent):
        reply = agent.answer_challenge()
        while reply["type"] == "task":
            if reply["spec"]["kind"] == "bam":
                reply = agent.send({"type": "task_failed", "task_id": reply["id"], "elapsed_ms": 1, "error": "unsupported platform"})
            else:
                reply = agent.send({"type": "result", "task_id": reply["id"], "elapsed_ms": 1, "result": benign_result(reply)})
        return reply

    pin = new_pin(client)
    exe, payload = download(client, pin)
    agent = FakeAgent(client, exe, payload)
    agent.hello()
    assert run(agent)["type"] == "done"
    wait_analysis(core, pin)
    d = client.get(f"/api/panel/pins/{pin}").json()
    assert (d["status"], d["error_kind"]) == ("error", "unsupported")
    assert [(f["kind"], f["type"]) for f in d["failures"]] == [("bam", "unsupported")]
    row = next(p for p in client.get("/api/panel/pins").json()["pins"] if p["pin"] == pin)
    assert row["error_label"] == "Unsupported"


def test_failed_upload_is_not_an_error(tmp_path):
    db, pin_id = _db(tmp_path, "finished")
    db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, error) VALUES (?, 5, 'upload_files', 0, 'disk full')", (pin_id,))
    assert health.failures(db, pin_id) == []


def test_moderators_get_no_technical_reason(env):
    client, core = env
    _, d = _scan(client, core, fail={"bam"})
    assert d["failures"][0]["reason"]  # admin
    from quirk_server.auth import create_user
    from fastapi.testclient import TestClient

    create_user(core.db, "helper", "helper password 1", is_admin=False)
    pin = next(p["pin"] for p in client.get("/api/panel/pins").json()["pins"])
    core.db.execute("UPDATE pins SET created_by = (SELECT id FROM users WHERE username = 'helper')")
    with TestClient(client.app) as other:
        assert other.post("/api/auth/login", json={"username": "helper", "password": "helper password 1"}).status_code == 200
        f = other.get(f"/api/panel/pins/{pin}").json()["failures"]
    assert f == [{"kind": "bam", "title": d["failures"][0]["title"], "type": "failed"}]


# -- unit level ---------------------------------------------------------------


def _db(tmp_path: Path, status: str) -> tuple[Database, int]:
    db = Database(tmp_path / "t.db")
    db.execute("INSERT INTO pins (pin, note, created_by, created_at, expires_at, status) VALUES ('AAAAAA', '', NULL, 0, 0, ?)", (status,))
    return db, db.scalar("SELECT id FROM pins")


def _result(db, pin_id, kind, raw=None, error=None, rep_error=None, task_id=1):
    rep = StageReport(kind, kind, error=rep_error)
    db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, raw, error, analysis) VALUES (?, ?, ?, 0, ?, ?, ?)",
               (pin_id, task_id, kind, pack_raw(raw) if raw is not None else None, error, json.dumps(rep.to_dict())))


def test_server_side_failures(tmp_path):
    db, pin_id = _db(tmp_path, "finished")
    _result(db, pin_id, "dll_scan", error="KeyError: 'x'", task_id=0)          # could not be prepared
    _result(db, pin_id, "bam", raw={"entries": []}, rep_error="analysis failed: boom")
    _result(db, pin_id, "mod_scan", raw={}, rep_error="hash database unavailable: missing")
    _result(db, pin_id, "prefetch", raw={"error": "no folder"}, rep_error="no folder")  # Windows setup
    reasons = {f["kind"]: f["reason"] for f in health.failures(db, pin_id)}
    assert set(reasons) == {"dll_scan", "bam", "mod_scan"}
    assert reasons["dll_scan"].startswith("Failed on the server")


def test_memory_scanner_that_opened_nothing_or_part(tmp_path):
    db, pin_id = _db(tmp_path, "finished")
    _result(db, pin_id, "memory_scan", raw={"processes": [{"pid": 1, "opened": False, "error": "access denied"},
                                                         {"pid": 2, "opened": False}]})
    [f] = health.failures(db, pin_id)
    assert f["type"] == "failed" and "access denied" in f["reason"]
    db.execute("DELETE FROM results")
    _result(db, pin_id, "memory_scan", raw={"processes": [{"pid": 1, "opened": False}, {"pid": 2, "opened": True}]})
    [f] = health.failures(db, pin_id)
    assert f["type"] == "partial" and "1 of 2" in f["reason"]
    db.execute("DELETE FROM results")
    _result(db, pin_id, "memory_scan", raw={"processes": [{"pid": 2, "opened": True}]})
    _result(db, pin_id, "processes", raw={"processes": []})
    assert health.failures(db, pin_id) == []


def test_jvm_probe_justifications(tmp_path):
    db, pin_id = _db(tmp_path, "finished")
    ok = {"pid": 1, "injected": True, "report": {"ok": True}}
    cases = [
        ([{"pid": 2, "injected": False, "error": "32-bit Java is not supported by the probe yet"}], "unsupported"),
        ([ok, {"pid": 2, "injected": True, "report": {"ok": False, "error": "JVMTI unavailable"}}], "partial"),
        ([{"pid": 2, "injected": False, "error": "did not finish in time"}], "failed"),
        ([ok], None),
    ]
    for procs, want in cases:
        db.execute("DELETE FROM results")
        _result(db, pin_id, "jvm_probe", raw={"processes": procs})
        got = health.failures(db, pin_id)
        assert (got[0]["type"] if got else None) == want, procs


def test_no_game_skips_are_intentional(tmp_path):
    from quirk_server.plan import skipped_report

    db, pin_id = _db(tmp_path, "finished")
    for kind in ("memory_scan", "jvm_probe", "dll_scan", "stat_paths"):
        db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, analysis) VALUES (?, 0, ?, 0, ?)",
                   (pin_id, kind, json.dumps(skipped_report(kind).to_dict())))
    got = health.failures(db, pin_id)
    # nothing-to-inspect steps (no DLLs, no traced files) are not counted
    assert [(f["kind"], f["type"]) for f in got] == [("jvm_probe", "skipped"), ("memory_scan", "skipped")]


def test_justification_is_the_most_serious_type(tmp_path):
    assert health.justification([]) is None
    assert health.justification([{"type": "skipped"}, {"type": "unsupported"}]) == "unsupported"
    assert health.justification([{"type": "skipped"}, {"type": "partial"}, {"type": "failed"}]) == "failed"
    db, pin_id = _db(tmp_path, "finished")
    _result(db, pin_id, "bam", raw={"entries": []}, rep_error="analysis failed: boom")
    db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, error) VALUES (?, 3, 'services', 0, 'unsupported platform')", (pin_id,))
    store.recompute_verdict(db, pin_id)
    assert db.query_one("SELECT status, error_kind FROM pins")[:] == ("error", "failed")
    db.execute("UPDATE results SET analysis = ? WHERE kind = 'bam'", (json.dumps(StageReport("bam", "bam").to_dict()),))
    store.recompute_verdict(db, pin_id)
    assert db.query_one("SELECT status, error_kind FROM pins")[:] == ("error", "unsupported")


def test_reanalysis_settles_the_status(tmp_path):
    db, pin_id = _db(tmp_path, "finished")
    _result(db, pin_id, "bam", raw={"entries": []}, rep_error="analysis failed: boom")
    store.recompute_verdict(db, pin_id)
    assert db.scalar("SELECT status FROM pins") == "error"
    db.execute("UPDATE results SET analysis = ?", (json.dumps(StageReport("bam", "bam").to_dict()),))
    store.recompute_verdict(db, pin_id)
    assert db.query_one("SELECT status, error_kind FROM pins")[:] == ("finished", None)
    # statuses of scans that did not complete are left alone
    db.execute("UPDATE results SET error = 'x'")
    for status in ("in_progress", "lost", "failed", "revoked"):
        db.execute("UPDATE pins SET status = ?", (status,))
        store.recompute_verdict(db, pin_id)
        assert db.scalar("SELECT status FROM pins") == status
