"""End-to-end tests: panel -> PIN -> download -> simulated encrypted agent."""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from quirk_server import embed, protocol
from quirk_server.config import Settings
from quirk_server.report import score, verdict_for
from quirk_server.web.app import create_app

AGENT_PID = 4242


def fake_exe() -> bytes:
    body = os.urandom(300_000)
    slot = embed.MARKER + b"\x00" * (embed.SLOT_SIZE - embed.MARKER_LEN)
    return b"MZ" + body[:150_000] + slot + body[150_000:]


@pytest.fixture()
def env(tmp_path: Path):
    exe = tmp_path / "quirk.exe"
    exe.write_bytes(fake_exe())
    settings = Settings(data_dir=tmp_path / "data", public_url="http://testserver", agent_exe=exe, modrinth_enabled=False)
    app = create_app(settings)
    with TestClient(app) as client:
        core = app.state.core
        from quirk_server.auth import create_user

        create_user(core.db, "mod", "correct horse battery", is_admin=True)
        r = client.post("/api/auth/login", json={"username": "mod", "password": "correct horse battery"})
        assert r.status_code == 200
        csrf = client.get("/api/panel/me").json()["csrf"]
        client.headers["X-CSRF-Token"] = csrf
        yield client, core


def new_pin(client) -> str:
    r = client.post("/api/panel/pins", json={"note": "player1", "ttl_minutes": 30})
    assert r.status_code == 200, r.text
    return r.json()["pin"]


class FakeAgent:
    def __init__(self, client, exe: bytes, payload: dict) -> None:
        self.client = client
        self.exe = exe
        self.payload = payload
        self.seq = 0
        self.keys = None
        self.sid = b""
        self.challenge = None

    def hello(self, **over) -> dict:
        hello = {
            "protocol": protocol.PROTOCOL_VERSION, "agent_version": "0.1.0", "pin": self.payload["pin"],
            "download_token": self.payload["token"], "exe_sha256": hashlib.sha256(self.exe).hexdigest(),
            "exe_size": len(self.exe), "exe_name": f"quirk-{self.payload['pin']}.exe", "pid": AGENT_PID,
            "client_time_unix": int(time.time()), "hostname": "DESKTOP-1", "username": "steve",
            "machine_guid": "1111-2222", "elevated": True,
        }
        hello.update(over)
        server_pk = __import__("base64").b64decode(self.payload["pk"])
        hs = protocol.ClientHandshake(server_pk, protocol.encode(hello))
        r = self.client.post("/api/agent/hello", content=hs.body)
        assert r.status_code == 200, r.text
        keys, pt = hs.finish(r.content)
        reply = protocol.decode(pt)
        if reply["status"] == "accepted":
            self.keys, self.sid, self.challenge = keys, bytes.fromhex(reply["session_id"]), reply["challenge"]
        return reply

    def send(self, msg: dict, *, seq: int | None = None, raw_status: bool = False):
        if seq is None:
            self.seq += 1
            seq = self.seq
        body = protocol.seal_request(self.keys, self.sid, seq, protocol.encode(msg))
        r = self.client.post("/api/agent/msg", content=body)
        if raw_status:
            return r, body
        assert r.status_code == 200, r.text
        return protocol.decode(protocol.open_response(self.keys, self.sid, seq, r.content))

    def answer_challenge(self, digest: str | None = None) -> dict:
        ch = self.challenge
        if digest is None:
            digest = embed.challenge_digest(self.exe, __import__("base64").b64decode(ch["nonce"]), [tuple(x) for x in ch["ranges"]])
        return self.send({"type": "challenge", "digest_hex": digest, "file_size": len(self.exe)})


def download(client, pin: str) -> tuple[bytes, dict]:
    r = client.post("/api/public/verify", json={"pin": pin.lower()})
    assert r.status_code == 200, r.text
    assert r.json()["filename"] == f"quirk-{pin}.exe"
    r = client.get(f"/api/download/{pin}")
    assert r.status_code == 200
    assert f'filename="quirk-{pin}.exe"' in r.headers["content-disposition"]
    exe = r.content
    off = embed.find_slot(exe)
    payload = embed.decode_slot(exe[off:off + embed.SLOT_SIZE])
    assert payload["pin"] == pin and payload["url"] == "http://testserver/api"
    return exe, payload


def benign_result(task: dict) -> dict:
    kind = task["spec"]["kind"]
    base = {"kind": kind}
    now = int(time.time())
    if kind == "system_info":
        base.update({"os_product": "Windows 11 Pro", "os_display_version": "23H2", "os_build": "22631", "hostname": "DESKTOP-1",
                     "username": "steve", "elevated": True, "se_debug": True, "machine_guid": "1111-2222", "cpu": "CPU",
                     "cpu_cores": 8, "ram_mb": 16384, "uptime_secs": 86400, "local_time_unix": now, "tz_offset_minutes": 180,
                     "debugger_present": False, "remote_debugger": False, "agent_path": "C:\\Users\\steve\\Downloads\\quirk.exe",
                     "agent_pid": AGENT_PID, "parent_pid": 100, "parent_name": "explorer.exe", "system_drive": "C:",
                     "user_profile": "C:\\Users\\steve", "boot_time_unix": now - 86400, "install_date_unix": now - 400 * 86400,
                     "volumes": [{"drive": "C:", "device": "\\Device\\HarddiskVolume3", "serial": 0x1234ABCD, "file_system": "NTFS", "drive_type": "fixed"}]})
    elif kind == "processes":
        procs = [{"pid": 1000 + i, "ppid": 4, "name": f"svc{i}.exe", "path": f"C:\\Windows\\System32\\svc{i}.exe", "threads": 3} for i in range(30)]
        procs.append({"pid": AGENT_PID, "ppid": 100, "name": "quirk-X.exe", "path": "C:\\Users\\steve\\Downloads\\quirk.exe", "threads": 4})
        procs.append({"pid": 777, "ppid": 100, "name": "javaw.exe", "path": "C:\\Program Files\\Java\\bin\\javaw.exe",
                      "cmdline": "javaw.exe -Xmx4G net.minecraft.client.main.Main --version 1.20.1 --gameDir C:\\Users\\steve\\AppData\\Roaming\\.minecraft --accessToken SECRET123",
                      "cwd": "C:\\Users\\steve\\AppData\\Roaming\\.minecraft", "start_time_unix": now - 600, "threads": 50})
        base.update({"processes": procs, "truncated": False})
    elif kind == "memory_scan":
        base["processes"] = [{"pid": pid, "name": "javaw.exe", "image_path": "C:\\Program Files\\Java\\bin\\javaw.exe", "opened": True,
                              "modules": [{"name": "jvm.dll", "path": "C:\\Program Files\\Java\\bin\\server\\jvm.dll", "base": 1, "size": 100, "has_version_info": True}],
                              "regions_total": 100, "regions_scanned": 90, "bytes_scanned": 50 << 20, "truncated": False, "hits": [],
                              "unlisted_images": [], "private_pe": [], "api_regions": [], "scan_ms": 900} for pid in task["spec"]["pids"]]
    elif kind == "dll_scan":
        base.update({"total_dlls": 10, "allowlisted": 10, "truncated": False, "reported": []})
    elif kind == "bam":
        base.update({"entries": [{"sid": "S-1", "path": "\\Device\\HarddiskVolume3\\Windows\\explorer.exe", "filetime": 133000000000000000}], "error": None})
    elif kind == "file_check":
        base.update({"scanned": 10, "truncated": False, "mismatches": []})
    elif kind == "services":
        base.update({"services": [{"name": n, "exists": True, "state": "running", "start_type": "auto", "pid": 900, "process_start_unix": now - 86000}
                                  for n in task["spec"]["names"]], "error": None})
    elif kind == "event_logs":
        base.update({"events": [], "channels": [], "errors": []})
    elif kind == "prefetch":
        base.update({"directory_exists": True, "enable_prefetcher": 3, "truncated": False, "error": None,
                     "files": [{"file_name": f"APP{i}.EXE-{i:08X}.pf", "size": 1000, "created_unix": now - 300 * 86400,
                                "modified_unix": now - 3600, "exe_name": f"APP{i}.EXE", "run_count": 3, "last_runs_unix": [now - 3600],
                                "references": []} for i in range(40)]})
    elif kind == "recycle_bin":
        base.update({"entries": [], "bins": [], "truncated": False, "errors": []})
    elif kind == "user_assist":
        base.update({"entries": [], "error": None})
    elif kind == "usn_journal":
        base["volumes"] = [{"volume": v, "journal_id": 0, "first_usn": 0, "next_usn": 100, "records": [], "truncated": False}
                           for v in task["spec"]["volumes"]]
    elif kind == "registry_read":
        base.update({"user_sid": "S-1", "keys": [], "truncated": False, "errors": []})
    elif kind == "read_files":
        base.update({"files": [], "truncated": False, "errors": []})
    elif kind == "stat_paths":
        base["entries"] = [{"path": p, "exists": False, "is_dir": False, "size": 0, "attributes": 0} for p in task["spec"]["paths"]]
    elif kind == "mod_scan":
        base.update({"scanned_dirs": [], "jars": [], "archives": [], "archives_total": 0, "truncated": False, "errors": []})
    elif kind == "upload_files":
        # this fake agent has no files on disk: every requested file is gone
        base.update({"files": [{"path": f["path"], "status": "missing"} for f in task["spec"]["files"]], "total_bytes": 0})
    elif kind == "jvm_probe":
        base.update({"available": True, "processes": [
            {"pid": pid, "injected": True, "module_name": "qp0123456789ab.dll", "elapsed_ms": 40, "report": benign_probe_report()}
            for pid in task["spec"]["pids"]]})
    elif kind == "vm_check":
        # Plain Windows 11 with VBS: the OS is the Hyper-V root partition
        # ("Microsoft Hv", CreatePartitions privilege), real firmware and PCI ids.
        base.update({
            "cpu": {"supported": True, "vendor": "GenuineIntel", "brand": "12th Gen Intel(R) Core(TM) i7-12700K", "max_basic_leaf": 32,
                    "hypervisor_bit": True,
                    "leaves": [{"leaf": 0x40000000, "subleaf": 0, "eax": 0x4000000C, "ebx": 0x7263694D, "ecx": 0x666F736F, "edx": 0x76482074},
                               {"leaf": 0x40000003, "subleaf": 0, "eax": 0x3FFF, "ebx": 0x2BB9FF, "ecx": 2, "edx": 0xBFFFFBB2}]},
            "timing": {"samples": 200, "rdtsc": {"min": 30, "median": 32, "p90": 36}, "cpuid": {"min": 1900, "median": 2100, "p90": 2600},
                       "baseline": {"min": 280, "median": 300, "p90": 330}, "baseline_ops": 100},
            "smbios": {"available": True, "version": "3.4", "bios_vendor": "American Megatrends International, LLC.", "bios_version": "1.A0",
                       "system_manufacturer": "Micro-Star International Co., Ltd.", "system_product": "MS-7D25", "system_serial": "To be filled by O.E.M.",
                       "board_manufacturer": "Micro-Star International Co., Ltd.", "board_product": "PRO Z690-A WIFI DDR4(MS-7D25)",
                       "memory_devices": ["Kingston | KF3200C16D4/16GX"], "strings": ["Default string"]},
            "acpi": [{"signature": "FACP", "oem_id": "ALASKA", "oem_table_id": "A M I", "creator_id": "AMI", "length": 276, "markers": []}],
            "devices": [{"instance_id": "PCI\\VEN_10DE&DEV_2484&SUBSYS_38811462&REV_A1\\4&1",
                         "description": "NVIDIA GeForce RTX 3070", "class": "Display", "service": "nvlddmkm"},
                        {"instance_id": "ROOT\\VMS_MP\\0000", "description": "Hyper-V Virtual Ethernet Adapter", "class": "Net", "service": "VMSMP"}],
            "services": [{"name": "vmcompute", "display_name": "Hyper-V Host Compute Service", "driver": False, "state": "running"},
                         {"name": "vmicheartbeat", "display_name": "Hyper-V Heartbeat Service", "driver": False, "state": "stopped"}],
            "processes": ["explorer.exe", "javaw.exe", "vmmemwsl"],
            "adapters": [{"guid": "{1}", "description": "Realtek PCIe 2.5GbE Family Controller", "mac": "04-7C-16-AA-BB-CC", "if_type": 6,
                          "has_gateway": True, "pnp_instance_id": "PCI\\VEN_10EC&DEV_8125&SUBSYS_7D251462&REV_05\\4&2"},
                         {"guid": "{2}", "description": "Hyper-V Virtual Ethernet Adapter", "mac": "00-15-5D-A1-B2-C3", "if_type": 6,
                          "has_gateway": False, "pnp_instance_id": "ROOT\\VMS_MP\\0000"}],
            "registry": [], "errors": [],
            "host": {"native_arch": "x64", "firmware_type": "uefi", "logical_cpus": 20, "ram_mb": 32768, "system_disk_bytes": 1_000_000_000_000,
                     "username": "steve", "user_profile": "C:\\Users\\steve", "computer_name": "DESKTOP-1", "remote_session": False,
                     "session_name": "Console"},
        })
    return base


def benign_probe_report() -> dict:
    return {
        "ok": True, "probe_version": 1, "jvmti_version": 0x30150000, "classes_total": 3,
        "properties": [["java.version", "21.0.5"], ["sun.java.command", "net.fabricmc.loader.impl.launch.knot.KnotClient"]],
        "loaders": [{"id": 0, "class_name": "", "classes": 1},
                    {"id": 1, "class_name": "net.fabricmc.loader.impl.launch.knot.KnotClassLoader", "classes": 2, "source": 0}],
        "sources": ["file:/C:/Users/steve/AppData/Roaming/.minecraft/mods/sodium.jar"],
        "packages": [{"name": "java.lang", "loader": 0, "source": None, "classes": ["Object"]},
                     {"name": "net.caffeinemc.mods.sodium.client", "loader": 1, "source": 0, "classes": ["SodiumClientMod", "SodiumClientMod$1"], "hidden": 3}],
        "hits": [], "agents": {"instrumentation_loaded": False},
        "threads": [{"name": "Render thread", "frames": ["net.minecraft.client.Minecraft.run"]}, {"name": "quirk-probe", "frames": []}],
    }


def wait_analysis(core, pin: str, timeout: float = 10) -> None:
    deadline = time.time() + timeout
    pid = core.db.scalar("SELECT id FROM pins WHERE pin = ?", (pin,))
    while time.time() < deadline:
        pending = core.db.scalar("SELECT COUNT(*) FROM results WHERE pin_id = ? AND analysis IS NULL", (pid,))
        if not pending:
            time.sleep(0.2)
            return
        time.sleep(0.05)
    raise AssertionError("analysis did not finish")


def run_scan(agent: FakeAgent, mutate=None) -> tuple[dict, list[str]]:
    reply = agent.answer_challenge()
    kinds = []
    while reply["type"] == "task":
        task = reply
        kinds.append(task["spec"]["kind"])
        agent.send({"type": "progress", "task_id": task["id"], "percent": 50, "message": "working"})
        result = benign_result(task)
        if mutate:
            mutate(result)
        reply = agent.send({"type": "result", "task_id": task["id"], "elapsed_ms": 10, "result": result})
    return reply, kinds


# ---------------------------------------------------------------------------


def test_full_clean_scan(env):
    client, core = env
    pin = new_pin(client)
    assert client.get(f"/api/panel/pins/{pin}").json()["status"] == "created"
    exe, payload = download(client, pin)
    assert client.get(f"/api/panel/pins/{pin}").json()["status"] == "downloaded"
    agent = FakeAgent(client, exe, payload)
    reply = agent.hello()
    assert reply["status"] == "accepted" and reply["challenge"]
    assert client.get(f"/api/panel/pins/{pin}").json()["status"] == "in_progress"
    final, kinds = run_scan(agent)
    assert final["type"] == "done"
    assert kinds[:5] == ["vm_check", "system_info", "processes", "jvm_probe", "memory_scan"]
    assert "usn_journal" in kinds and "stat_paths" in kinds
    assert "upload_files" not in kinds  # no jars, nothing to upload
    wait_analysis(core, pin)
    d = client.get(f"/api/panel/pins/{pin}").json()
    assert d["status"] == "finished"
    assert d["debug"]["challenge"] == "passed"
    assert d["counts"]["detect"] == 0, [f for s in d["stages"] for f in (s.get("report") or {}).get("findings", []) if f["severity"] == "detect"]
    assert d["verdict"] == "clean", d["integrity"]
    # Launcher secrets never reach storage.
    export = client.get(f"/api/panel/pins/{pin}/export").text
    assert "SECRET123" not in export


def test_pin_is_single_use_and_token_bound(env):
    client, core = env
    pin = new_pin(client)
    exe, payload = download(client, pin)
    agent = FakeAgent(client, exe, payload)
    assert agent.hello()["status"] == "accepted"
    again = FakeAgent(client, exe, payload)
    r = again.hello()
    assert r["status"] == "rejected" and "already used" in r["reason"]
    # Token of another PIN is refused.
    pin2 = new_pin(client)
    exe2, payload2 = download(client, pin2)
    forged = dict(payload2, token=payload["token"])
    r = FakeAgent(client, exe2, forged).hello()
    assert r["status"] == "rejected"
    # Verify page refuses a used PIN.
    assert client.post("/api/public/verify", json={"pin": pin}).status_code == 410


def test_modified_binary_and_failed_challenge_detect(env):
    client, core = env
    pin = new_pin(client)
    exe, payload = download(client, pin)
    agent = FakeAgent(client, exe, payload)
    agent.hello(exe_sha256="00" * 32)
    agent.answer_challenge(digest="ff" * 32)
    time.sleep(0.1)
    d = client.get(f"/api/panel/pins/{pin}").json()
    titles = {f["title"] for f in d["integrity"] if f["severity"] == "detect"}
    assert "Modified agent binary" in titles and "Binary integrity challenge failed" in titles
    from quirk_server.store import recompute_verdict

    pid = core.db.scalar("SELECT id FROM pins WHERE pin = ?", (pin,))
    assert recompute_verdict(core.db, pid) == "cheater"


def test_replay_rejected_and_identical_retry_replayed(env):
    client, core = env
    pin = new_pin(client)
    exe, payload = download(client, pin)
    agent = FakeAgent(client, exe, payload)
    agent.hello()
    first = agent.answer_challenge()
    assert first["type"] == "task"
    # Identical retry of the last request returns the cached response.
    r, body = agent.send({"type": "progress", "task_id": first["id"], "percent": 1, "message": "x"}, raw_status=True)
    r2 = client.post("/api/agent/msg", content=body)
    assert r2.status_code == 200 and r2.content == r.content
    # A different message with an old sequence number is refused and flagged.
    r3, _ = agent.send({"type": "progress", "task_id": first["id"], "percent": 2, "message": "y"}, seq=1, raw_status=True)
    assert r3.status_code == 409
    d = client.get(f"/api/panel/pins/{pin}").json()
    assert any(f["title"] == "Replayed / out-of-order message" for f in d["integrity"])


def test_revoke_aborts_running_scan(env):
    client, core = env
    pin = new_pin(client)
    exe, payload = download(client, pin)
    agent = FakeAgent(client, exe, payload)
    agent.hello()
    task = agent.answer_challenge()
    assert client.post(f"/api/panel/pins/{pin}/revoke").status_code == 200
    reply = agent.send({"type": "progress", "task_id": task["id"], "percent": 5, "message": "x"})
    assert reply["type"] == "abort"


def test_expired_pin(env):
    client, core = env
    pin = new_pin(client)
    core.db.execute("UPDATE pins SET expires_at = ? WHERE pin = ?", (int(time.time()) - 1, pin))
    assert client.post("/api/public/verify", json={"pin": pin}).status_code == 410
    assert client.get(f"/api/download/{pin}").status_code == 410
    core.sweep()
    assert client.get(f"/api/panel/pins/{pin}").json()["status"] == "expired"


def test_lost_then_partial_results_visible(env):
    client, core = env
    pin = new_pin(client)
    exe, payload = download(client, pin)
    agent = FakeAgent(client, exe, payload)
    agent.hello()
    task = agent.answer_challenge()
    agent.send({"type": "result", "task_id": task["id"], "elapsed_ms": 5, "result": benign_result(task)})
    core.db.execute("UPDATE pins SET last_seen_at = ? WHERE pin = ?", (int(time.time()) - 600, pin))
    core.sweep()
    wait_analysis(core, pin)
    d = client.get(f"/api/panel/pins/{pin}").json()
    assert d["status"] == "lost"
    done = [s for s in d["stages"] if s["state"] == "done"]
    assert done and done[0]["kind"] == "vm_check"


def test_detections_flow_into_verdict(env):
    client, core = env
    pin = new_pin(client)
    exe, payload = download(client, pin)
    agent = FakeAgent(client, exe, payload)
    agent.hello()

    def mutate(result):
        if result["kind"] == "prefetch":
            result["files"].append({"file_name": "UPDATE.EXE-C453E2C6.pf", "size": 1, "exe_name": "NURSULTAN.EXE",
                                    "run_count": 1, "last_runs_unix": [int(time.time()) - 100], "references": []})
    final, _ = run_scan(agent, mutate)
    assert final["type"] == "done"
    wait_analysis(core, pin)
    d = client.get(f"/api/panel/pins/{pin}").json()
    pf = next(s for s in d["stages"] if s["kind"] == "prefetch")
    names = [f["title"] for f in pf["report"]["findings"] if f["severity"] == "detect"]
    assert "Renamed prefetch file" in names and any("Nursultan" in n for n in names)
    assert d["verdict"] == "cheater"
    # There is no manual verdict override.
    assert client.post(f"/api/panel/pins/{pin}/verdict", json={"verdict": "clean"}).status_code in (404, 405)


def test_csrf_and_auth_required(env):
    client, core = env
    anon = TestClient(client.app)
    assert anon.get("/api/panel/pins").status_code == 401
    no_csrf = client.headers.pop("X-CSRF-Token")
    assert client.post("/api/panel/pins", json={}).status_code == 403
    client.headers["X-CSRF-Token"] = no_csrf


def test_score_semantics():
    assert verdict_for(score([("detect", "a")])) == "cheater"
    # Hundreds of infos/warnings never reach "cheater" without a detect.
    weak = [("warning", f"c{i}") for i in range(50)] + [("info", f"c{i}") for i in range(50)]
    assert score(weak) < 100 and verdict_for(score(weak)) == "suspicious"
    assert verdict_for(score([("warning", "a")])) == "suspicious"
    # Many infos of one family stay clean; infos from several families add up.
    assert verdict_for(score([("info", "a")] * 30)) == "clean"
    assert verdict_for(score([("info", "a"), ("info", "a"), ("info", "b"), ("info", "b"), ("info", "c"), ("info", "c")])) == "suspicious"
    assert {verdict_for(x) for x in (0, 50, 150)} == {"clean", "suspicious", "cheater"}


def test_security_headers(env):
    client, _ = env
    r = client.get("/")
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"


def test_non_admin_agent_rejected(env):
    client, core = env
    pin = new_pin(client)
    exe, payload = download(client, pin)
    r = FakeAgent(client, exe, payload).hello(elevated=False)
    assert r["status"] == "rejected" and "administrator" in r["reason"]
    # The PIN is still usable by an elevated run.
    assert FakeAgent(client, exe, payload).hello()["status"] == "accepted"


def test_pin_ttl_15_plus_15(env):
    client, core = env
    before = int(time.time())
    r = client.post("/api/panel/pins", json={"note": "x", "ttl_minutes": 999})
    pin, expires = r.json()["pin"], r.json()["expires_at"]
    assert 15 * 60 - 5 <= expires - before <= 15 * 60 + 5  # TTL is fixed, client value ignored
    exe, payload = download(client, pin)
    agent = FakeAgent(client, exe, payload)
    agent.hello()
    d = client.get(f"/api/panel/pins/{pin}").json()
    assert d["expires_at"] == expires + 15 * 60  # +15 min once the scan started
    task = agent.answer_challenge()
    # Past the deadline the scan is stopped, partial results are kept.
    core.db.execute("UPDATE pins SET expires_at = ? WHERE pin = ?", (int(time.time()) - 1, pin))
    reply = agent.send({"type": "progress", "task_id": task["id"], "percent": 1, "message": "x"})
    assert reply["type"] == "abort"
    assert client.get(f"/api/panel/pins/{pin}").json()["status"] == "failed"


def test_sweeper_stops_scan_past_deadline(env):
    client, core = env
    pin = new_pin(client)
    exe, payload = download(client, pin)
    agent = FakeAgent(client, exe, payload)
    agent.hello()
    core.db.execute("UPDATE pins SET expires_at = ? WHERE pin = ?", (int(time.time()) - 1, pin))
    core.sweep()
    assert client.get(f"/api/panel/pins/{pin}").json()["status"] == "failed"


def test_api_base_and_pubkey(env):
    client, core = env
    assert core.settings.api_url == "http://testserver/api"
    r = client.get("/api/agent/pubkey")
    assert r.status_code == 200 and r.text == core.public_key
    import base64
    assert len(base64.b64decode(r.text)) == 32


def test_default_urls():
    from quirk_server.config import Settings

    s = Settings()
    assert s.public_url == "https://check.arbuz.lol" and s.api_url == "https://check.arbuz.lol/api"
    assert Settings(api_url_override="https://api.example.com/v1/").api_url == "https://api.example.com/v1"


def test_no_game_instance_notice(env):
    client, core = env
    pin = new_pin(client)
    exe, payload = download(client, pin)
    agent = FakeAgent(client, exe, payload)
    agent.hello()
    reply = agent.answer_challenge()
    notices_seen = []
    while reply["type"] == "task":
        notices_seen.append(reply.get("notices"))
        result = benign_result(reply)
        if result["kind"] == "processes":
            result["processes"] = [p for p in result["processes"] if p["name"] != "javaw.exe"]
        reply = agent.send({"type": "result", "task_id": reply["id"], "elapsed_ms": 10, "result": result})
    assert reply["type"] == "done"
    notice = {"code": "no_game", "text": "No game instance detected"}
    # before the process list arrives nothing is known; afterwards every message carries it
    assert notices_seen[0] == [] and notice in notices_seen[-1] and notice in reply["notices"]
    wait_analysis(core, pin)
    d = client.get(f"/api/panel/pins/{pin}").json()
    assert d["no_game"] is True
    # the game itself was never inspected: an error, skipped on purpose
    assert (d["status"], d["error_kind"], d["error_label"]) == ("error", "skipped", "Skipped intentionally")
    assert {(f["kind"], f["type"]) for f in d["failures"]} == {("memory_scan", "skipped"), ("jvm_probe", "skipped")}


def test_game_running_has_no_notice(env):
    client, core = env
    pin = new_pin(client)
    exe, payload = download(client, pin)
    agent = FakeAgent(client, exe, payload)
    agent.hello()
    final, _ = run_scan(agent)
    assert final["type"] == "done" and final["notices"] == []
    wait_analysis(core, pin)
    assert client.get(f"/api/panel/pins/{pin}").json()["no_game"] is False


def test_unknown_mod_upload_is_the_last_step(env):
    client, core = env
    pin = new_pin(client)
    exe, payload = download(client, pin)
    agent = FakeAgent(client, exe, payload)
    agent.hello()
    jar = {"path": "C:\\Users\\steve\\AppData\\Roaming\\.minecraft\\mods\\mystery.jar", "name": "mystery.jar", "size": 4096,
           "md5": "1" * 32, "sha1": "2" * 40, "sha512": "3" * 128, "zip_ok": True, "meta": {}, "entry_count": 4, "class_count": 2,
           "entry_samples": [], "nested_jars": []}
    specs = []

    def mutate(result):
        if result["kind"] == "mod_scan":
            result["jars"] = [jar]
        elif result["kind"] == "upload_files":
            specs.append(result)

    final, kinds = run_scan(agent, mutate)
    assert final["type"] == "done"
    assert kinds[-1] == "upload_files" and kinds.count("upload_files") == 1
    assert specs[0]["files"] == [{"path": jar["path"], "status": "missing"}]
    wait_analysis(core, pin)
    d = client.get(f"/api/panel/pins/{pin}").json()
    stage = next(s for s in d["stages"] if s["kind"] == "upload_files")
    assert stage["title"] == "Uploaded mods"
    assert [(f["severity"], f["title"]) for f in stage["report"]["findings"]] == [("info", "Mod file removed during the check")]


def test_moderators_see_only_their_own_checks(env):
    client, core = env
    from fastapi.testclient import TestClient

    from quirk_server.auth import create_user

    admin_pin = new_pin(client)  # created by the admin
    create_user(core.db, "alice", "correct horse battery 1")
    create_user(core.db, "bob", "correct horse battery 2")

    def login(name: str, pw: str) -> TestClient:
        c = TestClient(client.app)
        assert c.post("/api/auth/login", json={"username": name, "password": pw}).status_code == 200
        c.headers["X-CSRF-Token"] = c.get("/api/panel/me").json()["csrf"]
        return c

    alice, bob = login("alice", "correct horse battery 1"), login("bob", "correct horse battery 2")
    alice_pin = new_pin(alice)
    listed = lambda c: {p["pin"] for p in c.get("/api/panel/pins").json()["pins"]}  # noqa: E731
    assert listed(alice) == {alice_pin}
    assert listed(bob) == set()
    assert listed(client) >= {admin_pin, alice_pin}  # admins see every check
    # another moderator's check answers like a PIN that does not exist
    for method, url in (("get", f"/api/panel/pins/{alice_pin}"), ("post", f"/api/panel/pins/{alice_pin}/revoke"),
                        ("post", f"/api/panel/pins/{alice_pin}/reanalyze"), ("get", f"/api/panel/pins/{admin_pin}")):
        assert getattr(bob, method)(url).status_code == 404, url
    assert alice.get(f"/api/panel/pins/{alice_pin}").status_code == 200
    assert client.get(f"/api/panel/pins/{alice_pin}").status_code == 200


def test_client_evidence_is_for_admins_only(env):
    client, core = env
    import json as _json

    from fastapi.testclient import TestClient

    from quirk_server.auth import create_user
    from quirk_server.report import StageReport

    create_user(core.db, "carol", "correct horse battery 3")
    mod = TestClient(client.app)
    assert mod.post("/api/auth/login", json={"username": "carol", "password": "correct horse battery 3"}).status_code == 200
    mod.headers["X-CSRF-Token"] = mod.get("/api/panel/me").json()["csrf"]
    pin = new_pin(mod)
    pid = core.db.scalar("SELECT id FROM pins WHERE pin = ?", (pin,))
    rep = StageReport("memory_scan", "Memory")
    rep.add("detect", "Classes defined from memory by a hidden class loader", "generic", "memory_classes")
    rep.evidence_for("Doomsday", "javaw.exe: 'sMS`EqNZ_U' found 1x")
    rep.table("Signature hits, javaw.exe (PID 1)", ["Client", "Pattern"], [["Doomsday", "sMS`EqNZ_U"]], private=True)
    core.db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, raw, analysis) VALUES (?, 1, 'memory_scan', 0, NULL, ?)",
                    (pid, _json.dumps(rep.to_dict())))
    seen_by_mod = mod.get(f"/api/panel/pins/{pin}").json()
    text = _json.dumps(seen_by_mod)
    assert "sMS`EqNZ_U" not in text and '"evidence"' not in text
    stage = seen_by_mod["stages"][0]
    assert stage["kind"] == "clients"
    f = stage["report"]["findings"][0]
    assert f["title"] == "Doomsday client" and f["severity"] == "detect" and f["detail"] == ""
    seen_by_admin = client.get(f"/api/panel/pins/{pin}").json()
    assert "sMS`EqNZ_U" in _json.dumps(seen_by_admin)
    assert "sMS`EqNZ_U" in seen_by_admin["stages"][0]["report"]["findings"][0]["detail"]
    assert client.get(f"/api/panel/pins/{pin}/export").json()["clients"]["findings"][0]["title"] == "Doomsday client"
    # the client finding counts toward the verdict like any detect
    from quirk_server import store as _store

    assert _store.recompute_verdict(core.db, pid) == "cheater"
