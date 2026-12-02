"""Mod uploads: storage, selection, intake, the upload stage in a scan, and
the panel mod scanner."""

from __future__ import annotations

import base64
import hashlib
import io
import os
import time
import zipfile

import jarfixtures as J
import pytest
from test_flow import FakeAgent, benign_result, download, env, new_pin, wait_analysis  # noqa: F401 - env is a fixture

from quirk_server.modcheck.cache import ModCache
from quirk_server.modcheck.uploads import FileStore, candidates

MODS = "C:\\Users\\steve\\AppData\\Roaming\\.minecraft\\mods\\"


def jar_info(path: str, data: bytes, **over) -> dict:
    d = {
        "path": path, "name": path.rsplit("\\", 1)[-1], "size": len(data), "modified_unix": int(time.time()) - 3600,
        "md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(), "sha512": hashlib.sha512(data).hexdigest(),
        "zip_ok": True, "meta": {"sources": []}, "entry_count": 3, "class_count": 1, "entry_samples": [], "nested_jars": [],
    }
    d.update(over)
    return d


def random_jar(n: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        z.writestr("fabric.mod.json", J.fabric_json(f"m{n}", f"Mod {n}"))
        z.writestr("data/blob.bin", os.urandom(600_000))
    return buf.getvalue()


def run_with_files(agent: FakeAgent, jars: list[dict], files: dict[str, bytes], answer=None):
    """Runs a scan whose mod_scan reports ``jars``; upload tasks are answered
    from ``files`` (path -> bytes) unless ``answer`` says otherwise."""
    reply = agent.answer_challenge()
    uploads = []
    while reply["type"] == "task":
        task = reply
        result = benign_result(task)
        kind = task["spec"]["kind"]
        if kind == "mod_scan":
            result["jars"] = jars
        elif kind == "upload_files":
            uploads.append(task["spec"])
            result = {"kind": "upload_files", "files": [], "total_bytes": 0}
            for req in task["spec"]["files"]:
                entry = answer(req) if answer else None
                if entry is None:
                    data = files[req["path"]]
                    entry = {"path": req["path"], "status": "sent", "size": len(data),
                             "sha256": hashlib.sha256(data).hexdigest(), "sha512": hashlib.sha512(data).hexdigest(),
                             "data": base64.b64encode(data).decode()}
                result["files"].append(entry)
        reply = agent.send({"type": "result", "task_id": task["id"], "elapsed_ms": 10, "result": result})
    return reply, uploads


def scan(client, core, jars, files, answer=None):
    pin = new_pin(client)
    exe, payload = download(client, pin)
    agent = FakeAgent(client, exe, payload)
    assert agent.hello()["status"] == "accepted"
    final, uploads = run_with_files(agent, jars, files, answer)
    assert final["type"] == "done"
    wait_analysis(core, pin, timeout=30)
    d = client.get(f"/api/panel/pins/{pin}").json()
    stage = next(s for s in d["stages"] if s["kind"] == "upload_files")
    return d, stage, uploads


# ---------------------------------------------------------------------------
# scan flow
# ---------------------------------------------------------------------------


def test_unknown_mods_are_uploaded_analysed_and_never_requested_again(env):
    client, core = env
    cheat, clean = J.cheat_mod(), J.clean_mod()
    files = {MODS + "sodiumplus.jar": cheat, MODS + "tidyhud.jar": clean, MODS + "copy\\tidyhud.jar": clean}
    jars = [jar_info(p, b) for p, b in files.items()]
    d, stage, uploads = scan(client, core, jars, files)
    # one upload task, one request per distinct file, with the expected hashes
    assert len(uploads) == 1
    req = {f["path"]: f for f in uploads[0]["files"]}
    assert set(req) == {MODS + "sodiumplus.jar", MODS + "tidyhud.jar"}
    assert req[MODS + "tidyhud.jar"]["sha512"] == hashlib.sha512(clean).hexdigest()
    assert uploads[0]["max_file_bytes"] == 32 << 20 and uploads[0]["max_total_bytes"] == 32 << 20
    rep = stage["report"]
    det = [f for f in rep["findings"] if f["severity"] == "detect"]
    assert any(f["title"] == "Cheat client website in the code" and "sodiumplus.jar" in f["detail"] for f in det), rep["findings"]
    assert d["verdict"] == "cheater"
    analysed = next(t for t in rep["tables"] if t["title"] == "Analysed jars")
    assert {r[0] for r in analysed["rows"]} == {"sodiumplus.jar", "tidyhud.jar"}
    store = FileStore(core.db, core.settings)
    rec = store.get(hashlib.sha256(cheat).hexdigest())
    assert rec is not None and rec.stored and rec.source == "scan" and rec.deep_verdict == "cheat"
    assert store.path(rec.sha256).read_bytes() == cheat
    # raw result keeps metadata only
    raw = client.get(f"/api/panel/pins/{d['pin']}/export").json()["results"]["upload_files"]["raw"]
    assert all("data" not in f for f in raw["files"]) and raw["bytes"] == len(cheat) + len(clean)

    # a second scan with the same files asks for nothing and still reports
    d2, stage2, uploads2 = scan(client, core, jars, files)
    assert uploads2 == [{"kind": "upload_files", "files": [], "max_file_bytes": 32 << 20, "max_total_bytes": 32 << 20}]
    assert any(f["title"] == "Cheat client website in the code" for f in stage2["report"]["findings"])
    rows = next(t for t in stage2["report"]["tables"] if t["title"] == "Analysed jars")["rows"]
    assert {r[4] for r in rows} == {"earlier"}


def test_known_mods_are_not_uploaded(env):
    client, core = env
    clean = J.clean_mod()
    ModCache(core.db).set_override(hashlib.sha512(clean).hexdigest(), "clean")
    files = {MODS + "tidyhud.jar": clean}
    vanilla = MODS.replace("mods\\", "versions\\1.20.1\\1.20.1.jar")
    jars = [jar_info(MODS + "tidyhud.jar", clean), jar_info(vanilla, b"vanilla client"), jar_info(MODS + "nohash.jar", b"x", md5=None, sha1=None, sha512=None)]
    d, stage, uploads = scan(client, core, jars, files)
    assert uploads == []
    assert stage["report"]["findings"][0]["title"] == "Check skipped"


def test_upload_is_chunked_within_the_task_cap(env):
    client, core = env
    core.settings.upload_max_task_mb = 1
    core.settings.upload_max_file_mb = 1
    files = {MODS + f"m{i}.jar": random_jar(i) for i in range(3)}
    jars = [jar_info(p, b) for p, b in files.items()]
    d, stage, uploads = scan(client, core, jars, files)
    assert [len(u["files"]) for u in uploads] == [1, 1, 1]
    assert all(u["max_total_bytes"] == 1 << 20 for u in uploads)
    rep = stage["report"]
    assert dict(rep["summary"])["Uploaded in this check"] == 3


def test_scan_budget_and_file_cap(env):
    client, core = env
    core.settings.upload_max_scan_mb = 1
    files = {MODS + f"m{i}.jar": random_jar(i) for i in range(3)}
    jars = [jar_info(p, b) for p, b in files.items()]
    d, stage, uploads = scan(client, core, jars, files)
    assert sum(len(u["files"]) for u in uploads) == 1
    not_up = next(t for t in stage["report"]["tables"] if t["title"] == "Not uploaded")["rows"]
    assert len(not_up) == 2 and all("budget" in r[3] for r in not_up)


def test_changed_and_tampered_uploads(env):
    client, core = env
    a, b, c = J.clean_mod(), J.suspicious_mod(), J.cheat_mod()
    files = {MODS + "a.jar": a, MODS + "b.jar": b, MODS + "c.jar": c}
    jars = [jar_info(p, data) for p, data in files.items()]

    def answer(req):
        if req["path"].endswith("a.jar"):
            return {"path": req["path"], "status": "changed", "size": 10, "sha512": "ab" * 64}
        if req["path"].endswith("b.jar"):  # bytes of another file
            return {"path": req["path"], "status": "sent", "size": len(c), "data": base64.b64encode(c).decode()}
        return {"path": req["path"], "status": "missing"}

    d, stage, uploads = scan(client, core, jars, files, answer)
    titles = {(f["severity"], f["title"]) for f in stage["report"]["findings"]}
    assert ("warning", "Mod file changed during the check") in titles
    assert ("warning", "Uploaded file does not match the mod scan") in titles
    assert ("info", "Mod file removed during the check") in titles
    assert FileStore(core.db, core.settings).find(sha512=hashlib.sha512(c).hexdigest()) is None  # mismatch never stored
    # each path is tried once; nothing is asked again
    assert len(uploads) == 1


def test_candidates_skip_rules(env):
    client, core = env
    data = J.clean_mod()
    cands, skipped = candidates(core.db, core.settings, {"jars": [
        jar_info(MODS + "a.jar", data), jar_info(MODS + "b.jar", data),
        jar_info(MODS + "broken.jar", b"zz", zip_ok=False),
        jar_info(MODS.replace("mods\\", "versions\\MyClient\\MyClient.jar"), b"custom client"),
    ]})
    assert [c.paths for c in cands] == [[MODS + "a.jar", MODS + "b.jar"], [MODS.replace("mods\\", "versions\\MyClient\\MyClient.jar")]]
    assert cands[1].client_jar and skipped["not a zip"] == 1


def test_retention_deletes_bytes_but_keeps_analysis(env):
    client, core = env
    store = FileStore(core.db, core.settings)
    rec = store.put(J.clean_mod(), file_name="tidyhud.jar", source="panel")
    store.deep(rec)
    assert store.purge(30, now=int(time.time()) + 31 * 86400) == 1
    rec2 = store.get(rec.sha256)
    assert not rec2.stored and rec2.deep_current and not store.path(rec.sha256).exists()
    assert store.deep(rec2) is not None  # cached result still served


# ---------------------------------------------------------------------------
# panel mod scanner
# ---------------------------------------------------------------------------


def upload(client, data: bytes, name: str = "mod.jar"):
    return client.post("/api/panel/modscan", content=data, headers={"X-File-Name": name, "Content-Type": "application/java-archive"})


def test_panel_scan_results(env):
    client, core = env
    r = upload(client, J.clean_mod(), "tidyhud-1.2.0.jar")
    assert r.status_code == 200, r.text
    c = r.json()
    assert c["verdict"] == "clean" and c["file_name"] == "tidyhud-1.2.0.jar" and not c["cached"]
    assert c["meta"]["name"] == "Tidy HUD" and c["lookups"]["hashdb"] is None
    assert c["lookups"]["modrinth"]["status"] == "disabled"
    assert any(t["title"] == "Mixins" for t in c["tables"])

    r = upload(client, J.cheat_mod(), "sodium-plus.jar")
    c2 = r.json()
    assert c2["verdict"] == "cheat"
    assert {f["title"] for f in c2["findings"] if f["severity"] == "detect"} >= {"Cheat client website in the code", "Cheat client signature in the code"}

    # same bytes again: cached analysis
    again = upload(client, J.clean_mod(), "renamed.jar").json()
    assert again["cached"] and again["sha256"] == c["sha256"] and again["file_name"] == "renamed.jar"
    recent = client.get("/api/panel/modscan/recent").json()["files"]
    assert {f["sha256"] for f in recent} == {c["sha256"], c2["sha256"]}
    got = client.get(f"/api/panel/modscan/{c2['sha256']}").json()
    assert got["verdict"] == "cheat" and got["cached"]
    assert client.get("/api/panel/modscan/" + "0" * 64).status_code == 404
    assert client.get("/api/panel/modscan/../../etc").status_code == 404


def test_panel_scan_name_rules_and_override(env):
    client, core = env
    data = J.jar({"fabric.mod.json": J.fabric_json("nursultan", "Nursultan Client"), "a/A.class": J.ClassBuilder("a/A").build()})
    c = upload(client, data, "nursultan.jar").json()
    assert c["verdict"] == "cheat"
    ModCache(core.db).set_override(hashlib.sha512(J.clean_mod()).hexdigest(), "cheat", note="reported")
    c = upload(client, J.clean_mod(), "x.jar").json()
    assert c["verdict"] == "cheat" and c["lookups"]["override"]["verdict"] == "cheat"
    assert c["findings"][0]["title"] == "Marked as cheat by a moderator"


def test_panel_scan_limits_and_auth(env):
    client, core = env
    assert upload(client, b"MZ\x90\x00 not a zip", "x.jar").status_code == 415
    assert upload(client, b"", "x.jar").status_code == 415
    core.settings.modscan_max_file_mb = 1
    assert upload(client, random_jar(1) + random_jar(2), "big.jar").status_code == 413
    csrf = client.headers.pop("X-CSRF-Token")
    assert upload(client, J.clean_mod()).status_code == 403
    client.headers["X-CSRF-Token"] = csrf
    from fastapi.testclient import TestClient

    anon = TestClient(client.app)
    assert anon.post("/api/panel/modscan", content=J.clean_mod()).status_code == 401
    assert anon.get("/api/panel/modscan/recent").status_code == 401


def test_panel_scan_rate_limit(env):
    client, core = env
    codes = [upload(client, b"nope").status_code for _ in range(12)]
    assert codes[:10] == [415] * 10 and codes[10:] == [429, 429]


@pytest.mark.parametrize("name,expected", [("..\\..\\evil.jar", "evil.jar"), ("a%2Fb%2Fc.jar", "c.jar"), ("", "upload.jar")])
def test_panel_file_name_is_sanitised(env, name, expected):
    client, core = env
    assert upload(client, J.clean_mod(), name).json()["file_name"] == expected
