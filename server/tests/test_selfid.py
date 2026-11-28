"""The scanner never appears in its own findings or tables."""

from __future__ import annotations

from pathlib import Path

import pytest

from quirk_server.analysis.context import AnalysisContext, pack_raw
from quirk_server.analysis.selfid import SelfIdentity
from quirk_server.config import Settings
from quirk_server.db import Database


@pytest.fixture()
def ctx(tmp_path: Path) -> AnalysisContext:
    db = Database(tmp_path / "t.db")
    for pin in ("HVA97J", "OLD123"):
        db.execute("INSERT INTO pins (pin, note, created_by, created_at, expires_at, status) VALUES (?, '', NULL, 0, 0, 'finished')", (pin,))
    pin_id = db.scalar("SELECT id FROM pins WHERE pin = 'HVA97J'")
    db.execute("INSERT INTO sessions (id, pin_id, key_c2s, key_s2c, ip, agent_pid, created_at) VALUES ('s1', ?, x'00', x'00', '127.0.0.1', 920, 0)", (pin_id,))
    procs = {"processes": [
        {"pid": 920, "name": "quirk-HVA97J.exe", "path": "C:\\Users\\pk020\\Downloads\\quirk-HVA97J.exe"},
        {"pid": 777, "name": "javaw.exe", "path": "C:\\Program Files\\Java\\bin\\javaw.exe"},
        {"pid": 555, "name": "quirk-ZZZZZZ.exe", "path": "C:\\Users\\pk020\\Downloads\\quirk-ZZZZZZ.exe"},
    ]}
    probe = {"processes": [{"pid": 777, "module_name": "qpa1b2c3d4e5f6.dll", "injected": True}]}
    for i, (kind, raw) in enumerate((("processes", procs), ("jvm_probe", probe))):
        db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, raw) VALUES (?, ?, ?, 0, ?)", (pin_id, i, kind, pack_raw(raw)))
    return AnalysisContext(db, Settings(), pin_id)


def test_running_agent_is_removed_from_processes(ctx):
    names = [p["name"] for p in ctx.stage_raw("processes")["processes"]]
    # the scanner itself is gone; a cheat using a PIN this server never issued stays
    assert names == ["javaw.exe", "quirk-ZZZZZZ.exe"]


@pytest.mark.parametrize(("value", "is_self"), [
    ("C:\\Users\\pk020\\Downloads\\quirk-HVA97J.exe", True),
    ("\\Device\\HarddiskVolume3\\Users\\pk020\\Downloads\\quirk-HVA97J.exe", True),
    ("C:\\Users\\pk020\\Downloads\\quirk-OLD123 (1).exe", True),  # an earlier check by this server
    ("QUIRK-HVA97J.EXE-1A2B3C4D.pf", True),
    ("C:\\Users\\pk020\\Downloads\\quirk-HVA97J.exe.FriendlyAppName", True),  # MuiCache value name
    ("qpa1b2c3d4e5f6.dll", True),
    ("C:\\ProgramData\\quirk-a1b2c3d4e5f6\\qpa1b2c3d4e5f6.dll", True),
    ("quirk-a1b2c3d4e5f6", True),
    ("C:\\Users\\pk020\\AppData\\Local\\Temp\\quirk-agent.log", True),
    ("C:\\Users\\pk020\\Downloads\\quirk-ZZZZZZ.exe", False),  # never issued
    ("C:\\Users\\pk020\\Downloads\\quirk.exe", False),
    ("C:\\Users\\pk020\\Downloads\\nursultan.exe", False),
    ("qp000000000000.dll", False),
])
def test_is_self(ctx, value, is_self):
    assert ctx.self_identity().is_self(value) is is_self


def test_strip_covers_nested_lists(ctx):
    raw = {
        "files": [
            {"file_name": "QUIRK-HVA97J.EXE-1A2B3C4D.pf", "exe_name": "QUIRK-HVA97J.EXE", "references": []},
            {"file_name": "JAVAW.EXE-0B1C2D3E.pf", "exe_name": "JAVAW.EXE",
             "references": ["\\VOLUME{01d}\\PROGRAMDATA\\QUIRK-A1B2C3D4E5F6\\QPA1B2C3D4E5F6.DLL", "\\VOLUME{01d}\\WINDOWS\\SYSTEM32\\NTDLL.DLL"]},
        ],
        "volumes": [{"volume": "C:", "records": [{"name": "quirk-HVA97J.exe"}, {"name": "cheat.exe"}, {"name": "quirk-a1b2c3d4e5f6"}]}],
    }
    out = ctx.self_identity().strip(raw)
    assert [f["exe_name"] for f in out["files"]] == ["JAVAW.EXE"]
    assert out["files"][0]["references"] == ["\\VOLUME{01d}\\WINDOWS\\SYSTEM32\\NTDLL.DLL"]
    assert [r["name"] for r in out["volumes"][0]["records"]] == ["cheat.exe"]
    assert isinstance(ctx.self_identity(), SelfIdentity)
