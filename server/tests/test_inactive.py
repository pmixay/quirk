"""Inactive threats: a named cheat with no trace in the 7 days before the PIN
is still listed with the detects, marked inactive and scored like a warning.
Recent traces stay active detects; generic evidence (disguised programs) goes
inactive only when its run is known to be old."""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path

import pytest

from quirk_server import store
from quirk_server.analysis import bam, eventlogs, prefetch, recycle, registry, usn
from quirk_server.analysis.context import AnalysisContext, pack_raw
from quirk_server.config import Settings
from quirk_server.db import Database
from quirk_server.report import StageReport

T0 = int(time.time()) - 3600
DAY = 86_400
FILETIME_DIFF = 11_644_473_600
MUI_KEY = "HKU\\S-1\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache"


def ft(ts: int) -> int:
    return (ts + FILETIME_DIFF) * 10_000_000


@pytest.fixture()
def ctx(tmp_path: Path) -> AnalysisContext:
    settings = Settings()
    settings.data_dir = tmp_path
    db = Database(tmp_path / "t.db")
    db.execute("INSERT INTO pins (pin, note, created_by, created_at, expires_at, status) VALUES ('AAAAAA', '', NULL, ?, ?, 'finished')",
               (T0, T0 + 1800))
    pin_id = db.scalar("SELECT id FROM pins WHERE pin = 'AAAAAA'")
    system = {"boot_time_unix": T0 - 3 * DAY, "install_date_unix": T0 - 300 * DAY}
    db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, raw) VALUES (?, 1, 'system_info', ?, ?)",
               (pin_id, T0, pack_raw(system)))
    return AnalysisContext(db, settings, pin_id)


def detects(rep) -> list[tuple[str, bool]]:
    return [(f.title, f.inactive) for f in rep.findings if f.severity == "detect"]


def _pf(name: str, last: int) -> dict:
    return {"files": [{"file_name": f"{name.upper()}-C453E2C6.pf", "exe_name": name.upper(), "last_runs_unix": [last],
                       "run_count": 3, "references": []}]}


# -- prefetch -------------------------------------------------------------------

def test_prefetch_named_cheat_run_10_days_ago_is_inactive(ctx):
    assert detects(prefetch.analyze(_pf("nursultan.exe", T0 - 10 * DAY), ctx)) == [("Nursultan was run", True)]


def test_prefetch_named_cheat_run_2_days_ago_is_active(ctx):
    assert detects(prefetch.analyze(_pf("nursultan.exe", T0 - 2 * DAY), ctx)) == [("Nursultan was run", False)]


def test_prefetch_named_cheat_run_in_the_window_is_active(ctx):
    assert detects(prefetch.analyze(_pf("nursultan.exe", T0 - 10 * 60), ctx)) == [
        ("Nursultan was run shortly before or during the check", False)]


def test_renamed_prefetch_file_is_never_inactive(ctx):
    raw = {"files": [{"file_name": "NOTEPAD.EXE-C453E2C6.pf", "exe_name": "NURSULTAN.EXE", "last_runs_unix": [T0 - 40 * DAY],
                      "references": []}]}
    found = detects(prefetch.analyze(raw, ctx))
    assert ("Renamed prefetch file", False) in found
    assert ("Nursultan was run", True) in found


# -- BAM / MuiCache (judge_executed) --------------------------------------------

def _bam(path: str, ts: int) -> dict:
    return {"entries": [{"path": path, "filetime": ft(ts), "sid": "S-1"}]}


def test_bam_named_cheat_old_and_recent(ctx):
    exe = "C:\\Users\\Bob\\Downloads\\Nursultan.exe"
    assert detects(bam.analyze(_bam(exe, T0 - 9 * DAY), ctx)) == [("Nursultan was run", True)]
    assert detects(bam.analyze(_bam(exe, T0 - 6 * DAY), ctx)) == [("Nursultan was run", False)]


def test_disguised_program_with_a_known_old_run_is_inactive(ctx):
    exe = "C:\\Users\\Bob\\Downloads\\photo.png"
    assert detects(bam.analyze(_bam(exe, T0 - 20 * DAY), ctx)) == [("Program disguised as a .png file was run", True)]
    assert detects(bam.analyze(_bam(exe, T0 - 1 * DAY), ctx)) == [("Program disguised as a .png file was run", False)]


def _mui(*names: str) -> dict:
    val = base64.b64encode("x".encode("utf-16-le") + b"\0\0").decode()
    return {"keys": [{"path": MUI_KEY, "values": [{"name": n, "kind": 1, "data": val} for n in names]}]}


def test_muicache_keeps_no_time_named_cheat_is_inactive(ctx):
    rep = registry.analyze(_mui("C:\\Users\\Bob\\Desktop\\Nursultan.exe.FriendlyAppName"), ctx)
    assert detects(rep) == [("Nursultan was run (MuiCache)", True)]
    assert "keeps no run time" in rep.findings[0].detail


def test_muicache_disguise_without_time_stays_active(ctx):
    # generic evidence is not weakened when its time is unknown
    rep = registry.analyze(_mui("C:\\Users\\Bob\\Downloads\\photo.png.FriendlyAppName"), ctx)
    assert detects(rep) == [("Program disguised as a .png file was run (MuiCache)", False)]


# -- journal, Recycle Bin, Defender ---------------------------------------------

def test_journal_cheat_file_old_and_recent(ctx):
    def rec(ts):
        return {"volumes": [{"volume": "C:", "journal_id": 0, "records": [
            {"name": "nursultan.jar", "parent": "C:\\Users\\Bob\\Downloads", "time_unix": ts, "reasons": ["FILE_CREATE"], "file_ref": 1}]}]}
    assert detects(usn.analyze(rec(T0 - 8 * DAY), ctx)) == [("Nursultan file created", True)]
    assert detects(usn.analyze(rec(T0 - 3 * DAY), ctx)) == [("Nursultan file created", False)]


def test_recycle_bin_cheat_file_deleted_long_ago_is_inactive(ctx):
    raw = {"entries": [{"original_path": "C:\\Users\\Bob\\Downloads\\nursultan.jar", "deleted_unix": T0 - 30 * DAY}]}
    assert detects(recycle.analyze(raw, ctx)) == [("Nursultan file in the Recycle Bin", True)]


def test_defender_event_age(ctx):
    def ev(ts):
        return {"events": [{"channel": "Microsoft-Windows-Windows Defender/Operational", "event_id": 1116, "time_unix": ts,
                            "data": [["Path", "file:_C:\\Users\\Bob\\Downloads\\nursultan.exe"], ["Threat Name", "HackTool:Win32/X"]]}]}
    old = [d for d in detects(eventlogs.analyze(ev(T0 - 12 * DAY), ctx)) if d[0].startswith("Defender")]
    new = [d for d in detects(eventlogs.analyze(ev(T0 - 2 * DAY), ctx)) if d[0].startswith("Defender")]
    assert old == [("Defender detected a Nursultan file", True)]
    assert new == [("Defender detected a Nursultan file", False)]


# -- report and verdict ---------------------------------------------------------

def test_report_orders_active_first_and_max_severity():
    rep = StageReport("x", "X")
    rep.add("detect", "old", inactive=True)
    rep.add("detect", "new")
    d = rep.to_dict()
    assert [f["title"] for f in d["findings"]] == ["new", "old"]
    only_old = StageReport("y", "Y")
    only_old.add("detect", "old", inactive=True)
    assert only_old.max_severity == "warning"


def _store(ctx, kind: str, rep: StageReport, task: int) -> None:
    ctx.db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, raw, analysis) VALUES (?, ?, ?, ?, ?, ?)",
                   (ctx.pin_id, task, kind, T0, pack_raw({}), json.dumps(rep.to_dict())))


def _pin(ctx):
    return ctx.db.query_one("SELECT verdict, score, n_detect, n_warning, max_severity FROM pins WHERE id = ?", (ctx.pin_id,))


def test_only_inactive_detects_give_suspicious_not_cheater(ctx):
    _store(ctx, "prefetch", prefetch.analyze(_pf("nursultan.exe", T0 - 10 * DAY), ctx), 2)
    assert store.recompute_verdict(ctx.db, ctx.pin_id) == "suspicious"
    row = _pin(ctx)
    assert row["n_detect"] == 1  # still listed with the detects
    assert row["max_severity"] == "warning"


def test_an_active_detect_gives_cheater(ctx):
    _store(ctx, "prefetch", prefetch.analyze(_pf("nursultan.exe", T0 - 10 * DAY), ctx), 2)
    _store(ctx, "bam", bam.analyze(_bam("C:\\Users\\Bob\\Downloads\\Nursultan.exe", T0 - 1 * DAY), ctx), 3)
    assert store.recompute_verdict(ctx.db, ctx.pin_id) == "cheater"
    assert _pin(ctx)["n_detect"] == 2


def test_truncated_prefetch_name_is_not_an_unusual_extension(ctx):
    """Prefetch keeps 29 characters: Defender's AM_DELTA_PATCH_1.463.461.0.EXE becomes '.EX'."""
    raw = {"files": [{"file_name": "AM_DELTA_PATCH_1.463.461.0.EX-A321B295.pf", "exe_name": "AM_DELTA_PATCH_1.463.461.0.EX",
                      "last_runs_unix": [T0 - 3600], "references": []}]}
    rep = prefetch.analyze(raw, ctx)
    assert not [f for f in rep.findings if f.severity in ("warning", "detect") and "unusual extension" in f.title]
    # a short name with a strange extension is still flagged
    raw["files"][0].update(file_name="TOOL.EX-A321B295.pf", exe_name="TOOL.EX")
    rep = prefetch.analyze(raw, ctx)
    assert [f.title for f in rep.findings if "unusual extension" in f.title]
