"""Recency window: traces from 30 min before the PIN was created onwards are
judged like traces during the check."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from quirk_server.analysis import recycle, usn
from quirk_server.analysis.common import relevant_deletion
from quirk_server.analysis.context import AnalysisContext, pack_raw
from quirk_server.config import Settings
from quirk_server.db import Database

T0 = int(time.time()) - 3600
FILETIME_DIFF = 11_644_473_600


@pytest.fixture()
def ctx(tmp_path: Path) -> AnalysisContext:
    settings = Settings()
    settings.data_dir = tmp_path
    db = Database(tmp_path / "t.db")
    db.execute("INSERT INTO pins (pin, note, created_by, created_at, expires_at, status) VALUES ('AAAAAA', '', NULL, ?, ?, 'in_progress')",
               (T0, T0 + 1800))
    pin_id = db.scalar("SELECT id FROM pins WHERE pin = 'AAAAAA'")
    system = {"boot_time_unix": T0 - 86_400 * 3, "install_date_unix": T0 - 86_400 * 300}
    db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, raw) VALUES (?, 1, 'system_info', ?, ?)",
               (pin_id, T0, pack_raw(system)))
    return AnalysisContext(db, settings, pin_id)


def _rec(name: str, parent: str, ts: int) -> dict:
    return {"name": name, "parent": parent, "time_unix": ts, "reasons": ["FILE_DELETE", "CLOSE"], "file_ref": 1}


def _usn(records: list[dict], journal_created: int | None = None) -> dict:
    jid = (journal_created + FILETIME_DIFF) * 10_000_000 if journal_created else 0
    return {"volumes": [{"volume": "C:", "journal_id": jid, "records": records}]}


def detects(rep) -> list[str]:
    return [f.title for f in rep.findings if f.severity == "detect"]


def test_deletion_shortly_before_the_pin_is_detected(ctx):
    rep = usn.analyze(_usn([_rec("helper.exe", "C:\\Users\\Bob\\Downloads", T0 - 20 * 60)]), ctx)
    assert detects(rep) == ["Executables/archives/mods deleted shortly before or during the check"]
    # every file with its full path and time, no boilerplate
    assert rep.findings[0].detail.startswith("- C:\\Users\\Bob\\Downloads\\helper.exe at ")
    assert "window" not in rep.findings[0].detail


def test_deletion_before_the_window_is_not(ctx):
    rep = usn.analyze(_usn([_rec("helper.exe", "C:\\Users\\Bob\\Downloads", T0 - 40 * 60)]), ctx)
    assert detects(rep) == []


def test_updater_cleanup_in_the_window_stays_quiet(ctx):
    recs = [
        _rec("chrome.dll", "C:\\Program Files\\Google\\Chrome\\Application\\131.0.1", T0 + 60),
        _rec("ffmpeg.dll", "C:\\Users\\Bob\\AppData\\Local\\Discord\\app-1.0.9170", T0 + 60),
        _rec("setup.exe", "C:\\Users\\Bob\\AppData\\Local\\Temp\\is-4F2K1.tmp", T0 - 5 * 60),
    ]
    assert detects(usn.analyze(_usn(recs), ctx)) == []


def test_prefetch_deletes_and_journal_reset_in_the_window(ctx):
    pf = [_rec(f"APP{i}.EXE-{i:08X}.pf", "C:\\Windows\\Prefetch", T0 - 10 * 60) for i in range(3)]
    rep = usn.analyze(_usn(pf, journal_created=T0 - 15 * 60), ctx)
    assert "Prefetch files deleted shortly before or during the check" in detects(rep)
    assert "USN journal on C: was recreated shortly before or during the check" in detects(rep)
    # a journal created a day before the check is old history: no finding
    rep = usn.analyze(_usn([], journal_created=T0 - 86_400), ctx)
    assert not [f for f in rep.findings if "recreated" in f.title]


def test_recycle_bin_window(ctx):
    raw = {"entries": [{"original_path": "C:\\Users\\Bob\\Desktop\\tool.exe", "deleted_unix": T0 - 25 * 60, "size": 10, "sid": "S"}],
           "bins": [["S", T0 - 25 * 60]]}
    assert detects(recycle.analyze(raw, ctx)) == ["Executables/archives deleted shortly before or during the check"]
    raw["entries"][0]["deleted_unix"] = T0 - 3 * 3600
    raw["bins"] = [["S", T0 - 3 * 3600]]
    assert detects(recycle.analyze(raw, ctx)) == []


@pytest.mark.parametrize(("path", "relevant"), [
    ("C:\\Users\\Bob\\Downloads\\loader.exe", True),
    ("C:\\Users\\Bob\\Desktop\\New folder\\x.rar", True),
    ("C:\\Users\\Bob\\AppData\\Roaming\\.minecraft\\mods\\a.jar", True),
    ("C:\\$Recycle.Bin\\S-1-5-21\\$RAB12.exe", True),
    ("D:\\stuff\\x.exe", True),
    ("C:\\Users\\Bob\\AppData\\Local\\Discord\\app-1.0.9\\x.dll", False),
    ("C:\\Program Files\\Google\\Chrome\\Application\\120\\chrome.dll", False),
    ("C:\\Users\\Bob\\AppData\\Local\\Temp\\is-ABC.tmp\\setup.exe", False),
    ("C:\\Windows\\Temp\\x.dll", False),
    ("D:\\SteamLibrary\\steamapps\\common\\x.dll", False),
])
def test_relevant_deletion(path, relevant):
    assert relevant_deletion(path) is relevant


def test_journal_turned_off_on_the_system_drive(ctx):
    """The agent reports the Win32 error code (ERROR_JOURNAL_NOT_ACTIVE = 1179)."""
    rep = usn.analyze({"volumes": [{"volume": "C:", "error": "query journal: error 1179"}]}, ctx)
    assert detects(rep) == ["USN journal on C: is turned off"]
    rep = usn.analyze({"volumes": [{"volume": "D:", "error": "query journal: error 1179"}]}, ctx)
    assert detects(rep) == []
    rep = usn.analyze({"volumes": [{"volume": "C:", "error": "open volume: error 5"}]}, ctx)
    assert detects(rep) == []


def _time_event(ts: int, reason: str, proc: str, delta_ms: int) -> dict:
    return {"channel": "System", "provider": "Microsoft-Windows-Kernel-General", "event_id": 1, "time_unix": ts,
            "data": [["NewTime", "2026-11-30T12:06:05Z"], ["OldTime", "2026-11-29T19:28:41Z"], ["TimeDeltaInMs", str(delta_ms)],
                     ["Reason", reason], ["ProcessName", proc]]}


def test_time_change_after_sleep_or_sync_is_not_flagged(ctx):
    from quirk_server.analysis import eventlogs

    svchost = "\\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe"
    quiet = [_time_event(T0, "2", "", 59_844_207),  # clock read back after sleep
             _time_event(T0, "1", svchost, 1407),  # Windows Time sync
             _time_event(T0, "3", "", 0)]  # time zone
    rep = eventlogs.analyze({"events": quiet}, ctx)
    assert not [f for f in rep.findings if f.category == "time"]
    rep = eventlogs.analyze({"events": [_time_event(T0, "1", "\\Device\\HarddiskVolume3\\Windows\\ImmersiveControlPanel\\SystemSettings.exe", -3_600_000)]}, ctx)
    f = [f for f in rep.findings if f.category == "time"]
    assert f and f[0].severity == "warning" and "SystemSettings.exe" in f[0].detail
    rep = eventlogs.analyze({"events": [_time_event(T0, "1", svchost, 7_200_000)]}, ctx)  # a big jump, even by the service
    assert [f for f in rep.findings if f.category == "time"]
