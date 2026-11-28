"""File-type check: findings from the collector's output, truncation notes,
and the step's spec."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from quirk_server import plan
from quirk_server import signatures as sig
from quirk_server.analysis import filecheck

#: Output of the real collector on its hand-made fixture
#: (crates/agent/src/tasks/filecheck.rs, golden_fixture_matches_server_copy).
FIXTURE = json.loads(Path(__file__).with_name("filecheck_fixture.json").read_text())
NEW_FIELDS = ("stopped", "candidates", "files_seen", "cloud_skipped", "dirs_skipped", "unreadable", "mismatches_total")


def run(raw: dict):
    rep = filecheck.analyze(raw, None)
    return [(f.severity, f.title, f.detail.split(" is a ")[0]) for f in rep.findings], dict(rep.summary)


def test_fixture_findings():
    findings, summary = run(FIXTURE)
    assert findings == [
        ("detect", "Executable disguised as .jar", "AppData/Roaming/.minecraft/mods/cheat.jar"),
        ("warning", "Java class disguised as .zip", "AppData/Roaming/.minecraft/resourcepacks/pack.zip"),
        ("warning", "Archive/jar disguised as .dll", "AppData/Roaming/.minecraft/x.dll"),
        ("detect", "Executable disguised as .mp3", "Desktop/hitboxes.mp3"),
        ("warning", "File with the exact size of the 'mp3 hitboxes' loader", "Desktop/hitboxes.mp3"),
        ("warning", "Java class disguised as .pdf", "Desktop/loader.pdf"),
        # An empty folder named node_modules (no package.json) hides nothing.
        ("detect", "Executable disguised as .png", "Documents/fake/node_modules/hidden.png"),
        ("detect", "Executable disguised as .png", "Downloads/Telegram Desktop/autobuy.png"),
        ("warning", "Archive/jar disguised as .exe", "Downloads/broken.exe"),
        ("detect", "Executable disguised as .mp3", "Downloads/hitbox.mp3"),
    ]
    assert summary == {"Files inspected": 16, "Mismatches": 10, "Folders skipped": 1}


def test_same_findings_from_older_agents():
    # The same files reported by an agent without the new counters.
    old = {k: v for k, v in FIXTURE.items() if k not in NEW_FIELDS}
    assert run(old)[0] == run(FIXTURE)[0]
    assert run(old)[1] == {"Files inspected": 16, "Mismatches": 10}


def _notes(raw):
    return [(f.severity, f.title, f.detail) for f in filecheck.analyze(raw, None).findings if f.severity == "info"]


def test_truncation_is_reported():
    assert _notes(FIXTURE) == []
    budget = plan.FILE_CHECK_TIME_BUDGET_MS // 1000

    raw = dict(FIXTURE, truncated=True, stopped="time_budget", candidates=40, scanned=16)
    (note,) = _notes(raw)
    assert note[1] == "File type check was cut short"
    assert f"{budget} s time limit" in note[2] and "16 of the 40" in note[2]

    raw = dict(FIXTURE, truncated=True, stopped="time_budget")
    assert "while listing folders" in _notes(raw)[0][2]

    raw = dict(FIXTURE, truncated=True, stopped="max_files")
    assert "file limit" in _notes(raw)[0][2]

    raw = dict(FIXTURE, truncated=True, stopped="cancelled")
    assert "interrupted" in _notes(raw)[0][2]

    old = {k: v for k, v in FIXTURE.items() if k not in NEW_FIELDS}
    old["truncated"] = True
    assert _notes(old) == [("info", "File type check was cut short", "The walk hit a limit: some files were not inspected.")]

    raw = dict(FIXTURE, truncated=True, mismatches_total=2500)
    assert _notes(raw) == [("info", "Not every mismatch is listed", "2500 mismatches were found, the first 10 are listed.")]
    assert run(raw)[1]["Mismatches"] == 2500


def test_counters_shown():
    raw = dict(FIXTURE, cloud_skipped=1200, unreadable=3)
    summary = run(raw)[1]
    assert summary["Cloud-only files skipped"] == 1200 and summary["Unreadable files"] == 3


def test_wording():
    raws = [FIXTURE, dict(FIXTURE, truncated=True, stopped="time_budget", candidates=99),
            dict(FIXTURE, truncated=True, stopped="max_files"), dict(FIXTURE, truncated=True, mismatches_total=99)]
    for raw in raws:
        rep = filecheck.analyze(copy.deepcopy(raw), None)
        for text in [f.title for f in rep.findings] + [f.detail for f in rep.findings] + [k for k, _ in rep.summary]:
            assert "\u2014" not in text and "\u00b7" not in text, text


def test_spec_coordinates_with_agent():
    spec = plan._file_check(None)
    exts = [e for e, _ in spec["expected"]]
    assert sorted(exts) == sorted(e for e, p in sig.FILE_EXPECTED_MAGIC.items() if p)
    # Read order: disguise targets first, archives, then executables.
    assert exts[-4:] == list(plan.FILE_CHECK_READ_LAST)
    assert spec["roots"][0] == {"path": "%APPDATA%\\.minecraft", "max_depth": 3}
    assert spec["time_budget_ms"] == plan.FILE_CHECK_TIME_BUDGET_MS > 0
    assert spec["threads"] > 0 and spec["max_files"] >= 60_000
    assert {"name": "node_modules", "marker": "../package.json"} in spec["skip_dirs"]
    assert all(d["marker"] for d in spec["skip_dirs"]), "every skipped folder needs a marker"
