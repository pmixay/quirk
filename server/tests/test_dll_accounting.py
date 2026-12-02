"""DLL accounting: system / vendor DLLs are not "programs disguised as data",
while DLL-named images in user folders, cheat-named DLLs and disguised
executables stay detected."""

from __future__ import annotations

import base64
import time
from pathlib import Path

import pytest

from quirk_server.analysis import bam, libraries, prefetch, processes, registry, userassist
from quirk_server.analysis.bam import judge_executed
from quirk_server.analysis.context import AnalysisContext, pack_raw
from quirk_server.config import Settings
from quirk_server.db import Database

T0 = int(time.time()) - 3600
FILETIME_DIFF = 11_644_473_600
MUI_KEY = "HKU\\S-1\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache"


@pytest.fixture()
def ctx(tmp_path: Path) -> AnalysisContext:
    settings = Settings()
    settings.data_dir = tmp_path
    db = Database(tmp_path / "t.db")
    db.execute("INSERT INTO pins (pin, note, created_by, created_at, expires_at, status) VALUES ('AAAAAA', '', NULL, ?, ?, 'in_progress')",
               (T0, T0 + 1800))
    pin_id = db.scalar("SELECT id FROM pins WHERE pin = 'AAAAAA'")
    system = {"boot_time_unix": T0 - 86_400 * 3, "install_date_unix": T0 - 86_400 * 300,
              "volumes": [{"drive": "C:", "serial": 0xAA859A21, "device": "\\Device\\HarddiskVolume3"}]}
    db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, raw) VALUES (?, 1, 'system_info', ?, ?)",
               (pin_id, T0, pack_raw(system)))
    return AnalysisContext(db, settings, pin_id)


def loud(rep) -> list[tuple[str, str, str]]:
    return [(f.severity, f.title, f.detail) for f in rep.findings
            if f.severity in ("warning", "detect") and f.title != "Prefetch folder looks cleared"]


def levels(rep) -> list[str]:
    return [f.severity for f in rep.findings]


# -- MuiCache -----------------------------------------------------------------

def _val(name: str, text: str = "x") -> dict:
    return {"name": name, "kind": 1, "data": base64.b64encode(text.encode("utf-16-le") + b"\0\0").decode()}


def _mui(*names: str, key: str = MUI_KEY) -> dict:
    return {"keys": [{"path": key, "values": [_val(n) for n in names]}]}


SYSTEM_DLLS = [
    "C:\\WINDOWS\\system32\\shell32.dll",
    "C:\\Windows\\System32\\appresolver.dll",
    "C:\\WINDOWS\\system32\\windows.storage.dll",
    "C:\\WINDOWS\\system32\\explorerframe.dll",
]


def test_muicache_system_dlls_are_quiet_and_not_duplicated(ctx):
    names = []
    for p in SYSTEM_DLLS:
        names += [f"{p}.FriendlyAppName", f"{p}.ApplicationCompany"]
    names += ["@C:\\WINDOWS\\system32\\shell32.dll,-21787", "@C:\\Windows\\System32\\appresolver.dll,-1"]
    raw = _mui(*names)
    raw["keys"].append(_mui(*names, key="HKCU\\Software\\Microsoft\\Windows\\ShellNoRoam\\MUICache")["keys"][0])
    rep = registry.analyze(raw, ctx)
    assert loud(rep) == []
    assert len(registry.executed_paths(raw)) == len({p.lower() for p in SYSTEM_DLLS})


def test_muicache_user_dll_is_one_finding_not_two(ctx):
    exe = "C:\\Users\\Bob\\Downloads\\helper.dll"
    rep = registry.analyze(_mui(f"{exe}.FriendlyAppName", f"{exe}.ApplicationCompany"), ctx)
    assert [(s, d) for s, _, d in loud(rep)] == [("detect", exe)]


def test_muicache_cheat_named_dll_in_system32_still_detected(ctx):
    rep = registry.analyze(_mui("C:\\Windows\\System32\\nursultan.dll.FriendlyAppName"), ctx)
    assert any(s == "detect" for s, _, _ in loud(rep))


def test_muicache_png_named_executable_still_detected(ctx):
    rep = registry.analyze(_mui("C:\\Users\\Bob\\Downloads\\photo.png.FriendlyAppName"), ctx)
    assert [s for s, _, _ in loud(rep)] == ["detect"]


@pytest.mark.parametrize("path", [
    "C:\\Users\\Bob\\Desktop\\x.dll", "C:\\Users\\Bob\\AppData\\Local\\Temp\\x.dll",
    "C:\\Users\\Bob\\AppData\\Roaming\\x.dll", "D:\\cheats\\x.dll", "C:\\ProgramData\\x.dll",
    "C:\\Windows\\Temp\\x.dll", "C:\\Windows\\x.dll", "C:\\Windows\\Tasks\\x.dll", "C:\\Windows\\System32\\Tasks\\x.dll",
])
def test_dll_outside_trusted_locations_is_detected(path):
    assert [(s, c) for s, _, c, _ in judge_executed(path, None, 0)] == [("detect", "fake_ext")]


@pytest.mark.parametrize("path", [
    "C:\\Windows\\System32\\shell32.dll", "C:\\Windows\\SysWOW64\\x.dll", "c:\\windows\\winsxs\\amd64_x\\y.dll",
    "C:\\Windows\\System32\\DriverStore\\FileRepository\\x\\y.dll", "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.dll",
    "%SystemRoot%\\system32\\imageres.dll", "\\SystemRoot\\System32\\drivers\\x.sys",
])
def test_system_library_locations_are_quiet(path):
    assert judge_executed(path, None, 0) == []


def test_program_files_dll_is_context_only():
    assert [r[0] for r in judge_executed("C:\\Program Files\\Vendor\\tool.dll", None, 0)] == ["info"]


@pytest.mark.parametrize("ext", [".ocx", ".drv", ".ax", ".efi"])
def test_other_library_extensions_keep_the_old_warning_level(ext):
    assert [r[0] for r in judge_executed(f"C:\\Users\\Bob\\Downloads\\x{ext}", None, 0)] == ["warning"]


@pytest.mark.parametrize("ext", [".png", ".mp3", ".txt", ".jar", ".zip", ".jpg"])
def test_disguised_executable_extensions_stay_detect_everywhere(ext):
    assert [r[0] for r in judge_executed(f"C:\\Users\\Bob\\Downloads\\photo{ext}", None, 0)] == ["detect"]
    assert [r[0] for r in judge_executed(f"C:\\Program Files\\App\\x{ext}", None, 0)] == ["detect"]


def test_cheat_named_dll_is_detected_in_every_location():
    for p in ("C:\\Windows\\System32\\nursultan.dll", "C:\\Program Files\\X\\nursultan.dll", "C:\\Users\\Bob\\Downloads\\nursultan.dll"):
        assert "cheat_name" in [c for _, _, c, _ in judge_executed(p, None, 0)]


def test_resource_reference_detection():
    assert libraries.is_resource_reference("@C:\\WINDOWS\\system32\\shell32.dll,-21787")
    assert not libraries.is_resource_reference("C:\\Users\\Bob\\Downloads\\a.dll.FriendlyAppName")


# -- BAM / UserAssist -----------------------------------------------------------

def test_bam_system_dll_quiet_user_dll_detected(ctx):
    ft = (T0 - 1000 + FILETIME_DIFF) * 10_000_000
    raw = {"entries": [{"path": "\\Device\\HarddiskVolume3\\Windows\\System32\\shell32.dll", "filetime": ft, "sid": "S"},
                       {"path": "\\Device\\HarddiskVolume3\\Users\\Bob\\Downloads\\loader.dll", "filetime": ft, "sid": "S"}]}
    rep = bam.analyze(raw, ctx)
    assert [(s, d.split(",")[0]) for s, _, d in loud(rep)] == [("detect", "C:\\Users\\Bob\\Downloads\\loader.dll")]


def test_userassist_system_dll_quiet(ctx):
    ft = (T0 - 1000 + FILETIME_DIFF) * 10_000_000
    raw = {"entries": [{"name": "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\shell32.dll", "last_run_filetime": ft, "run_count": 2}]}
    assert loud(userassist.analyze(raw, ctx)) == []


# -- Prefetch -------------------------------------------------------------------

def _pf(exe: str, ref_dir: str | None, days_ago: float = 5) -> dict:
    refs = ["\\VOLUME{01d0-aa859a21}\\WINDOWS\\SYSTEM32\\NTDLL.DLL"]
    if ref_dir is not None:
        refs.append(f"\\VOLUME{{01d0-aa859a21}}{ref_dir}\\{exe}")
    return {"file_name": f"{exe}-AB12CD34.pf", "exe_name": exe, "run_count": 3, "last_runs_unix": [int(T0 - days_ago * 86400)],
            "created_unix": T0 - 10 * 86400, "modified_unix": T0 - days_ago * 86400, "references": refs}


def test_prefetch_vendor_dll_image_in_program_files_is_quiet(ctx):
    pf = _pf("DISKINTERNALS.PREVIEW.DLL", "\\PROGRAM FILES\\DISKINTERNALS\\UNERASER")
    rep = prefetch.analyze({"files": [pf]}, ctx)
    assert loud(rep) == [] and "info" not in [f.severity for f in rep.findings if f.category == "execution"]


def test_prefetch_other_dll_image_in_program_files_is_info(ctx):
    rep = prefetch.analyze({"files": [_pf("PREVIEW.DLL", "\\PROGRAM FILES\\SOMEVENDOR")]}, ctx)
    assert loud(rep) == [] and "info" in levels(rep)


def test_prefetch_dll_image_in_windows_is_info(ctx):
    rep = prefetch.analyze({"files": [_pf("ODD.DLL", "\\WINDOWS\\SYSTEM32")]}, ctx)
    assert loud(rep) == [] and "info" in levels(rep)


@pytest.mark.parametrize("folder", ["\\USERS\\BOB\\DOWNLOADS", "\\USERS\\BOB\\APPDATA\\LOCAL\\TEMP", "\\USERS\\BOB\\DESKTOP", "\\PROGRAMDATA\\X"])
def test_prefetch_dll_image_in_user_folder_is_detected(ctx, folder):
    rep = prefetch.analyze({"files": [_pf("LOADER.DLL", folder)]}, ctx)
    assert [s for s, _, _ in loud(rep)] == ["detect"]


def test_prefetch_vendor_name_copied_to_downloads_is_detected(ctx):
    pf = _pf("DISKINTERNALS.PREVIEW.DLL", "\\USERS\\BOB\\DOWNLOADS")
    assert [s for s, _, _ in loud(prefetch.analyze({"files": [pf]}, ctx))] == ["detect"]


def test_prefetch_dll_image_without_resolvable_path_stays_detect(ctx):
    assert [s for s, _, _ in loud(prefetch.analyze({"files": [_pf("LOADER.DLL", None)]}, ctx))] == ["detect"]


def test_prefetch_cheat_named_dll_in_program_files_is_detected(ctx):
    pf = _pf("NURSULTAN.DLL", "\\PROGRAM FILES\\X")
    assert any(s == "detect" for s, _, _ in loud(prefetch.analyze({"files": [pf]}, ctx)))


def test_prefetch_png_named_executable_still_detected(ctx):
    pf = _pf("PHOTO.PNG", "\\PROGRAM FILES\\X")
    assert [s for s, _, _ in loud(prefetch.analyze({"files": [pf]}, ctx))] == ["detect"]


# -- Running processes -----------------------------------------------------------

def _proc(name: str, path: str) -> dict:
    return {"pid": 4242, "name": name, "path": path, "cmdline": path, "start_time_unix": T0 - 60, "parent_pid": 1}


def test_running_dll_image_by_location(ctx):
    assert loud(processes.analyze({"processes": [_proc("x.dll", "C:\\Program Files\\V\\x.dll")]}, ctx)) == []
    rep = processes.analyze({"processes": [_proc("x.dll", "C:\\Users\\Bob\\Downloads\\x.dll")]}, ctx)
    assert [s for s, _, _ in loud(rep)] == ["detect"]
    rep = processes.analyze({"processes": [_proc("x.png", "C:\\Users\\Bob\\Downloads\\x.png")]}, ctx)
    assert [s for s, _, _ in loud(rep)] == ["detect"]
