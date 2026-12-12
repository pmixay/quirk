"""The Overview of a check: games, PC and Recycle Bin, from the raw results."""

from __future__ import annotations

from pathlib import Path

from quirk_server import overview
from quirk_server.analysis.context import pack_raw
from quirk_server.db import Database

LUNAR = ("C:\\Users\\steve\\.lunarclient\\jre\\bin\\javaw.exe -cp lunar.jar com.moonsworth.lunar.genesis.Genesis "
         "--version 1.8.9 --gameDir C:\\Users\\steve\\.lunarclient\\offline\\multiver")
FABRIC = ("C:\\Program Files\\Java\\bin\\javaw.exe -cp x.jar net.fabricmc.loader.impl.launch.knot.KnotClient "
          "--version fabric-loader-0.16.9-1.21.1 --gameDir C:\\Users\\steve\\AppData\\Roaming\\.minecraft")


def _db(tmp_path: Path, **raws) -> tuple[Database, int]:
    db = Database(tmp_path / "t.db")
    db.execute("INSERT INTO pins (pin, note, created_by, created_at, expires_at, status) VALUES ('AAAAAA', '', NULL, 0, 0, 'in_progress')")
    pin_id = db.scalar("SELECT id FROM pins")
    for i, (kind, raw) in enumerate(raws.items()):
        db.execute("INSERT INTO results (pin_id, task_id, kind, received_at, raw) VALUES (?, ?, ?, 0, ?)", (pin_id, i + 1, kind, pack_raw(raw)))
    return db, pin_id


def test_nothing_collected_yet(tmp_path):
    db, pin_id = _db(tmp_path)
    assert overview.overview(db, pin_id) == {"games": None, "server": None, "system": None, "recycle_bin": None}


def test_games_versions_and_launchers(tmp_path):
    procs = {"processes": [
        {"pid": 10, "name": "javaw.exe", "cmdline": LUNAR, "start_time_unix": 1000},
        {"pid": 11, "name": "javaw.exe", "cmdline": FABRIC},
        {"pid": 12, "name": "java.exe", "cmdline": "java -jar C:\\tools\\server-gui.jar"},  # not a game
        {"pid": 13, "name": "javaw.exe", "cmdline": ""},  # unreadable: a possible game
        {"pid": 14, "name": "chrome.exe", "cmdline": "chrome --version 1.2"},
    ]}
    db, pin_id = _db(tmp_path, processes=procs)
    games = overview.overview(db, pin_id)["games"]
    assert [(g["pid"], g["version"], g["profile"]) for g in games] == [
        (10, "1.8.9", None), (11, "1.21.1", "fabric-loader-0.16.9-1.21.1"), (13, None, None)]
    assert games[0]["client"] == "Lunar Client" and games[0]["started_at"] == 1000


def test_no_game_running(tmp_path):
    db, pin_id = _db(tmp_path, processes={"processes": [{"pid": 1, "name": "explorer.exe"}]})
    assert overview.overview(db, pin_id)["games"] == []


def test_system_and_recycle_bin(tmp_path):
    system = {"os_product": "Windows 11 Pro", "os_display_version": "24H2", "os_build": 26100, "cpu": "Ryzen 7",
              "ram_mb": 32768, "uptime_secs": 7200, "local_time_unix": 10_000}
    recycle = {"entries": [{"original_path": "C:\\a.txt", "deleted_unix": 500}, {"original_path": "C:\\b.txt", "deleted_unix": 900}],
               "bins": [["S-1-5-21-1", 800], ["S-1-5-21-2", 950], ["S-1-5-18", 0]]}
    db, pin_id = _db(tmp_path, system_info=system, recycle_bin=recycle)
    o = overview.overview(db, pin_id)
    assert o["system"] == {"os": "Windows 11 Pro 24H2 (build 26100)", "cpu": "Ryzen 7", "ram_gb": 32, "boot_at": 2800}
    assert o["recycle_bin"] == {"changed_at": 950, "items": 2, "last_deleted_at": 900}
    assert overview.recycle_bin({"entries": [], "bins": []}) == {"changed_at": None, "items": 0, "last_deleted_at": None}


def _log(path: str, text: str, mtime: int) -> dict:
    import base64

    return {"path": path, "modified_unix": mtime, "data": base64.b64encode(text.encode()).decode()}


GAME = {"processes": [{"pid": 10, "name": "javaw.exe", "cmdline": FABRIC, "start_time_unix": 1000}]}
LATEST = "C:\\Users\\steve\\AppData\\Roaming\\.minecraft\\logs\\latest.log"


def test_connected_server_from_the_game_log():
    log = ("[12:00:01] [Render thread/INFO]: Setting user: Steve\n"
           "[12:03:10] [Render thread/INFO]: Connecting to old.example.net, 25565\n"
           "[12:04:00] [Render thread/INFO]: Client disconnected with reason: Disconnected\n"
           "[12:05:42] [Render thread/INFO]: Connecting to play.example.net, 25570\n")
    files = {"files": [_log(LATEST, log, 2000),
                       _log("C:\\old\\logs\\latest.log", "[09:00:00] [main/INFO]: Connecting to stale.example.net, 25565\n", 500)]}
    assert overview.server(GAME, files) == {"state": "connected", "address": "play.example.net:25570", "time": "12:05:42",
                                            "source": LATEST}


def test_left_server_singleplayer_and_main_menu():
    left = "[10:00:00] [Render thread/INFO]: Connecting to mc.example.net, 25565\n[10:10:00] [Render thread/INFO]: Client disconnected with reason: Kicked\n"
    s = overview.server(GAME, {"files": [_log(LATEST, left, 2000)]})
    assert (s["state"], s["address"], s["time"], s["left_at"]) == ("disconnected", "mc.example.net", "10:00:00", "10:10:00")
    sp = "[10:00:00] [Server thread/INFO]: Starting integrated minecraft server version 1.21.1\n"
    assert overview.server(GAME, {"files": [_log(LATEST, sp, 2000)]})["state"] == "singleplayer"
    menu = "[10:00:00] [Render thread/INFO]: Setting user: Steve\n"
    assert overview.server(GAME, {"files": [_log(LATEST, menu, 2000)]})["state"] == "none"
    # a log older than the running game is from an earlier session
    assert overview.server(GAME, {"files": [_log(LATEST, left, 100)]}) is None


def test_server_from_the_launch_arguments_and_no_game():
    quick = {"processes": [{"pid": 10, "name": "javaw.exe", "start_time_unix": 1000,
                            "cmdline": FABRIC + " --quickPlayMultiplayer mc.example.net:25566"}]}
    assert overview.server(quick, None) == {"state": "launched", "address": "mc.example.net:25566", "time": None, "source": None}
    old = {"processes": [{"pid": 10, "name": "javaw.exe", "cmdline": LUNAR + " --server mc.example.net --port 25565"}]}
    assert overview.server(old, {"files": []})["address"] == "mc.example.net"
    assert overview.server({"processes": []}, {"files": [_log(LATEST, "Connecting to a.net, 25565", 2000)]}) is None
    assert overview.server(None, None) is None
