"""ModChecker end to end: hash DB, Modrinth (mocked), cache, rules, report."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from quirk_server.analysis.context import AnalysisContext
from quirk_server.config import Settings
from quirk_server.db import Database
from quirk_server.modcheck import ModChecker, rules
from quirk_server.modcheck.checker import names_related

FLUDDY_HACK = "441c35c1af0a974132b40c5e331ae122"
FLUDDY_NORMAL = "09a20b604fca05c896160672139bfd2b"
DAY = 86_400
T0 = 1_780_000_000


def h512(tag: str) -> str:
    return (tag.encode().hex() + "0" * 128)[:128]


def h1(tag: str) -> str:
    return (tag.encode().hex() + "1" * 40)[:40]


def md5(tag: str) -> str:
    return (tag.encode().hex() + "2" * 32)[:32]


def jar(
    name: str,
    tag: str | None = None,
    *,
    folder: str = r"C:\Users\p\AppData\Roaming\.minecraft\mods",
    meta: dict | None = None,
    samples: list[str] | None = None,
    nested: list[tuple[str, int]] | None = None,
    md5_hex: str | None = None,
    sha512: str | None = "auto",
    zip_ok: bool = True,
) -> dict:
    tag = tag or name
    m = {"name": None, "version": None, "mod_id": None, "loader": "fabric", "authors": [], "description": None,
         "main_class": None, "sources": ["fabric.mod.json"]}
    m.update(meta or {})
    return {
        "path": f"{folder}\\{name}",
        "name": name,
        "size": 250_000,
        "modified_unix": T0 - 3600,
        "created_unix": T0 - 7200,
        "md5": md5_hex or md5(tag),
        "sha1": h1(tag),
        "sha512": h512(tag) if sha512 == "auto" else sha512,
        "zip_ok": zip_ok,
        "meta": m,
        "entry_count": 120,
        "class_count": 90,
        "entry_samples": samples or [],
        "nested_jars": [{"name": n, "size": s} for n, s in (nested or [])],
    }


def raw_of(*jars: dict, archives: list[dict] | None = None, truncated: bool = False) -> dict:
    return {
        "scanned_dirs": [r"C:\Users\p\AppData\Roaming\.minecraft"],
        "jars": list(jars),
        "archives": archives or [],
        "archives_total": len(archives or []),
        "truncated": truncated,
        "errors": [],
    }


class FakeModrinth:
    """Mock Modrinth API: ``versions`` maps a hash to (project_id, slug, title, version)."""

    def __init__(self) -> None:
        self.versions: dict[str, tuple[str, str, str, str]] = {}
        self.calls: list[dict] = []
        self.fail: str | None = None  # None | "http500" | "transport"

    def add(self, hash_hex: str, project_id: str, slug: str, title: str, version: str = "1.0.0") -> None:
        self.versions[hash_hex] = (project_id, slug, title, version)

    @property
    def lookups(self) -> list[dict]:
        return [c for c in self.calls if c["path"].endswith("/version_files")]

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        entry = {"path": path, "ua": request.headers.get("user-agent")}
        if request.method == "POST":
            entry["body"] = json.loads(request.content)
        self.calls.append(entry)
        if self.fail == "transport":
            raise httpx.ConnectError("no route to host")
        if self.fail == "http500":
            return httpx.Response(500, text="oops")
        if path.endswith("/version_files"):
            out = {}
            for h in entry["body"]["hashes"]:
                if h in self.versions:
                    pid, _, _, ver = self.versions[h]
                    out[h] = {
                        "id": "ver" + pid,
                        "project_id": pid,
                        "version_number": ver,
                        "name": ver,
                        "loaders": ["fabric"],
                        "files": [{"hashes": {entry["body"]["algorithm"]: h}, "filename": "x.jar", "primary": True}],
                    }
            return httpx.Response(200, json=out)
        if path.endswith("/projects"):
            ids = json.loads(request.url.params["ids"])
            projects = {v[0]: v for v in self.versions.values()}
            return httpx.Response(200, json=[{"id": i, "slug": projects[i][1], "title": projects[i][2]} for i in ids if i in projects])
        return httpx.Response(404)


class Clock:
    def __init__(self, t: float = T0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def env(tmp_path: Path):
    db = Database(tmp_path / "quirk.db")
    settings = Settings(data_dir=tmp_path, modrinth_api="https://api.modrinth.test/v2")
    fake = FakeModrinth()
    http = httpx.Client(transport=httpx.MockTransport(fake.handler))
    clock = Clock()
    checker = ModChecker(db, settings, clock=clock)

    class Env:
        pass

    e = Env()
    e.db, e.settings, e.fake, e.http, e.clock, e.checker = db, settings, fake, http, clock, checker
    e.pin = 0

    def run(raw: dict, *, online: bool = True):
        e.pin += 1
        ctx = AnalysisContext(db, settings, e.pin, http if online else None)
        return checker.analyze(raw, ctx)

    e.run = run
    yield e
    http.close()
    db.close()


def stats(rep) -> dict:
    return dict(rep.summary)


def findings(rep, category: str | None = None, severity: str | None = None) -> list:
    return [f for f in rep.findings if (category is None or f.category == category) and (severity is None or f.severity == severity)]


def table(rep, title: str) -> list[list]:
    t = next((t for t in rep.tables if t.title == title), None)
    return t.rows if t else []


def all_jars(rep, file_name: str) -> dict:
    t = next(t for t in rep.tables if t.title == "All jars")
    row = next(r for r in t.rows if r[0] == file_name)
    return dict(zip(t.columns, row, strict=True))


def status_of(rep, file_name: str) -> str:
    return all_jars(rep, file_name)["Status"]


# ---------------------------------------------------------------------------
# hash DB
# ---------------------------------------------------------------------------


def test_hash_db_clean_short_circuits(env):
    # A cheat-like file name and a weak cheat name in the metadata: ignored,
    # because the exact file is verified clean by the hash DB.
    j = jar("nursultan.jar", meta={"name": "Celestial", "mod_id": "celestial"}, md5_hex=FLUDDY_NORMAL,
            samples=["a/killaura.class", "a/triggerbot.class", "a/clickgui.class"])
    rep = env.run(raw_of(j))
    assert env.fake.lookups == []  # no Modrinth lookup
    assert rep.findings == []
    assert stats(rep)["Clean (hash DB)"] == 1
    assert status_of(rep, "nursultan.jar") == "clean"


def test_hash_db_hack_detects(env):
    rep = env.run(raw_of(jar("totally-legit.jar", md5_hex=FLUDDY_HACK, meta={"name": "Sodium", "mod_id": "sodium"})))
    (f,) = findings(rep, "mods.hashdb")
    assert f.severity == "detect"
    assert f.title == "Known cheat (hash DB)"
    assert FLUDDY_HACK in f.detail and "totally-legit.jar" in f.detail
    assert stats(rep)["Cheats"] == 1
    assert env.fake.lookups == []


def test_hash_db_clean_jars_stay_clean_policy_as_info(env):
    # Product rule: hash DB "normal" finishes the jar as clean; banned-utility
    # identity stays visible, but only as info.
    rep = env.run(raw_of(jar("Tweakeroo-1.21.1-0.21.58.jar", md5_hex=FLUDDY_NORMAL, meta={"name": "Tweakeroo", "mod_id": "tweakeroo"})))
    (f,) = findings(rep, "mods.policy")
    assert f.severity == "info" and "Tweakeroo" in f.detail and "verified clean" in f.detail
    assert rep.max_severity == "info"
    assert status_of(rep, "Tweakeroo-1.21.1-0.21.58.jar") == "clean"
    assert stats(rep)["Cheats"] == 0 and stats(rep)["Suspicious"] == 0


def test_freecam_and_baritone_are_cheats_even_when_genuine(env):
    # Product rule: Freecam and Baritone count as cheats. The hash DB lists
    # genuine Freecam builds as "normal" and Modrinth publishes them; neither
    # lowers the verdict.
    fc = jar("freecam-1.2.1+mc1.20.1.jar", "fcdb", md5_hex=FLUDDY_NORMAL, meta={"name": "Freecam", "mod_id": "freecam"},
             samples=["net/xolt/freecam/Freecam.class"])
    rep = env.run(raw_of(fc))
    assert rep.max_severity == "detect"
    assert status_of(rep, fc["name"]) == "cheat"
    (f,) = [f for f in rep.findings if f.severity == "detect"]  # the name hit folds into the package hit
    assert f.title == "Cheat mod code: Freecam" and "still counts as a cheat" in f.detail
    assert not findings(rep, "mods.policy")

    mr = jar("freecam-fabric-1.5.1+mc26.3.jar", "fcmr", meta={"name": "Freecam", "mod_id": "freecam"})
    env.fake.add(mr["sha512"], "XeEZ3fK2", "freecam", "Freecam")
    rep = env.run(raw_of(mr))
    assert rep.max_severity == "detect" and status_of(rep, mr["name"]) == "cheat"

    bari = jar("baritone-standalone-fabric-1.10.2.jar", "bari2", meta={"name": "Baritone", "mod_id": "baritone"})
    rep = env.run(raw_of(bari))
    (f,) = [f for f in rep.findings if f.severity == "detect"]
    assert f.title == "Cheat mod: Baritone"

    # a file name alone stays a warning, anti-cheat mods stay a review hint
    rep = env.run(raw_of(jar("freecam.jar", "fcname", meta={})))
    assert rep.max_severity == "warning"
    rep = env.run(raw_of(jar("antifreecam-1.0.6.jar", "afc", meta={"name": "AntiFreecam", "mod_id": "antifreecam"})))
    assert rep.max_severity == "info"


# ---------------------------------------------------------------------------
# Modrinth + cache
# ---------------------------------------------------------------------------


def test_modrinth_batch_lookup_and_clean(env):
    a = jar("sodium-fabric-0.5.8+mc1.20.1.jar", "sodium", meta={"name": "Sodium", "mod_id": "sodium", "version": "0.5.8"})
    env.fake.add(a["sha512"], "AANobbMI", "sodium", "Sodium", "mc1.20.1-0.5.8")
    rep = env.run(raw_of(a, jar("other.jar", "other", meta={"name": "Other", "mod_id": "other"})))
    (call,) = env.fake.lookups
    assert call["body"]["algorithm"] == "sha512"
    assert sorted(call["body"]["hashes"]) == sorted([a["sha512"], h512("other")])
    assert call["ua"] == "quirk-server/0.1"
    assert stats(rep)["Clean (Modrinth)"] == 1
    assert stats(rep)["Unknown"] == 1
    assert all_jars(rep, a["name"])["Verified by"] == "Modrinth: Sodium mc1.20.1-0.5.8"


def test_cache_hit_on_second_analysis(env):
    a = jar("sodium.jar", "sodium", meta={"name": "Sodium", "mod_id": "sodium"})
    b = jar("mystery.jar", "mystery", meta={"name": "Mystery", "mod_id": "mystery"})
    env.fake.add(a["sha512"], "AANobbMI", "sodium", "Sodium")
    first = env.run(raw_of(a, b))
    assert len(env.fake.lookups) == 1
    assert stats(first)["Cache hits"] == 0

    # Same jars on another player's PC (another path): no new lookup.
    b2 = dict(b, path=r"D:\Other\mods\mystery.jar")
    second = env.run(raw_of(a, b2))
    assert len(env.fake.lookups) == 1
    assert stats(second)["Cache hits"] == 2
    assert stats(second)["Clean (Modrinth)"] == 1
    (row,) = table(second, "Unknown mods")
    assert row[0] == "mystery.jar" and row[5] == 2  # seen in 2 scans

    # Re-analysing the same scan does not count it twice.
    ctx = AnalysisContext(env.db, env.settings, env.pin, env.http)
    third = env.checker.analyze(raw_of(a, b2), ctx)
    (row,) = table(third, "Unknown mods")
    assert row[5] == 2


def test_negative_modrinth_result_expires(env):
    j = jar("new-mod.jar", "new", meta={"name": "New Mod", "mod_id": "newmod"})
    env.run(raw_of(j))
    assert len(env.fake.lookups) == 1

    env.clock.t = T0 + 3 * DAY
    env.run(raw_of(j))
    assert len(env.fake.lookups) == 1  # "not found" still fresh

    env.clock.t = T0 + 8 * DAY
    env.fake.add(j["sha512"], "NEWPROJ1", "new-mod", "New Mod")  # published meanwhile
    rep = env.run(raw_of(j))
    assert len(env.fake.lookups) == 2  # expired -> looked up again
    assert stats(rep)["Clean (Modrinth)"] == 1

    env.clock.t = T0 + 400 * DAY
    env.run(raw_of(j))
    assert len(env.fake.lookups) == 2  # "found" is kept


def test_offline_mode_never_accuses(env):
    j = jar("mystery.jar", "mystery", meta={"name": "Mystery", "mod_id": "mystery"})
    rep = env.run(raw_of(j), online=False)
    assert env.fake.calls == []
    assert status_of(rep, "mystery.jar") == "unverified"
    assert all(f.severity == "info" for f in rep.findings)
    assert findings(rep, "mods.scan")[0].title.startswith("Jars not checked against Modrinth")
    assert stats(rep)["Unknown"] == 0 and stats(rep)["Unverified"] == 1
    # nothing negative was cached: the next online scan looks it up
    env.run(raw_of(j))
    assert len(env.fake.lookups) == 1


@pytest.mark.parametrize("mode", ["http500", "transport"])
def test_modrinth_errors_mean_unverified(env, mode):
    env.fake.fail = mode
    j = jar("sodium.jar", "s", meta={"name": "Sodium", "mod_id": "sodium"})  # would be a spoof if "not found"
    rep = env.run(raw_of(j))
    assert status_of(rep, "sodium.jar") == "unverified"
    assert findings(rep, "mods.spoof") == []
    assert all(f.severity == "info" for f in rep.findings)
    env.fake.fail = None
    env.run(raw_of(j))
    assert len(env.fake.lookups) == 2  # error was not cached


def test_modrinth_disabled(env):
    env.settings.modrinth_enabled = False
    rep = env.run(raw_of(jar("x.jar", meta={"name": "X", "mod_id": "xmod"})))
    assert env.fake.calls == []
    assert status_of(rep, "x.jar") == "unverified"


def test_sha1_fallback_and_batching(env):
    jars = [jar(f"m{i}.jar", f"m{i}", meta={"name": f"M{i}", "mod_id": f"m{i}"}) for i in range(250)]
    no512 = jar("old.jar", "old", sha512=None, meta={"name": "Old", "mod_id": "old"})
    env.fake.add(no512["sha1"], "OLDPROJ1", "old", "Old")
    rep = env.run(raw_of(*jars, no512))
    algos = [c["body"]["algorithm"] for c in env.fake.lookups]
    assert algos == ["sha512", "sha512", "sha1"]
    assert stats(rep)["Clean (Modrinth)"] == 1
    assert stats(rep)["Unknown"] == 250


# ---------------------------------------------------------------------------
# content rules
# ---------------------------------------------------------------------------


def test_cheat_package_paths_detect(env):
    lb = jar("sodium-fabric-0.5.8.jar", "lb", meta={"name": "Sodium", "mod_id": "sodium"},
             samples=["net/ccbluex/liquidbounce/LiquidBounce.class"])
    shaded = jar("lib.jar", "shaded", meta={"name": "Some Lib", "mod_id": "somelib"},
                 samples=["com/x/shadow/meteordevelopment/meteorclient/MeteorClient.class"])
    brand = jar("loader.jar", "brand", meta={}, samples=["ru/nursultan/client/Main.class"])
    rep = env.run(raw_of(lb, shaded, brand))
    detects = findings(rep, severity="detect")
    titles = {f.title for f in detects}
    assert "Cheat client code: LiquidBounce" in titles
    assert "Cheat client code: Meteor Client" in titles
    assert "Cheat client code: Nursultan" in titles
    assert all(f.category == "mods.package" for f in detects)
    assert any("net/ccbluex/liquidbounce/LiquidBounce.class" in f.detail for f in detects)
    assert stats(rep)["Cheats"] == 3
    # one finding per jar, even with several signals
    assert len(detects) == 3


def test_utility_packages_are_anchored(env):
    bari = jar("b.jar", "bari", meta={"name": "B", "mod_id": "bmod"}, samples=["baritone/api/BaritoneAPI.class"])
    xplus = jar("xp.jar", "xplus", meta={"name": "XP", "mod_id": "xp"},
                samples=["com/foo/shadow/kaptainwutax/seedcrackerx/Foo.class"])
    rep = env.run(raw_of(bari, xplus))
    assert not findings(rep, "mods.policy")
    pkg = findings(rep, "mods.package")
    assert [f.title for f in pkg] == ["Cheat mod code: Baritone"]
    assert pkg[0].severity == "detect" and "b.jar" in pkg[0].detail and "xp.jar" not in pkg[0].detail


def test_jar_in_jar_is_not_flagged(env):
    nested = [("META-INF/jars/fabric-api-base-0.4.31.jar", 50_000), ("META-INF/jarjar/mixinextras-0.3.5.jar", 200_000)]
    j = jar("continuity-3.0.0+1.20.1.jar", "cont", meta={"name": "Continuity", "mod_id": "continuity"}, nested=nested)
    env.fake.add(j["sha512"], "1IjD5062", "continuity", "Continuity")
    rep = env.run(raw_of(j))
    assert rep.findings == []
    assert status_of(rep, j["name"]) == "clean"

    # unknown file with JiJ: still nothing above info, no nested-jar note
    k = jar("somemod-1.0.jar", "some", meta={"name": "Some Mod", "mod_id": "somemod"}, nested=nested)
    rep = env.run(raw_of(k))
    assert all(f.severity == "info" for f in rep.findings)
    assert not findings(rep, "mods.structure")

    # an embedded jar outside the JiJ folders is only a table note
    m = jar("other-1.0.jar", "oth", meta={"name": "Other", "mod_id": "other"}, nested=[("payload.jar", 90_000)])
    rep = env.run(raw_of(m))
    assert not findings(rep, "mods.structure")
    (row,) = table(rep, "Unknown mods")
    assert "payload.jar" in row[-1]


def test_cheat_module_classes(env):
    j = jar("utility.jar", "mods3", meta={"name": "Utility", "mod_id": "utility"},
            samples=["a/b/KillAura.class", "a/b/TriggerBot.class", "a/b/ClickGUI.class"])
    p = jar("anticheat.jar", "plugin", meta={"name": "AC"},
            samples=["plugin.yml", "ac/checks/KillAura.class", "ac/checks/NoFall.class", "ac/checks/FastPlace.class"])
    rep = env.run(raw_of(j, p))
    (w,) = findings(rep, "mods.heuristic", "warning")
    assert "killaura" in w.detail and "utility.jar" in w.detail
    assert status_of(rep, "anticheat.jar") != "suspicious"


def test_metadata_names(env):
    strong = jar("client.jar", "strong", meta={"name": "Cool Client", "mod_id": "nursultan"})
    weak = jar("delta.jar", "weak", meta={"name": "Delta", "mod_id": "delta"})
    rep = env.run(raw_of(strong, weak))
    (d,) = findings(rep, severity="detect")
    assert d.category == "mods.name" and d.title == "Cheat client mod: Nursultan"
    # "delta" is an ordinary word: review hint only (info), never a flag
    assert not findings(rep, "mods.name", "warning")
    (i,) = findings(rep, "mods.name", "info")
    assert "delta.jar" in i.detail and "review" in i.detail
    assert all_jars(rep, "delta.jar")["Category"] == "review"


def test_modrinth_found_downgrades_name_hits(env):
    j = jar("celestial-sky-1.2.jar", "cel", meta={"name": "Celestial", "mod_id": "celestial"})
    env.fake.add(j["sha512"], "CELPROJ1", "celestial", "Celestial")
    rep = env.run(raw_of(j))
    assert status_of(rep, j["name"]) == "clean"
    assert all(f.severity == "info" for f in rep.findings)


@pytest.mark.parametrize(
    ("name", "meta_name", "mod_id"),
    [
        ("chestshop-3.12.jar", "ChestShop", "chestshop"),
        ("ChestShop-3.12.jar", "ChestShop", "chest_shop"),
        ("deltabox-1.0.jar", "DeltaBox", "deltabox"),
        ("nova-skin-2.1.jar", "Nova Skin", "nova_skin"),
        ("future-proof-1.0.jar", "Future Proof", "futureproof"),
        ("AtomicStrykers_BattleTowers-1.7.10.jar", "Battle Towers", "battletowers"),
    ],
)
def test_fp_prone_names_are_not_cheats(env, name, meta_name, mod_id):
    rep = env.run(raw_of(jar(name, meta={"name": meta_name, "mod_id": mod_id})))
    assert not findings(rep, "mods.name")
    assert not findings(rep, severity="detect") and not findings(rep, severity="warning")
    assert status_of(rep, name) == "unknown"


def test_broken_zip(env):
    rep = env.run(raw_of(jar("optifine.jar", "bin", meta={}, zip_ok=False)))
    (f,) = findings(rep, "mods.structure")
    assert f.severity == "warning" and f.title == "Jar is not a valid zip"


def test_xaero_rule(env):
    new = jar("xaero-new.jar", "x1", meta={"name": "Xaero's Minimap", "mod_id": "xaerominimap", "version": "25.3.0"},
              md5_hex=FLUDDY_NORMAL)
    old = jar("xaero-old.jar", "x2", meta={"name": "Xaero's Minimap", "mod_id": "xaerominimap", "version": "25.2.10"})
    # the mod's own version is the last X.Y.Z of a combined version string
    combined = jar("xaerominimap-fabric-26.3-26.6.2.jar", "x4",
                   meta={"name": "Xaero's Minimap", "mod_id": "xaerominimap", "version": "1.21.11-26.1.0"})
    # no usable metadata version: not guessed from the file name (MC versions look alike)
    by_file = jar("Xaeros_Minimap_26.1.0_Fabric_1.21.4.jar", "x3",
                  meta={"name": "Xaero's Minimap", "mod_id": "xaerominimap", "version": "${version}"})
    # other Xaero mods are never matched
    plus = jar("XaeroPlus-2.37.2.jar", "x5", meta={"name": "XaeroPlus", "mod_id": "xaeroplus", "version": "2.37.2-MM26.6.2"})
    env.fake.add(old["sha512"], "1bokaNcj", "xaeros-minimap", "Xaero's Minimap")
    env.fake.add(by_file["sha512"], "1bokaNcj", "xaeros-minimap", "Xaero's Minimap")
    env.fake.add(combined["sha512"], "1bokaNcj", "xaeros-minimap", "Xaero's Minimap")
    env.fake.add(plus["sha512"], "EsYqsGV4", "xaeroplus", "XaeroPlus")
    rep = env.run(raw_of(new, old, by_file, combined, plus))
    pol = findings(rep, "mods.policy")
    # Info (combined into one finding per family): every current Xaero release
    # is >= 25.3, a warning would flag everyone.
    assert len(pol) == 1 and pol[0].severity == "info"
    joined = " ".join(f.detail for f in pol)
    assert "xaero-new.jar" in joined and "26.1.0" in joined and "xaerominimap-fabric-26.3-26.6.2.jar" in joined
    assert "xaero-old.jar" not in joined and "Xaeros_Minimap_26.1.0" not in joined and "XaeroPlus" not in joined
    assert not findings(rep, severity="warning") and not findings(rep, severity="detect")


def test_spoofed_popular_mod(env):
    fake = jar("sodium-fabric-0.5.8.jar", "fake", meta={"name": "Sodium", "mod_id": "sodium"}, samples=["a/a.class"])
    fork = jar("sodium-fork.jar", "fork", meta={"name": "Sodium", "mod_id": "sodium"},
               samples=["net/caffeinemc/mods/sodium/client/SodiumClientMod.class"])
    rep = env.run(raw_of(fake, fork))
    (w,) = findings(rep, "mods.spoof", "warning")
    assert w.title == "Possible disguised mod: claims to be Sodium"
    assert "sodium-fabric-0.5.8.jar" in w.detail
    (i,) = findings(rep, "mods.spoof", "info")
    assert "sodium-fork.jar" in i.detail
    assert status_of(rep, "sodium-fork.jar") == "unknown"


# ---------------------------------------------------------------------------
# path heuristics
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("file", "meta_name", "mod_id"),
    [
        ("sodium-fabric-0.5.8+mc1.20.1.jar", "Sodium", "sodium"),
        ("sodium-fabric-mc1.19.2-0.4.4+build.18.jar", "Sodium", "sodium"),
        ("fabric-api-0.92.2+1.20.1.jar", "Fabric API", "fabric-api"),
        ("Xaeros_Minimap_23.4.4_Forge_1.20.jar", "Xaero's Minimap", "xaerominimap"),
        ("jei-1.20.1-forge-15.2.0.27.jar", "Just Enough Items", "jei"),
        ("cloth-config-11.1.106-fabric.jar", "Cloth Config v11", "cloth-config"),
        ("fabric-language-kotlin-1.10.17+kotlin.1.9.22.jar", "Fabric Language Kotlin", "fabric-language-kotlin"),
        ("[1.20.1] SecurityCraft v1.9.8.jar", "SecurityCraft", "securitycraft"),
        ("voicechat-fabric-1.20.1-2.5.0.jar", "Simple Voice Chat", "voicechat"),
        ("BetterF3-7.0.1-Fabric-1.20.1.jar", "BetterF3", "betterf3"),
        ("Terralith_1.20.x_v2.4.11.jar", "Terralith", "terralith"),
        ("YetAnotherConfigLib-3.2.1+1.20.jar", "YetAnotherConfigLib", "yet_another_config_lib_v3"),
        ("entityculling-fabric-1.6.2-mc1.20.1.jar", "EntityCulling", "entityculling"),
        ("ok_zoomer-5.0.0-beta.9+1.17.1.jar", "Ok Zoomer", "ok_zoomer"),
        ("jei-1.21.1-neoforge-19.76.1.483.jar", "Just Enough Items (JEI)", "jei"),
        ("InventoryProfilesNext-fabric-26.3-2.3.8.jar", "Inventory Profiles Next", "inventoryprofilesnext"),
        ("e4mc-5.2.1-fabric.jar", "e4mc", "e4mc"),
        ("sodium%2Bmc1.20.1-0.5.8 (1).jar", "Sodium", "sodium"),
        ("ae2-forge-15.0.0.jar", "Applied Energistics 2", "ae2"),
    ],
)
def test_realistic_file_names_match_metadata(file, meta_name, mod_id):
    assert names_related(file, meta_name, mod_id)


@pytest.mark.parametrize(
    ("file", "meta_name", "mod_id"),
    [
        ("cool-stuff.jar", "Krypton", "kryptonite"),
        ("sodium-fabric-0.5.8+mc1.20.1.jar", "Meteor Client", "meteor-client"),
        ("lithium-fabric-mc1.20.1-0.11.2.jar", "Totally Different", "different"),
    ],
)
def test_unrelated_file_names(file, meta_name, mod_id):
    assert not names_related(file, meta_name, mod_id)


def test_rename_heuristics(env):
    ok = jar("sodium-fabric-0.5.8+mc1.20.1.jar", "ok", meta={"name": "Sodium", "mod_id": "sodium"},
             samples=["net/caffeinemc/mods/sodium/client/SodiumClientMod.class"])
    renamed = jar("cool-stuff.jar", "ren", meta={"name": "Krypton", "mod_id": "kryptonite"})
    disguise = jar("sodium-fabric-0.5.8.jar", "dis", meta={"name": "Wexside", "mod_id": "wexside"})
    impostor = jar("lithium-fabric-mc1.20.1-0.11.2.jar", "imp", meta={"name": "Totally Different", "mod_id": "different"})
    double = jar("Iris.jar.jar", "dbl", meta={"name": "Iris", "mod_id": "iris"},
                 samples=["net/irisshaders/iris/Iris.class"])
    rep = env.run(raw_of(ok, renamed, disguise, double, impostor))
    rename_findings = findings(rep, "mods.rename")
    assert all("sodium-fabric-0.5.8+mc1.20.1.jar" not in f.detail for f in rename_findings)
    # unrelated name: a low "name mismatch"; .jar.jar alone is only a table note
    (info,) = [f for f in rename_findings if f.severity == "info"]
    assert "cool-stuff.jar" in info.detail and "Iris.jar.jar" not in info.detail
    # impersonation of a popular mod: warning
    (imp,) = [f for f in rename_findings if f.severity == "warning"]
    assert imp.title == "Jar named like Lithium contains another mod"
    # the disguised cheat: detected by its metadata, the rename is in the detail
    (det,) = findings(rep, severity="detect")
    assert det.title == "Cheat client mod: Wexside"
    assert "named like the popular mod Sodium" in det.detail


def test_file_and_folder_names(env):
    a = jar("Nursultan-Loader.jar", "nl", meta={})
    b = jar("lib.jar", "lib", folder=r"C:\Users\p\Desktop\Wexside", meta={"name": "Lib", "mod_id": "lib"})
    rep = env.run(raw_of(a, b))
    titles = {f.title: f for f in findings(rep, "mods.name")}
    assert titles["Possible cheat client: Nursultan"].severity == "warning"
    assert titles["Folder named like cheat client: Wexside"].severity == "warning"
    assert not findings(rep, severity="detect")


def test_archives(env):
    archives = [
        {"path": r"C:\Users\p\Downloads\Nursultan.rar", "size": 9_000_000, "jars_inside": [{"name": "loader.jar", "size": 90_000}], "error": None},
        {"path": r"C:\Users\p\Downloads\modpack.zip", "size": 9_000_000, "jars_inside": [{"name": "sodium.jar", "size": 900_000}], "error": None},
        {"path": r"C:\Users\p\Downloads\x.7z", "size": 9_000, "jars_inside": [], "error": "encrypted"},
    ]
    rep = env.run(raw_of(archives=archives))
    (f,) = findings(rep, "mods.archive")
    assert f.severity == "warning" and "Nursultan" in f.title
    rows = table(rep, "Archives containing jars")
    assert len(rows) == 3 and any("encrypted" in r[3] for r in rows)
    assert stats(rep)["Archives with jars"] == 2


def test_client_jars(env):
    j = jar("1.20.1.jar", "client", folder=r"C:\Users\p\AppData\Roaming\.minecraft\versions\1.20.1", meta={})
    cheat = jar("Celestial.jar", "celclient", folder=r"C:\Users\p\AppData\Roaming\.minecraft\versions\Celestial",
                meta={}, samples=["assets/celestial/logo.png"])
    rep = env.run(raw_of(j, cheat))
    assert env.fake.lookups == []
    assert status_of(rep, "1.20.1.jar") == "client"
    assert stats(rep)["Unknown"] == 0
    assert len(table(rep, "Game client jars")) == 2
    assert findings(rep, "mods.name", "info")  # weak name "Celestial" as context only


# ---------------------------------------------------------------------------
# overrides, cache integrity, report
# ---------------------------------------------------------------------------


def test_moderator_overrides(env):
    clean = jar("liquid.jar", "c", meta={"name": "X", "mod_id": "x"}, samples=["net/ccbluex/liquidbounce/A.class"])
    cheat = jar("innocent.jar", "i", meta={"name": "Innocent", "mod_id": "innocent"})
    env.checker.cache.set_override(clean["sha512"], "clean", label="our build")
    env.checker.cache.set_override(cheat["md5"], "cheat", label="private cheat", note="seen in ticket 12")
    rep = env.run(raw_of(clean, cheat))
    assert status_of(rep, "liquid.jar") == "clean"
    (f,) = findings(rep, severity="detect")
    assert f.category == "mods.override" and "private cheat" in f.detail
    assert env.fake.lookups == []
    with pytest.raises(ValueError):
        env.checker.cache.set_override("xyz", "clean")
    assert env.checker.cache.remove_override(clean["sha512"])


def test_cache_cannot_be_poisoned_by_different_contents(env):
    honest = jar("mod.jar", "same", meta={"name": "Mod", "mod_id": "mod"})
    env.run(raw_of(honest))
    # same hash reported with different contents (agent bug / tampering)
    other = jar("mod.jar", "same", meta={"name": "Mod", "mod_id": "mod"}, samples=["net/wurstclient/WurstClient.class"])
    rep = env.run(raw_of(other))
    assert findings(rep, severity="detect")
    entry = env.checker.cache.get(other["sha512"])
    assert entry.fp_conflicts == 1
    # and the cached clean result was not reused for the second report
    assert stats(rep)["Cache hits"] == 1  # only the Modrinth answer was reused


def test_rules_change_invalidates_cached_content(env, monkeypatch):
    j = jar("mod.jar", "rv", meta={"name": "Mod", "mod_id": "mod"})
    env.run(raw_of(j))
    rep = env.run(raw_of(j))
    assert stats(rep)["Cache hits"] == 1
    entry = env.checker.cache.get(j["sha512"])
    assert entry.rules_version == rules.RULESET_VERSION
    monkeypatch.setattr(rules, "RULESET_VERSION", "test-new-rules")
    env.run(raw_of(j))
    assert env.checker.cache.get(j["sha512"]).rules_version == "test-new-rules"


def test_truncated_and_malformed(env):
    rep = env.run(raw_of(jar("a.jar", meta={"name": "A", "mod_id": "a"}), truncated=True))
    (f,) = findings(rep, "mods.scan")
    assert f.severity == "warning" and f.title == "Jar limit reached"

    rep = env.checker.analyze(None, AnalysisContext(env.db, env.settings, 99, None))
    assert rep.error
    rep = env.run({"jars": [None, 5, {"path": r"C:\x\weird.jar"}, {"name": "noh.jar", "md5": "zz"}]})
    assert stats(rep)["Jars scanned"] == 2


def test_report_shape(env):
    j = jar("lb.jar", "lbx", meta={"name": "LiquidBounce", "mod_id": "liquidbounce"})
    rep = env.run(raw_of(j, jar("ok.jar", meta={"name": "Ok", "mod_id": "ok"})))
    d = rep.to_dict()
    json.dumps(d)
    assert d["stage"] == "mod_scan" and d["title"] == "Mods"
    labels = [k for k, _ in rep.summary]
    for label in ("Jars scanned", "Clean (hash DB)", "Clean (Modrinth)", "Cache hits", "Cheats", "Suspicious", "Unknown"):
        assert label in labels
    titles = [t.title for t in rep.tables]
    assert {"Cheats", "Unknown mods", "All jars", "Scanned directories"} <= set(titles)
    assert all(f.category.startswith("mods.") for f in rep.findings)
    assert rep.max_severity == "detect"


def test_modrinth_found_strong_name_is_downgraded(env):
    j = jar("nursultan-skins.jar", "nsp", meta={"name": "Nursultan Skins", "mod_id": "nursultanskins"})
    env.fake.add(j["sha512"], "NSPPROJ1", "nursultan-skins", "Nursultan Skins")
    rep = env.run(raw_of(j))
    assert not findings(rep, severity="detect")
    (w,) = findings(rep, "mods.name", "warning")
    assert w.title == "Possible cheat client: Nursultan"
    assert "Modrinth publishes this exact file" in w.detail


def test_cheat_client_installed_as_game_version(env):
    j = jar("Nursultan.jar", "nsv", folder=r"C:\Users\p\AppData\Roaming\.minecraft\versions\Nursultan", meta={})
    rep = env.run(raw_of(j))
    (w,) = findings(rep, "mods.name")  # file name; no duplicate folder finding
    assert w.severity == "warning" and w.title == "Possible cheat client: Nursultan"
    assert status_of(rep, "Nursultan.jar") == "suspicious"


def test_ordinary_word_folder_and_authors_are_not_flagged(env):
    j = jar("lib.jar", "fold", folder=r"C:\Users\p\Desktop\Celestial", meta={"name": "Lib", "mod_id": "lib", "authors": ["Nova"]})
    rep = env.run(raw_of(j))
    assert not findings(rep, "mods.name")
    assert all_jars(rep, "lib.jar")["Category"] == ""


def test_modrinth_verified_banned_utility_is_info(env):
    j = jar("tweakeroo-1.21.1-0.21.58.jar", "twm", meta={"name": "Tweakeroo", "mod_id": "tweakeroo"})
    env.fake.add(j["sha512"], "t6ExbSz5", "tweakeroo", "Tweakeroo")
    rep = env.run(raw_of(j))
    (f,) = findings(rep, "mods.policy")
    assert f.severity == "info" and "published on Modrinth" in f.detail
    assert all_jars(rep, j["name"])["Category"] == "banned utility"
    assert status_of(rep, j["name"]) == "clean"

    # the same jar unknown to both: a warning
    k = jar("tweakeroo-9.9.9.jar", "twu", meta={"name": "Tweakeroo", "mod_id": "tweakeroo"})
    rep = env.run(raw_of(k))
    (f,) = findings(rep, "mods.policy")
    assert f.severity == "warning"
