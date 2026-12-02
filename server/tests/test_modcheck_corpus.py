"""False-positive / recall regression against server/tests/fp_corpus.

Contract (fp_corpus/README.md):

* legit_mods.json (2,849): never a ``cheat_client`` or ``banned_utility``
  verdict; review hints allowed but rare;
* cheats.json (272): at least the ``expected`` verdict (or a stronger one);
* ambiguous.json (8): a review hint, never more than ``info``.

Every entry goes through the real pipeline (``ModChecker.analyze``) as a raw
jar record built from ``file_name`` / ``meta_name`` / ``mod_id``, without
hashes (so the hash DB cannot short-circuit) and with Modrinth offline. The
per-jar verdict and level come from the "All jars" table (Category / Level).
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path

import pytest

from quirk_server.analysis.context import AnalysisContext
from quirk_server.config import Settings
from quirk_server.db import Database
from quirk_server.modcheck import ModChecker
from quirk_server.modcheck.checker import parse_jar, path_signals

CORPUS = Path(__file__).parent / "fp_corpus"
RANK = {"": -1, "review": 0, "banned utility": 1, "cheat client": 2}
EXPECTED = {"cheat_client": "cheat client", "banned_utility": "banned utility"}
LEVELS = {"": -1, "info": 0, "warning": 1, "detect": 2}
BATCH = 900  # below the "All jars" table cap


def load(name: str) -> list[dict]:
    return json.loads((CORPUS / name).read_text(encoding="utf-8"))


def record(i: int, m: dict) -> dict:
    return {
        "path": f"C:\\corpus\\{i}\\{m['file_name']}",
        "name": m["file_name"],
        "size": 100_000,
        "md5": None,
        "sha1": None,
        "sha512": None,
        "zip_ok": True,
        "meta": {"name": m.get("meta_name"), "mod_id": m.get("mod_id"), "version": None, "loader": None,
                 "authors": [], "description": None, "main_class": None, "sources": []},
        "entry_count": 10,
        "class_count": 5,
        "entry_samples": [],
        "nested_jars": [],
    }


@cache
def classified(name: str, tmp: str) -> list[tuple[dict, str, str]]:
    """``(entry, category, level)`` per corpus entry, via ModChecker.analyze."""
    db = Database(Path(tmp) / f"{name}.db")
    settings = Settings(data_dir=Path(tmp))
    checker = ModChecker(db, settings)
    entries = load(name)
    out: list[tuple[dict, str, str]] = []
    for start in range(0, len(entries), BATCH):
        chunk = entries[start : start + BATCH]
        raw = {
            "scanned_dirs": [],
            "jars": [record(start + i, m) for i, m in enumerate(chunk)],
            "archives": [],
            "archives_total": 0,
            "truncated": False,
            "errors": [],
        }
        rep = checker.analyze(raw, AnalysisContext(db, settings, 1, None))
        t = next(t for t in rep.tables if t.title == "All jars")
        assert t.total is None, "All jars table was capped"
        col = {c: i for i, c in enumerate(t.columns)}
        rows = {r[col["Path"]]: r for r in t.rows}
        for i, m in enumerate(chunk):
            r = rows[f"C:\\corpus\\{start + i}\\{m['file_name']}"]
            out.append((m, r[col["Category"]], r[col["Level"]]))
    db.close()
    return out


@pytest.fixture(scope="module")
def tmpdir_str(tmp_path_factory) -> str:
    return str(tmp_path_factory.mktemp("corpus"))


def describe(m: dict, category: str, level: str) -> str:
    return f"{m['file_name']} | {m.get('meta_name')} | {m.get('mod_id')} -> {category or '-'} / {level or '-'}"


def test_legit_mods_get_no_verdict(tmpdir_str):
    rows = classified("legit_mods.json", tmpdir_str)
    assert len(rows) == 2849
    flagged = [describe(*r) for r in rows if r[1] in ("cheat client", "banned utility")]
    assert not flagged, f"{len(flagged)} legit jars flagged:\n" + "\n".join(flagged[:50])
    # nothing above info at all (no impersonation, no file-name warnings)
    loud = [describe(*r) for r in rows if LEVELS[r[2]] > LEVELS["info"]]
    assert not loud, f"{len(loud)} legit jars above info:\n" + "\n".join(loud[:50])
    # review hints are allowed but rare (reference implementation: 1.7%)
    hints = [r for r in rows if r[1] == "review"]
    assert len(hints) / len(rows) < 0.03, f"{len(hints)} review hints"


def test_cheats_get_expected_verdict(tmpdir_str):
    rows = classified("cheats.json", tmpdir_str)
    assert len(rows) == 272
    missed = [describe(m, c, lv) + f" (expected {m['expected']})" for m, c, lv in rows if RANK[c] < RANK[EXPECTED[m["expected"]]]]
    assert not missed, f"{len(missed)} of {len(rows)} missed:\n" + "\n".join(missed)


def test_cheat_clients_with_metadata_detect(tmpdir_str):
    """A distinctive cheat-client name in the jar's own metadata is a detect;
    file-name-only and medium-severity clients stay below."""
    rows = classified("cheats.json", tmpdir_str)
    clients = [(m, c, lv) for m, c, lv in rows if m["expected"] == "cheat_client"]
    detect = [r for r in clients if r[2] == "detect"]
    assert len(detect) / len(clients) > 0.8, f"only {len(detect)} of {len(clients)} cheat clients detect"
    for m, _c, lv in clients:
        if m.get("meta_name") is None and m.get("mod_id") is None:
            assert lv == "warning", describe(m, _c, lv)  # file name only: never a detect


def test_ambiguous_names_get_a_hint_but_no_flag(tmpdir_str):
    rows = classified("ambiguous.json", tmpdir_str)
    assert len(rows) == 8
    for m, c, lv in rows:
        assert LEVELS[lv] <= LEVELS["info"], describe(m, c, lv)
        assert c != "", "no review hint: " + describe(m, c, lv)
        assert c != "cheat client", describe(m, c, lv)


def _jar(m: dict):
    return parse_jar({"path": "C:\\x\\" + m["file_name"], "name": m["file_name"], "class_count": 5,
                      "meta": {"name": m.get("meta_name"), "mod_id": m.get("mod_id")}})


def test_impersonation_and_name_mismatch_rates():
    legit = load("legit_mods.json")
    imp = [m for m in legit if any(s.subject == "impersonation" for s in path_signals(_jar(m)))]
    assert not imp, [m["file_name"] for m in imp]
    mismatch = [m for m in legit if any(s.subject == "rename" for s in path_signals(_jar(m)))]
    assert len(mismatch) / len(legit) < 0.01, [m["file_name"] for m in mismatch]

    renamed = [m for m in load("cheats.json") if (m.get("note") or "").startswith("renamed")]
    assert len(renamed) == 16
    caught = [m for m in renamed if any(s.subject == "impersonation" for s in path_signals(_jar(m)))]
    assert len(caught) == len(renamed), [m["file_name"] for m in renamed if m not in caught]
