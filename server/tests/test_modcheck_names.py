"""Red-name matcher (quirk_server.modcheck.names)."""

from __future__ import annotations

import pytest

from quirk_server.modcheck import match_names
from quirk_server.modcheck.names import (
    BANNED_UTILITY,
    CHEAT_CLIENT,
    REVIEW,
    clean_file_name,
    is_placeholder,
    match_jar,
    MODES,
    NAME_RULES,
    STRONG,
    UNCLASSIFIED,
    WEAK,
    strong_cheat_tokens,
)
from quirk_server.rednames import RED_NAMES


def displays(text: str) -> list[str]:
    return [h.display for h in match_names(text)]


def test_every_red_name_is_classified():
    assert UNCLASSIFIED == ()
    entries = {r.entry for r in NAME_RULES}
    assert {n.strip().lower() for n in RED_NAMES} <= entries
    for r in NAME_RULES:
        assert r.category in (CHEAT_CLIENT, BANNED_UTILITY)
        assert r.strength in (STRONG, WEAK)
        assert r.mode in MODES


@pytest.mark.parametrize(
    ("text", "display"),
    [
        ("LiquidBounce", "LiquidBounce"),
        ("liquid bounce b73", "LiquidBounce"),
        ("meteor-client", "Meteor Client"),
        ("Meteor-Client-0.5.8.jar", "Meteor Client"),
        ("MeteorClient", "Meteor Client"),
        ("NursultanClient.jar", "Nursultan"),
        ("NURSULTAN.EXE", "Nursultan"),
        ("Wurst Client", "Wurst"),
        ("wurst-client-v7.41", "Wurst"),
        ("ForgeHax", "ForgeHax"),
        ("net.ccbluex.liquidbounce.LiquidBounce", "LiquidBounce"),
        ("Future Client", "Future"),
    ],
)
def test_strong_cheat_names(text, display):
    hits = match_names(text)
    assert hits, text
    assert hits[0].display == display
    assert hits[0].category == CHEAT_CLIENT
    assert hits[0].strength == STRONG


@pytest.mark.parametrize(
    "text",
    [
        # ordinary words / names that contain red-list entries
        "chestshop",
        "ChestShop",
        "ChestShop-3.12.jar",
        "chest-tracker-2.4.jar",
        "deltabox",
        "DeltaBox",
        "deltabox-1.0.jar",
        "nova-skin",
        "Nova Skin",
        "nova-skin-2.1.jar",
        "AtomicStryker's Battle Towers",
        "future-proof",
        "ImpactfulSounds",
        "Infinity Buckets",
        "CurryWurst",
        "Squares",
        "hardware-monitor",
        # popular legitimate mods
        "sodium-fabric-0.5.8+mc1.20.1.jar",
        "Sodium",
        "lithium-fabric-mc1.20.1-0.11.2.jar",
        "iris-mc1.21.1-1.8.1.jar",
        "Xaero's Minimap",
        "Xaeros_Minimap_25.1.0_Fabric_1.21.jar",
        "Fabric API",
        "Simple Voice Chat",
        "Mod Menu",
        "Entity Culling",
        "Just Enough Items",
    ],
)
def test_no_hits_on_fp_prone_and_legit_names(text):
    assert match_names(text) == [], (text, displays(text))


@pytest.mark.parametrize(
    ("text", "display"),
    [
        ("Delta", "Delta"),
        ("Nova Client", "Nova"),  # review-only word, even with "client"
        ("Celestial", "Celestial"),
        ("wurst", "Wurst"),
        ("Meteor", "Meteor Client"),
        ("Future MC", "Future"),
    ],
)
def test_ordinary_words_only_give_review_hints(text, display):
    hits = match_names(text)
    assert [h.display for h in hits] == [display]
    assert hits[0].verdict == REVIEW


@pytest.mark.parametrize(
    ("file_name", "meta_name", "mod_id", "display"),
    [
        ("Future-Client-1.12.2.jar", "Future Client", "future", "Future"),
        ("Celestial_Recode.jar", None, None, "Celestial"),
        ("SigmaClient-5.0.jar", "Sigma Client", "sigma", "Sigma"),
        ("meteor-client-0.5.7.jar", None, None, "Meteor Client"),
    ],
)
def test_strict_names_need_corroboration(file_name, meta_name, mod_id, display):
    hits = match_jar(file_name, meta_name, mod_id)
    assert hits and all(h.hit.display == display and h.hit.verdict == CHEAT_CLIENT for h in hits)


def test_strict_name_corroborated_by_package_signature():
    (h,) = {x.hit for x in match_jar("wurst-7.41.jar", "Wurst", "wurst")}
    assert h.verdict == REVIEW
    (h,) = {x.hit for x in match_jar("wurst-7.41.jar", "Wurst", "wurst", package_hit=True)}
    assert h.verdict == CHEAT_CLIENT


@pytest.mark.parametrize(
    ("file_name", "meta_name", "mod_id"),
    [
        ("antixray-fabric-1.4.17+26.3.jar", "AntiXray", "antixray"),
        ("antifreecam-evolved-1.2.3+mc1.21.1.jar", "AntiFreecam evolved", "antifreecam-evolved"),
        ("xray_snitch-1.3.jar", "Xray Snitch", "xray_snitch"),
        ("anti-auto-totem-1.0.1.jar", "Anti Auto Totem", "anti-auto-totem"),
        ("boatstepup-1.0.1.jar", "Boat Step Up", "boatstepup"),
        ("x-ray-world-1.0.10.jar", "X-Ray World Generation", "mr_x_rayworld"),
        ("NiceWurst-7.46.jar", "NiceWurst", "nicewurst"),
    ],
)
def test_anticheat_context_and_allowlist_downgrade_to_review(file_name, meta_name, mod_id):
    hits = match_jar(file_name, meta_name, mod_id)
    assert all(h.hit.verdict == REVIEW for h in hits)


def test_placeholder_metadata_is_ignored():
    assert is_placeholder("${name}") and is_placeholder("Example Mod") and is_placeholder("examplemod")
    assert not is_placeholder("Sodium")
    # template metadata, but the file name still identifies the banned mod
    hits = match_jar("jjelytraswap-neoforge-2.4.0+26.3.jar", "${name}", "${id}")
    assert [(h.field, h.hit.display, h.hit.verdict) for h in hits] == [("file", "Elytra Swap", BANNED_UTILITY)]


def test_file_name_normalisation():
    assert clean_file_name("sodium%2Bmc1.20.1-0.5.8 (1).jar.jar") == "sodium+mc1.20.1-0.5.8"
    assert clean_file_name("Freecam - Copy.jar") == "Freecam"
    assert match_jar("ForgeHax-1.12.2.jar", None, None)[0].hit.display == "ForgeHax"
    assert match_jar("cleancut-fabric-26.3-8.1.0+26.3.jar", None, None)[0].hit.display == "Clean Cut"


def test_freecam_and_baritone_are_cheats():
    (h,) = match_names("freecam-1.2.1+mc1.20.1.jar")
    assert (h.display, h.category, h.strength) == ("Freecam", CHEAT_CLIENT, STRONG)
    (h,) = match_names("baritone-standalone-fabric-1.10.2")
    assert (h.display, h.category, h.strength) == ("Baritone", CHEAT_CLIENT, STRONG)


def test_banned_utilities():
    (h,) = match_names("Inventory Profiles Next")
    assert (h.category, h.strength) == (BANNED_UTILITY, WEAK)
    assert displays("AdvancedXRay-fabric") == ["X-Ray"]
    assert displays("baritone-standalone-fabric-1.10.2") == ["Baritone"]


def test_aliases_report_one_target():
    assert displays("Meteor Client") == ["Meteor Client"]
    assert displays("SeedCrackerX") == ["SeedcrackerX"]
    assert displays("seed-cracker") == ["SeedcrackerX"]
    assert displays("baritone") == ["Baritone"]
    assert displays("bariton") == ["Baritone"]
    assert displays("nurik client") == ["Nursultan"]


def test_empty_input():
    assert match_names(None) == []
    assert match_names("") == []
    assert match_names("---") == []


def test_brand_tokens_are_long_and_strong():
    tokens = strong_cheat_tokens()
    assert "liquidbounce" in tokens and "nursultan" in tokens
    assert all(len(t) >= 6 for t in tokens)
    assert "nova" not in tokens and "delta" not in tokens
