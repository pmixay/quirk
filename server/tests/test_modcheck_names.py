"""Red-name matcher (quirk_server.modcheck.names)."""

from __future__ import annotations

import pytest

from quirk_server.modcheck import match_names
from quirk_server.modcheck.names import (
    BANNED_UTILITY,
    CHEAT_CLIENT,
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
    ("text", "display", "strength"),
    [
        ("Delta", "Delta", WEAK),
        ("Nova Client", "Nova", WEAK),
        ("Celestial", "Celestial", WEAK),
        ("wurst", "Wurst", WEAK),
        ("Meteor", "Meteor", WEAK),
    ],
)
def test_ordinary_words_are_weak(text, display, strength):
    hits = match_names(text)
    assert [h.display for h in hits] == [display]
    assert hits[0].strength == strength


def test_banned_utilities():
    (h,) = match_names("freecam-1.2.1+mc1.20.1.jar")
    assert (h.display, h.category, h.strength) == ("Freecam", BANNED_UTILITY, STRONG)
    (h,) = match_names("Inventory Profiles Next")
    assert (h.category, h.strength) == (BANNED_UTILITY, WEAK)
    assert displays("AdvancedXRay-fabric") == ["X-Ray"]
    assert displays("baritone-standalone-fabric-1.10.2") == ["Baritone"]


def test_most_specific_entry_wins():
    assert displays("Meteor Client") == ["Meteor Client"]
    assert displays("SeedCrackerX") == ["SeedCrackerX"]
    assert displays("baritone") == ["Baritone"]
    assert displays("Vape Lite") == ["Vape Lite"]


def test_empty_input():
    assert match_names(None) == []
    assert match_names("") == []
    assert match_names("---") == []


def test_brand_tokens_are_long_and_strong():
    tokens = strong_cheat_tokens()
    assert "liquidbounce" in tokens and "nursultan" in tokens
    assert all(len(t) >= 6 for t in tokens)
    assert "nova" not in tokens and "delta" not in tokens
