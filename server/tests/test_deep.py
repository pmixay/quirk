"""Deep (bytes-level) jar analysis: zip reader, class file parser, checks."""

from __future__ import annotations

import io
import zipfile

import jarfixtures as J
import pytest

from quirk_server.modcheck import deeprules
from quirk_server.modcheck.classfile import ClassFormatError, mixin_targets, parse_class
from quirk_server.modcheck.deep import DeepResult, analyze_bytes, name_findings
from quirk_server.modcheck.zipsafe import Budget, Limits, ZipError, is_zip, open_archive, read


def titles(r: DeepResult, level: str | None = None) -> set[str]:
    return {f.title for f in r.findings if level is None or f.level == level}


# ---------------------------------------------------------------------------
# class files
# ---------------------------------------------------------------------------


def test_class_parser_reads_pool_refs_and_mixin_targets():
    data = (J.ClassBuilder("a/b/Mix").string("hello").class_ref("net/minecraft/class_310")
            .method_ref("java/lang/ClassLoader", "defineClass", "(Ljava/lang/String;[BII)Ljava/lang/Class;")
            .mixin("net/minecraft/class_2743", "net/minecraft/class_636").build())
    c = parse_class(data)
    assert c.name == "a/b/Mix" and c.super_name == "java/lang/Object"
    assert "hello" in c.strings and "net/minecraft/class_310" in c.class_refs
    assert ("java/lang/ClassLoader", "defineClass", "(Ljava/lang/String;[BII)Ljava/lang/Class;") in c.method_refs
    assert mixin_targets(c) == ["net/minecraft/class_2743", "net/minecraft/class_636"]
    assert mixin_targets(parse_class(J.ClassBuilder("x/Y").build())) is None


@pytest.mark.parametrize("data", [b"", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbe\x00\x00\x00\x3d\x00\x05\x01\xff\xff", b"PK\x03\x04junk"])
def test_class_parser_rejects_garbage(data):
    with pytest.raises(ClassFormatError):
        parse_class(data)


def test_class_parser_survives_truncation():
    data = J.ClassBuilder("a/B").string("s" * 50).mixin("net/minecraft/class_1").build()
    for cut in range(0, len(data), 7):
        try:
            parse_class(data[:cut])
        except ClassFormatError:
            pass


# ---------------------------------------------------------------------------
# zip reader
# ---------------------------------------------------------------------------


def test_zip_reader_reads_entries_and_rejects_non_zips():
    data = J.jar({"a.txt": "hello", "b/c.bin": b"\x00" * 1000})
    budget = Budget.new(Limits())
    arch = open_archive(data, budget)
    assert arch.names() == ["a.txt", "b/c.bin"] and not arch.problems
    assert read(arch, arch.entries[0], 100, budget).data == b"hello"
    r = read(arch, arch.entries[1], 10, budget)
    assert r.status == "truncated" and len(r.data) == 10
    assert not is_zip(b"MZ\x90\x00" + b"\x00" * 100)
    with pytest.raises(ZipError):
        open_archive(b"not a zip at all, just text" * 10, Budget.new(Limits()))


def test_zip_reader_ignores_lying_declared_sizes():
    """Java reads past a declared uncompressed size that is too small; so do we."""
    data = bytearray(J.jar({"x.class": b"\xca\xfe\xba\xbe" + b"A" * 5000}))
    cd = data.rfind(b"PK\x01\x02")
    data[cd + 24 : cd + 28] = (10).to_bytes(4, "little")  # central usize := 10
    budget = Budget.new(Limits())
    arch = open_archive(bytes(data), budget)
    assert len(read(arch, arch.entries[0], 1 << 20, budget).data) == 5004


def test_zip_bomb_stops_on_inflation_and_budget():
    bomb = J.zeros_bomb(16 << 20)
    budget = Budget.new(Limits(ratio_min_bytes=1 << 20))
    arch = open_archive(bomb, budget)
    r = read(arch, arch.entries[0], 1 << 30, budget)
    assert r.status == "bomb" and len(r.data) < 2 << 20
    budget = Budget.new(Limits(max_total_bytes=1 << 20, ratio_min_bytes=1 << 30))
    arch = open_archive(bomb, budget)
    assert read(arch, arch.entries[0], 1 << 30, budget).status == "budget" and "bytes" in budget.stops


def test_bomb_class_entry_is_reported():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("a/Bomb.class", b"\xca\xfe\xba\xbe" + b"\x00" * (4 << 20))
    r = analyze_bytes(buf.getvalue(), limits=Limits(ratio_min_bytes=1 << 20))
    assert "Zip bomb" in titles(r, "warning")


def test_declared_size_bomb_is_reported():
    data = bytearray(J.jar({"big.bin": b"\x00" * 100}))
    cd = data.rfind(b"PK\x01\x02")
    data[cd + 24 : cd + 28] = (0xF0000000).to_bytes(4, "little")
    assert "Zip bomb" in titles(analyze_bytes(bytes(data)), "warning")


def test_overlapping_entries():
    r = analyze_bytes(J.overlapping())
    assert "Overlapping zip entries" in titles(r, "warning")


def test_entry_count_budget():
    many = J.jar({f"f{i}.txt": "x" for i in range(50)})
    r = analyze_bytes(many, limits=Limits(max_archive_entries=20))
    assert not r.zip_ok and "Too many entries to analyse" in titles(r, "warning")


def test_forged_entry_count_is_capped_by_directory_room():
    data = bytearray(J.jar({"a.txt": "x"}))
    eocd = data.rfind(b"PK\x05\x06")
    data[eocd + 8 : eocd + 12] = (60000).to_bytes(2, "little") * 2
    budget = Budget.new(Limits(max_archive_entries=100))
    arch = open_archive(bytes(data), budget)
    assert len(arch.entries) == 1 and any(p.kind == "entries" for p in arch.problems)


def test_nesting_depth_and_time_budget():
    r = analyze_bytes(J.deep_nesting(6), limits=Limits(max_depth=3))
    assert "Nested jars too deep to inspect" in titles(r, "info")
    r = analyze_bytes(J.suspicious_mod(), limits=Limits(time_budget=0))
    assert "Analysis stopped early" in titles(r, "info")


def test_not_a_jar():
    r = analyze_bytes(b"PK" + b"\x00" * 200)
    assert not r.zip_ok and r.verdict == "suspicious"


# ---------------------------------------------------------------------------
# checks
# ---------------------------------------------------------------------------


def test_clean_mod_is_clean_with_metadata_and_mixins():
    r = analyze_bytes(J.clean_mod(), "tidyhud-1.2.0.jar")
    assert r.verdict == "clean" and not r.findings, r.findings
    assert r.meta["name"] == "Tidy HUD" and r.meta["mod_id"] == "tidyhud" and r.meta["loader"] == "fabric"
    assert r.meta["main_class"] == "net.tidyhud.TidyHud" and r.meta["authors"] == ["Example Dev"]
    mixins = r.tables["Mixins"]
    assert mixins == [["net/tidyhud/mixin/HudMixin", "tidyhud.mixins.json", "net/minecraft/class_329", ""]]
    assert r.version == deeprules.DEEP_VERSION
    assert DeepResult.from_dict(r.to_dict()).to_dict() == r.to_dict()


def test_suspicious_mod_warnings():
    r = analyze_bytes(J.suspicious_mod())
    assert r.verdict == "suspicious"
    assert {"Cheat module names in the code", "Loads code from the internet", "Heavily obfuscated code"} <= titles(r, "warning")
    assert "Mixin into knockback packets" in titles(r, "info")
    assert not titles(r, "detect")


def test_cheat_mod_detects():
    r = analyze_bytes(J.cheat_mod())
    assert r.verdict == "cheat"
    det = titles(r, "detect")
    assert "Cheat client website in the code" in det
    assert "Cheat client signature in the code" in det
    assert {"Vape", "LiquidBounce"} <= {f.client for f in r.findings if f.level == "detect"}
    assert "Native code that attaches to the game's JVM and uses Minecraft classes" in det
    assert r.tables["Native libraries"][0][2] == "Windows DLL"


def test_nested_cheat_detected_once_per_family():
    r = analyze_bytes(J.nested_cheat())
    det = [f for f in r.findings if f.level == "detect"]
    assert [f.title for f in det] == ["Cheat client code: Wurst"], det  # the own-class signature hit is redundant
    assert "META-INF/jars/util-core.jar" in det[0].detail
    assert r.tables["Nested jars"][0][5] == "cheat"


def test_string_literal_signature_levels():
    """A client name in a string literal keeps the signature's plain level;
    in a package path it is code."""
    plain = J.jar({"a/A.class": J.ClassBuilder("a/A").string("Thanks for not using liquidbounce").build()})
    code = J.jar({"a/A.class": J.ClassBuilder("a/A").string("Lnet/ccbluex/liquidbounce/Hack;").build()})
    assert {f.level for f in analyze_bytes(plain).findings} == {"warning"}
    assert "detect" in {f.level for f in analyze_bytes(code).findings}


def test_obfuscator_watermarks_are_warning_or_info_only():
    demo = J.jar({"a/A.class": J.ClassBuilder("a/A").string("ALLATORIxDEMO").build()})
    paid = J.jar({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nObfuscated-By: Zelix KlassMaster\n",
                  "a/A.class": J.ClassBuilder("a/A").build()})
    native = J.jar({"by/radioegor146/Loader.class": J.ClassBuilder("by/radioegor146/Loader").build()})
    assert analyze_bytes(demo).level == "warning"
    assert analyze_bytes(paid).level == "info"
    assert analyze_bytes(native).level == "warning"  # native-obfuscator: obfuscation, not a detect


def test_java_agent_levels():
    mc = J.jar({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nPremain-Class: x.Agent\n",
                "x/Agent.class": J.ClassBuilder("x/Agent").string("net/minecraft/client/Minecraft")
                .method_ref("java/lang/instrument/Instrumentation", "addTransformer", "(Ljava/lang/instrument/ClassFileTransformer;)V").build()})
    lib = J.jar({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nPremain-Class: x.Agent\n",
                 "x/Agent.class": J.ClassBuilder("x/Agent").build()})
    assert "Java agent that targets the game" in titles(analyze_bytes(mc), "warning")
    assert titles(analyze_bytes(lib)) == {"Java agent entry point"}
    nested = J.jar({"fabric.mod.json": J.fabric_json("m", "M"), "META-INF/jars/lib.jar": mc})
    assert not titles(analyze_bytes(nested), "warning")  # a nested jar is never a -javaagent


def test_encrypted_classes_and_webhook():
    enc = J.jar({f"a/C{i}.class": bytes(range(i, i + 40)) for i in range(4)})
    assert "Encrypted or disguised class files" in titles(analyze_bytes(enc), "warning")
    hook = J.jar({"a/A.class": J.ClassBuilder("a/A").string("https://discord.com/api/webhooks/123456789/abcdefghijklmnopqrstuvwxyz0123").build()})
    assert "Discord webhook in the code" in titles(analyze_bytes(hook), "warning")


def test_module_names_in_server_plugin_are_ignored():
    reg = J.ClassBuilder("ac/Checks")
    for m in ("KillAura", "AimAssist", "AutoClicker", "Scaffold", "Criticals"):
        reg.string(m)
    plugin = J.jar({"plugin.yml": "name: AntiCheatX\nmain: ac.Main\nversion: 1.0\n", "ac/Checks.class": reg.build()})
    r = analyze_bytes(plugin)
    assert r.meta["loader"] == "server plugin" and "Cheat module names in the code" not in titles(r)


def test_name_findings_use_mod_check_name_rules():
    assert any(f.level == "detect" for f in name_findings({"name": "Nursultan Client", "mod_id": "nursultan"}, "nursultan.jar"))
    assert name_findings({"name": "Tidy HUD", "mod_id": "tidyhud"}, "tidyhud-1.2.0.jar") == []
