"""Synthetic jars for the deep-analysis tests: tiny class files built from
scratch (constant pool, references, ``@Mixin`` annotations) and crafted zips.

Nothing here is a real cheat: the jars only carry the *markers* the checks
look for (strings, references, entry names, structure)."""

from __future__ import annotations

import io
import json
import struct
import zipfile
import zlib


def _u2(n: int) -> bytes:
    return struct.pack(">H", n)


class ClassBuilder:
    def __init__(self, name: str, super_name: str = "java/lang/Object") -> None:
        self.name = name
        self.super_name = super_name
        self.pool: list[bytes] = []
        self.index: dict[tuple, int] = {}
        self.attrs: list[bytes] = []

    def _add(self, key: tuple, entry: bytes) -> int:
        if key not in self.index:
            self.pool.append(entry)
            self.index[key] = len(self.pool)
        return self.index[key]

    def utf8(self, s: str) -> int:
        b = s.encode("utf-8")
        return self._add(("u", s), b"\x01" + _u2(len(b)) + b)

    def cls(self, name: str) -> int:
        return self._add(("c", name), b"\x07" + _u2(self.utf8(name)))

    def string(self, s: str) -> ClassBuilder:
        self._add(("s", s), b"\x08" + _u2(self.utf8(s)))
        return self

    def method_ref(self, owner: str, name: str, desc: str) -> ClassBuilder:
        nat = self._add(("n", name, desc), b"\x0c" + _u2(self.utf8(name)) + _u2(self.utf8(desc)))
        self._add(("m", owner, name, desc), b"\x0a" + _u2(self.cls(owner)) + _u2(nat))
        return self

    def class_ref(self, name: str) -> ClassBuilder:
        self.cls(name)
        return self

    def mixin(self, *targets: str) -> ClassBuilder:
        """``@Mixin({targets})`` (invisible annotation, like the Mixin library)."""
        body = _u2(1) + _u2(self.utf8("Lorg/spongepowered/asm/mixin/Mixin;")) + _u2(1) + _u2(self.utf8("value"))
        body += b"[" + _u2(len(targets)) + b"".join(b"c" + _u2(self.utf8(f"L{t};")) for t in targets)
        self.attrs.append(_u2(self.utf8("RuntimeInvisibleAnnotations")) + struct.pack(">I", len(body)) + body)
        return self

    def build(self) -> bytes:
        this, sup = self.cls(self.name), self.cls(self.super_name)
        out = b"\xca\xfe\xba\xbe" + _u2(0) + _u2(61) + _u2(len(self.pool) + 1) + b"".join(self.pool)
        out += _u2(0x21) + _u2(this) + _u2(sup) + _u2(0) + _u2(0) + _u2(0)
        out += _u2(len(self.attrs)) + b"".join(self.attrs)
        return out


def jar(entries: dict[str, bytes | str], *, compress: bool = True) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED) as z:
        for name, data in entries.items():
            z.writestr(name, data.encode() if isinstance(data, str) else data)
    return buf.getvalue()


def fabric_json(mod_id: str, name: str, version: str = "1.0.0", **extra) -> str:
    return json.dumps({"schemaVersion": 1, "id": mod_id, "name": name, "version": version, "authors": ["Example Dev"], **extra})


def fake_dll(*strings: str) -> bytes:
    """A minimal PE header (DLL flag set) followed by the given strings."""
    pe_off = 0x80
    head = bytearray(b"MZ" + b"\x00" * (pe_off - 2))
    head[0x3C:0x40] = struct.pack("<I", pe_off)
    coff = b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x2022)
    return bytes(head) + coff + b"\x00" * 64 + b"\x00".join(s.encode() for s in strings) + b"\x00" * 64


# ---------------------------------------------------------------------------
# Ready-made jars
# ---------------------------------------------------------------------------


def clean_mod() -> bytes:
    main = ClassBuilder("net/tidyhud/TidyHud").class_ref("net/minecraft/class_310").string("tidyhud.config").build()
    mixin = ClassBuilder("net/tidyhud/mixin/HudMixin").mixin("net/minecraft/class_329").build()
    return jar({
        "fabric.mod.json": fabric_json("tidyhud", "Tidy HUD", "1.2.0", entrypoints={"client": ["net.tidyhud.TidyHud"]},
                                       mixins=["tidyhud.mixins.json"]),
        "tidyhud.mixins.json": json.dumps({"package": "net.tidyhud.mixin", "client": ["HudMixin"]}),
        "net/tidyhud/TidyHud.class": main,
        "net/tidyhud/mixin/HudMixin.class": mixin,
        "assets/tidyhud/lang/en_us.json": '{"tidyhud.title": "Tidy HUD"}',
    })


def suspicious_mod() -> bytes:
    """Warnings only: remote code loading, cheat-module strings, heavy
    obfuscation, a knockback mixin."""
    loader = (ClassBuilder("dev/hudplus/a/Loader", "java/lang/ClassLoader")
              .method_ref("java/net/URL", "openStream", "()Ljava/io/InputStream;")
              .method_ref("dev/hudplus/a/Loader", "defineClass", "(Ljava/lang/String;[BII)Ljava/lang/Class;")
              .string("https://cdn.hudplus-updates.net/modules.bin").build())
    modules = ClassBuilder("dev/hudplus/a/Registry")
    for m in ("KillAura", "Trigger Bot", "AutoClicker", "AimAssist", "Velocity", "Scaffold"):
        modules.string(m)
    entries: dict[str, bytes | str] = {
        "fabric.mod.json": fabric_json("hudplus", "HUD Plus", "2.0.1", mixins=["hudplus.mixins.json"]),
        "hudplus.mixins.json": json.dumps({"package": "dev.hudplus.mixin", "client": ["VelocityMixin"]}),
        "dev/hudplus/a/Loader.class": loader,
        "dev/hudplus/a/Registry.class": modules.build(),
        "dev/hudplus/mixin/VelocityMixin.class": ClassBuilder("dev/hudplus/mixin/VelocityMixin").mixin("net/minecraft/class_2743").build(),
    }
    for i in range(14):
        name = "I" + "".join("Il"[(i >> b) & 1] for b in range(6))
        entries[f"dev/hudplus/a/{name}.class"] = ClassBuilder(f"dev/hudplus/a/{name}").build()
    return jar(entries)


def cheat_mod() -> bytes:
    """Detects: a cheat client's domain, a cheat package referenced from code,
    native code that attaches to the JVM and names Minecraft classes."""
    auth = (ClassBuilder("org/sodiumplus/Auth").string("https://auth.vape.gg/api/v2/session")
            .class_ref("net/ccbluex/liquidbounce/features/module/Module").build())
    return jar({
        "fabric.mod.json": fabric_json("sodiumplus", "Sodium Plus", "0.5.8"),
        "org/sodiumplus/Auth.class": auth,
        "natives/hook.dll": fake_dll("JNI_GetCreatedJavaVMs", "net/minecraft/client/MinecraftClient"),
    })


def nested_cheat() -> bytes:
    inner = jar({
        "fabric.mod.json": fabric_json("utilcore", "Util Core"),
        "net/wurstclient/hacks/FlightHack.class": ClassBuilder("net/wurstclient/hacks/FlightHack").build(),
    })
    return jar({
        "fabric.mod.json": fabric_json("innocent", "Innocent Lib", jars=[{"file": "META-INF/jars/util-core.jar"}]),
        "META-INF/jars/util-core.jar": inner,
        "innocent/Main.class": ClassBuilder("innocent/Main").build(),
    })


def zeros_bomb(size: int) -> bytes:
    """One entry of ``size`` zero bytes (deflate: about 1000:1)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        with z.open("data/blob.bin", "w") as f:
            chunk = b"\x00" * (1 << 20)
            for _ in range(size >> 20):
                f.write(chunk)
    return buf.getvalue()


def overlapping() -> bytes:
    """Two central-directory entries for the same local header (the
    non-recursive zip bomb construction)."""
    name = b"a.class"
    data = b"\xca\xfe\xba\xbe" + b"x" * 60
    comp = zlib.compressobj(9, zlib.DEFLATED, -15)
    cdata = comp.compress(data) + comp.flush()
    crc = zlib.crc32(data)
    local = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 8, 0, 0, crc, len(cdata), len(data), len(name), 0) + name + cdata
    central = b""
    for n in (b"a.class", b"b.class"):
        central += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 8, 0, 0, crc, len(cdata), len(data), len(n), 0, 0, 0, 0, 0, 0) + n
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 2, 2, len(central), len(local), 0)
    return local + central + eocd


def deep_nesting(levels: int) -> bytes:
    data = jar({"fabric.mod.json": fabric_json("leaf", "Leaf")})
    for i in range(levels):
        data = jar({f"META-INF/jars/level{i}.jar": data})
    return data
