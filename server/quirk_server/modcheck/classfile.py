"""Minimal, bounds-checked Java class file reader for the deep jar analysis.

Reads what the checks need and nothing more: the constant pool (UTF-8
entries, string literals, class / method / field references), the class's
own name, super class and interfaces, the names of its fields and methods,
its class-level annotations (``@Mixin`` targets), and strings the code builds
one character at a time (``StringBuilder.append(char)`` after a constant, an
obfuscation that keeps text out of the constant pool). Code is never
interpreted. Malformed input raises :class:`ClassFormatError`.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

MAGIC = b"\xca\xfe\xba\xbe"

_U2 = struct.Struct(">H")
_U4 = struct.Struct(">I")

# constant pool tags -> fixed payload size (variable-size Utf8 handled apart)
_FIXED = {3: 4, 4: 4, 5: 8, 6: 8, 7: 2, 8: 2, 9: 4, 10: 4, 11: 4, 12: 4, 15: 3, 16: 2, 17: 4, 18: 4, 19: 2, 20: 2}


class ClassFormatError(ValueError):
    pass


@dataclass(slots=True)
class ClassInfo:
    name: str
    super_name: str | None
    interfaces: list[str]
    access: int
    major: int
    #: Every CONSTANT_Utf8 entry (names, descriptors, literals...).
    utf8: list[str]
    #: Index of each ``utf8`` entry in the constant pool (same order).
    utf8_index: list[int]
    #: Pool indices of UTF-8 entries used as string literals / class names.
    literal_idx: set[int]
    class_idx: set[int]
    strings: list[str]
    class_refs: list[str]
    #: ``(owner, name, descriptor)`` of Methodref / InterfaceMethodref.
    method_refs: list[tuple[str, str, str]]
    field_refs: list[tuple[str, str, str]]
    field_names: list[str] = field(default_factory=list)
    method_names: list[str] = field(default_factory=list)
    #: ``(annotation type descriptor, {element: value})`` of class-level
    #: (visible and invisible) annotations.
    annotations: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    source_file: str | None = None
    #: Strings assembled character by character in the code (4+ characters).
    built_strings: list[str] = field(default_factory=list)


class _Reader:
    __slots__ = ("b", "p")

    def __init__(self, b: bytes) -> None:
        self.b = b
        self.p = 0

    def u1(self) -> int:
        if self.p >= len(self.b):
            raise ClassFormatError("truncated class file")
        v = self.b[self.p]
        self.p += 1
        return v

    def u2(self) -> int:
        try:
            v = _U2.unpack_from(self.b, self.p)[0]
        except struct.error as e:
            raise ClassFormatError("truncated class file") from e
        self.p += 2
        return v

    def u4(self) -> int:
        try:
            v = _U4.unpack_from(self.b, self.p)[0]
        except struct.error as e:
            raise ClassFormatError("truncated class file") from e
        self.p += 4
        return v

    def skip(self, n: int) -> None:
        if n < 0 or self.p + n > len(self.b):
            raise ClassFormatError("truncated class file")
        self.p += n

    def raw(self, n: int) -> bytes:
        if n < 0 or self.p + n > len(self.b):
            raise ClassFormatError("truncated class file")
        v = self.b[self.p : self.p + n]
        self.p += n
        return v


def _mutf8(raw: bytes) -> str:
    """Java's modified UTF-8 (NUL as C0 80, supplementary characters as
    surrogate pairs); invalid bytes are replaced, never fatal."""
    if b"\xc0\x80" in raw:
        raw = raw.replace(b"\xc0\x80", b"\x00")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace")


def parse_class(data: bytes, *, with_members: bool = True) -> ClassInfo:
    if data[:4] != MAGIC:
        raise ClassFormatError("not a class file (bad magic)")
    r = _Reader(data)
    r.skip(4)
    r.u2()  # minor
    major = r.u2()
    count = r.u2()
    if count == 0:
        raise ClassFormatError("empty constant pool")
    tags = [0] * count
    vals: list[Any] = [None] * count
    utf8: list[str] = []
    utf8_index: list[int] = []
    i = 1
    while i < count:
        tag = r.u1()
        tags[i] = tag
        if tag == 1:
            n = r.u2()
            s = _mutf8(r.raw(n))
            vals[i] = s
            utf8.append(s)
            utf8_index.append(i)
        elif tag in (7, 8, 16, 19, 20):
            vals[i] = r.u2()
        elif tag in (9, 10, 11, 12, 17, 18):
            vals[i] = (r.u2(), r.u2())
        elif tag == 15:
            vals[i] = (r.u1(), r.u2())
        elif tag in _FIXED:
            r.skip(_FIXED[tag])
        else:
            raise ClassFormatError(f"unknown constant pool tag {tag}")
        i += 2 if tag in (5, 6) else 1

    def utf(idx: Any) -> str:
        if isinstance(idx, int) and 0 < idx < count and tags[idx] == 1:
            return vals[idx]
        raise ClassFormatError("bad constant pool reference")

    def cls_name(idx: int) -> str:
        if 0 < idx < count and tags[idx] == 7:
            return utf(vals[idx])
        raise ClassFormatError("bad class reference")

    literal_idx: set[int] = set()
    class_idx: set[int] = set()
    strings: list[str] = []
    class_refs: list[str] = []
    method_refs: list[tuple[str, str, str]] = []
    field_refs: list[tuple[str, str, str]] = []
    append_char: set[int] = set()  # pool indices of StringBuilder/StringBuffer.append(char)
    for j in range(1, count):
        tag = tags[j]
        if tag == 8:
            strings.append(utf(vals[j]))
            literal_idx.add(vals[j])
        elif tag == 7:
            class_refs.append(utf(vals[j]))
            class_idx.add(vals[j])
        elif tag in (9, 10, 11):
            ci, ni = vals[j]
            try:
                owner = cls_name(ci)
                nat = vals[ni] if 0 < ni < count and tags[ni] == 12 else None
                if nat is None:
                    continue
                ref = (owner, utf(nat[0]), utf(nat[1]))
            except ClassFormatError:
                continue
            (field_refs if tag == 9 else method_refs).append(ref)
            if tag == 10 and ref[1] == "append" and ref[2].startswith("(C)") and ref[0] in _BUILDERS:
                append_char.add(j)

    access = r.u2()
    name = cls_name(r.u2())
    sup = r.u2()
    super_name = cls_name(sup) if sup else None
    interfaces = [cls_name(r.u2()) for _ in range(r.u2())]
    info = ClassInfo(name, super_name, interfaces, access, major, utf8, utf8_index, literal_idx, class_idx,
                     strings, class_refs, method_refs, field_refs)
    if not with_members:
        return info
    for target in (info.field_names, info.method_names):
        for _ in range(r.u2()):
            r.u2()  # access
            target.append(utf(r.u2()))
            r.u2()  # descriptor
            for _ in range(r.u2()):
                aname_idx = r.u2()
                length = r.u4()
                if append_char and target is info.method_names and len(info.built_strings) < 200:
                    body = r.raw(length)
                    try:
                        if utf(aname_idx) == "Code" and len(body) >= 8:
                            code_len = _U4.unpack_from(body, 4)[0]
                            info.built_strings.extend(built_strings(body[8:8 + code_len], append_char))
                    except (ClassFormatError, struct.error):
                        pass
                else:
                    r.skip(length)
    for _ in range(r.u2()):
        aname = utf(r.u2())
        length = r.u4()
        body = r.raw(length)
        if aname in ("RuntimeInvisibleAnnotations", "RuntimeVisibleAnnotations"):
            try:
                info.annotations.extend(_annotations(body, utf))
            except (ClassFormatError, IndexError, struct.error, RecursionError):
                pass
        elif aname == "SourceFile" and length == 2:
            try:
                info.source_file = utf(_U2.unpack(body)[0])
            except ClassFormatError:
                pass
    return info


_BUILDERS = frozenset({"java/lang/StringBuilder", "java/lang/StringBuffer"})
#: Opcodes between two appends of one string (pop, dup, aload_0-3, aload n): size in bytes.
_GLUE = {0x57: 1, 0x59: 1, 0x2A: 1, 0x2B: 1, 0x2C: 1, 0x2D: 1, 0x19: 2}


def built_strings(code: bytes, append_char: set[int], min_len: int = 4) -> list[str]:
    """Strings a method builds as ``push constant; invokevirtual append(char)``
    pairs (bipush / sipush / iconst). Runs shorter than ``min_len`` are dropped."""
    out: list[str] = []
    cur: list[str] = []
    i, n = 0, len(code)
    while i < n:
        op = code[i]
        val, size = None, 0
        if op == 0x10 and i + 1 < n:  # bipush
            val, size = code[i + 1] if code[i + 1] < 128 else code[i + 1] - 256, 2
        elif op == 0x11 and i + 2 < n:  # sipush
            val, size = (code[i + 1] << 8 | code[i + 2]), 3
        elif 0x03 <= op <= 0x08:  # iconst_0..5
            val, size = op - 0x03, 1
        if val is not None and i + size + 2 < n and code[i + size] == 0xB6 and (code[i + size + 1] << 8 | code[i + size + 2]) in append_char:
            cur.append(chr(val & 0xFFFF))
            i += size + 3
            continue
        if cur and op in _GLUE:  # pop / dup / aload between the appends keep the run going
            i += _GLUE[op]
            continue
        if cur:
            if len(cur) >= min_len:
                out.append("".join(cur))
            cur = []
        i += 1
    if len(cur) >= min_len:
        out.append("".join(cur))
    return out


def _annotations(body: bytes, utf) -> list[tuple[str, dict[str, Any]]]:
    r = _Reader(body)
    out = []
    for _ in range(r.u2()):
        out.append(_annotation(r, utf, 0))
    return out


def _annotation(r: _Reader, utf, depth: int) -> tuple[str, dict[str, Any]]:
    if depth > 8:
        raise ClassFormatError("annotation nesting too deep")
    typ = utf(r.u2())
    elems: dict[str, Any] = {}
    for _ in range(r.u2()):
        key = utf(r.u2())  # before the value: the right side of `x[k] = v` is evaluated first
        elems[key] = _element(r, utf, depth)
    return typ, elems


def _element(r: _Reader, utf, depth: int) -> Any:
    tag = chr(r.u1())
    if tag in "BCDFIJSZ":
        r.u2()
        return None
    if tag == "s":
        return utf(r.u2())
    if tag == "e":
        r.u2()
        return utf(r.u2())
    if tag == "c":
        return ("class", utf(r.u2()))
    if tag == "@":
        return _annotation(r, utf, depth + 1)
    if tag == "[":
        return [_element(r, utf, depth + 1) for _ in range(r.u2())]
    raise ClassFormatError(f"unknown annotation element tag {tag!r}")


def mixin_targets(info: ClassInfo) -> list[str] | None:
    """Internal names of the classes a ``@Mixin`` class targets, ``None`` when
    the class has no ``@Mixin`` annotation."""
    for typ, elems in info.annotations:
        if typ != "Lorg/spongepowered/asm/mixin/Mixin;":
            continue
        out: list[str] = []
        for v in _as_list(elems.get("value")):
            if isinstance(v, tuple) and v[0] == "class":
                d = v[1]
                out.append(d[1:-1] if d.startswith("L") and d.endswith(";") else d)
        for v in _as_list(elems.get("targets")):
            if isinstance(v, str):
                out.append(v.replace(".", "/"))
        return out
    return None


def _as_list(v: Any) -> list[Any]:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]
