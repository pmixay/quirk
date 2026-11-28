"""Bomb-safe reading of zip/jar bytes for the server-side deep analysis.

Mirrors the agent's walker (``crates/agent/src/tasks/ziptree.rs``, see
docs/nested-jars.md): the archive is read the way Java reads it, never
trusting declared sizes.

* The end-of-central-directory record (zip64 resolved) is parsed on its own
  first; a declared entry count larger than the budget or than the room the
  central directory has (46 bytes per entry) is refused before any per-entry
  state is allocated.
* Data is decompressed with our own loop (stored / raw deflate only, like
  Java): the compressed stream is bounded by the central directory's
  compressed size, the output only by our caps; declared uncompressed sizes
  and CRCs are not enforced (Java does not enforce them either, so a lying
  header must not hide content the game can load). A CRC mismatch is noted.
* Every read streams in 64 KiB steps against a shared :class:`Budget`
  (decompressed bytes, entries, nested archives, time) and stops early on
  bomb-like inflation.
* Structure checks: overlapping entries (several entries sharing bytes, the
  non-recursive zip bomb), local headers that are missing or contradict the
  central directory, encrypted entries, unsupported methods, duplicate names.

Nothing here executes or writes anything: input is ``bytes``, output is
``bytes`` and plain data.
"""

from __future__ import annotations

import struct
import time
import zlib
from dataclasses import dataclass, field

SIG_LOCAL = 0x04034B50
SIG_CENTRAL = 0x02014B50
SIG_EOCD = 0x06054B50
SIG_EOCD64 = 0x06064B50
SIG_EOCD64_LOC = 0x07064B50
CHUNK = 64 * 1024
#: Deflate cannot inflate more than ~1032:1; a declared size above that is a lie.
DEFLATE_MAX_RATIO = 1032


@dataclass(slots=True)
class Limits:
    """Budgets per top-level file, across all nesting levels (same values as
    the agent's ``NESTED_SPEC`` in ``modcheck/spec.py``, plus a cap on what
    one class file may take)."""

    max_total_bytes: int = 512 << 20
    max_entry_bytes: int = 192 << 20
    max_class_bytes: int = 8 << 20
    max_total_entries: int = 400_000
    max_archive_entries: int = 200_000
    max_archives: int = 2000
    max_depth: int = 16
    time_budget: float = 60.0
    #: A bomb needs both: this much output ...
    ratio_min_bytes: int = 64 << 20
    #: ... at this inflation or more (real nested jars: at most 7.2:1).
    ratio_max: int = 100
    #: Declared sizes (never trusted for reading, only as evidence): one
    #: entry this large at ``ratio_max`` or more ...
    declared_entry_min: int = 512 << 20
    #: ... or an archive declaring this much in total at this multiple of its size.
    declared_total_min: int = 2 << 30
    declared_total_ratio: int = 50


@dataclass(slots=True)
class Budget:
    limits: Limits
    bytes_left: int = 0
    entries_left: int = 0
    archives_left: int = 0
    deadline: float = 0.0
    #: Why the analysis stopped early (``bytes``, ``entries``, ``archives``, ``time``), first reason first.
    stops: list[str] = field(default_factory=list)

    @classmethod
    def new(cls, limits: Limits) -> Budget:
        return cls(limits, limits.max_total_bytes, limits.max_total_entries, limits.max_archives,
                   time.monotonic() + limits.time_budget)

    def stop(self, reason: str) -> None:
        if reason not in self.stops:
            self.stops.append(reason)

    def time_up(self) -> bool:
        if time.monotonic() > self.deadline:
            self.stop("time")
            return True
        return False


@dataclass(slots=True)
class Entry:
    name: str
    method: int
    flags: int
    crc: int
    csize: int
    usize: int
    offset: int
    #: Start of the compressed data (after the local header), -1 when the local header is bad.
    data_start: int = -1

    @property
    def is_dir(self) -> bool:
        return self.name.endswith("/")

    @property
    def encrypted(self) -> bool:
        return bool(self.flags & 1)


@dataclass(slots=True)
class Problem:
    """Structure evidence: ``kind`` (``overlap``, ``bomb``, ``header_mismatch``,
    ``encrypted``, ``method``, ``crc``, ``duplicate_names``, ``entries``,
    ``broken``), detail, and how many entries it concerns."""

    kind: str
    detail: str
    count: int = 1


class ZipError(Exception):
    """Not a readable zip (no end record, broken central directory)."""


@dataclass(slots=True)
class Archive:
    data: bytes
    entries: list[Entry]
    problems: list[Problem]

    def names(self) -> list[str]:
        return [e.name for e in self.entries]


def _u16(b: bytes, o: int) -> int:
    return struct.unpack_from("<H", b, o)[0]


def _u32(b: bytes, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


def _u64(b: bytes, o: int) -> int:
    return struct.unpack_from("<Q", b, o)[0]


def _find_eocd(data: bytes) -> int:
    start = max(0, len(data) - (0xFFFF + 22))
    pos = len(data) - 22
    while pos >= start:
        pos = data.rfind(b"PK\x05\x06", start, pos + 4)
        if pos < 0:
            break
        # the comment must end exactly at the end of the file (or the record is a fake inside the comment)
        if pos + 22 + _u16(data, pos + 20) <= len(data):
            return pos
        pos -= 1
    raise ZipError("no end-of-central-directory record (not a zip)")


def is_zip(data: bytes) -> bool:
    """Cheap check: starts like a zip and has an end record."""
    if len(data) < 22 or data[:2] != b"PK":
        return False
    try:
        _find_eocd(data)
    except ZipError:
        return False
    return True


def open_archive(data: bytes, budget: Budget) -> Archive:
    """Parses the central directory. Raises :class:`ZipError` for files that
    are not zips at all; structure evidence goes into ``problems``."""
    if len(data) < 22:
        raise ZipError("too small to be a zip")
    lim = budget.limits
    problems: list[Problem] = []
    eocd = _find_eocd(data)
    total = _u16(data, eocd + 10)
    cd_size = _u32(data, eocd + 12)
    cd_off = _u32(data, eocd + 16)
    eocd_start = eocd
    if total == 0xFFFF or cd_size == 0xFFFFFFFF or cd_off == 0xFFFFFFFF:
        loc = eocd - 20
        if loc >= 0 and _u32(data, loc) == SIG_EOCD64_LOC:
            off64 = _u64(data, loc + 8)
            if off64 + 56 <= len(data) and _u32(data, off64) == SIG_EOCD64:
                total = _u64(data, off64 + 32)
                cd_size = _u64(data, off64 + 40)
                cd_off = _u64(data, off64 + 48)
                eocd_start = off64
    if cd_size > len(data) or cd_size > eocd_start:
        raise ZipError("central directory larger than the file")
    # prepended data (stubs): Java computes the shift from where the directory really ends
    cd_start = eocd_start - cd_size
    shift = cd_start - cd_off
    if shift < 0:
        raise ZipError("central directory offset past its end")
    room = cd_size // 46
    if total > room:
        problems.append(Problem("entries", f"declares {total} entries but its directory holds at most {room}"))
        total = room
    cap = min(lim.max_archive_entries, budget.entries_left)
    if total > cap:
        budget.stop("entries")
        raise ZipError(f"{total} entries, more than the {cap} this analysis reads")
    budget.entries_left -= total

    entries: list[Entry] = []
    pos = cd_start
    end = cd_start + cd_size
    for _ in range(total):
        if pos + 46 > end or _u32(data, pos) != SIG_CENTRAL:
            problems.append(Problem("broken", "central directory ends early or is corrupt"))
            break
        flags, method = _u16(data, pos + 8), _u16(data, pos + 10)
        crc, csize, usize = _u32(data, pos + 16), _u32(data, pos + 20), _u32(data, pos + 24)
        nlen, xlen, clen = _u16(data, pos + 28), _u16(data, pos + 30), _u16(data, pos + 32)
        offset = _u32(data, pos + 42)
        raw_name = data[pos + 46 : pos + 46 + nlen]
        extra = data[pos + 46 + nlen : pos + 46 + nlen + xlen]
        if 0xFFFFFFFF in (csize, usize, offset):
            usize, csize, offset = _zip64_extra(extra, usize, csize, offset)
        name = raw_name.decode("utf-8", errors="replace")
        entries.append(Entry(name, method, flags, crc, csize, usize, offset + shift))
        pos += 46 + nlen + xlen + clen

    _check_local_headers(data, entries, problems)
    _check_overlaps(entries, problems)
    seen: set[str] = set()
    dups = 0
    for e in entries:
        if e.name in seen:
            dups += 1
        seen.add(e.name)
    if dups:
        problems.append(Problem("duplicate_names", f"{dups} duplicate entry name(s)", dups))
    enc = sum(1 for e in entries if e.encrypted and not e.is_dir)
    if enc:
        problems.append(Problem("encrypted", f"{enc} encrypted entr{'y' if enc == 1 else 'ies'} (not inspected)", enc))
    bad_method = sum(1 for e in entries if e.method not in (0, 8) and not e.is_dir)
    if bad_method:
        problems.append(Problem("method", f"{bad_method} entr{'y' if bad_method == 1 else 'ies'} with a compression method Java cannot read", bad_method))
    for e in entries:
        if e.method == 8 and e.usize > e.csize * DEFLATE_MAX_RATIO + 1024 and e.usize >= lim.ratio_min_bytes:
            problems.append(Problem("bomb", f"{e.name}: declares {e.usize} bytes from {e.csize} compressed (impossible for deflate)"))
            break
        if e.usize >= lim.declared_entry_min and e.usize >= max(e.csize, 1) * lim.ratio_max:
            problems.append(Problem("bomb", f"{e.name}: declares {e.usize >> 20} MiB from {e.csize} compressed bytes"))
            break
    declared = sum(e.usize for e in entries)
    if declared >= lim.declared_total_min and declared >= len(data) * lim.declared_total_ratio:
        problems.append(Problem("bomb", f"declares {declared >> 20} MiB in total, {declared // max(len(data), 1)}x the archive size"))
    return Archive(data, entries, problems)


def _zip64_extra(extra: bytes, usize: int, csize: int, offset: int) -> tuple[int, int, int]:
    p = 0
    while p + 4 <= len(extra):
        hid, size = _u16(extra, p), _u16(extra, p + 2)
        body = extra[p + 4 : p + 4 + size]
        if hid == 0x0001:
            q = 0
            if usize == 0xFFFFFFFF and q + 8 <= len(body):
                usize = _u64(body, q)
                q += 8
            if csize == 0xFFFFFFFF and q + 8 <= len(body):
                csize = _u64(body, q)
                q += 8
            if offset == 0xFFFFFFFF and q + 8 <= len(body):
                offset = _u64(body, q)
            break
        p += 4 + size
    return usize, csize, offset


def _check_local_headers(data: bytes, entries: list[Entry], problems: list[Problem]) -> None:
    bad = []
    for e in entries:
        o = e.offset
        if o < 0 or o + 30 > len(data) or _u32(data, o) != SIG_LOCAL:
            bad.append(e.name)
            continue
        nlen, xlen = _u16(data, o + 26), _u16(data, o + 28)
        start = o + 30 + nlen + xlen
        if start + e.csize > len(data):
            bad.append(e.name)
            continue
        local_name = data[o + 30 : o + 30 + nlen].decode("utf-8", errors="replace")
        if local_name != e.name or _u16(data, o + 8) != e.method:
            bad.append(e.name)
        e.data_start = start
    if bad:
        problems.append(Problem("header_mismatch", f"{len(bad)} local header(s) missing, past the end or contradicting the directory "
                                f"(e.g. {bad[0][:120]})", len(bad)))


def _check_overlaps(entries: list[Entry], problems: list[Problem]) -> None:
    spans = sorted((e.offset, e.data_start + e.csize, e.name) for e in entries if e.data_start >= 0)
    overlapping = 0
    example = ""
    prev_end, prev_name = -1, ""
    for start, end, name in spans:
        if start < prev_end:
            overlapping += 1
            example = example or f"{prev_name} and {name}"
        if end > prev_end:
            prev_end, prev_name = end, name
    if overlapping:
        problems.append(Problem("overlap", f"{overlapping} entr{'y shares' if overlapping == 1 else 'ies share'} bytes with another "
                                f"({example[:200]})", overlapping))


@dataclass(slots=True)
class Read:
    data: bytes
    #: ``ok``, ``truncated`` (cap reached), ``bomb`` (stopped on inflation),
    #: ``budget`` (shared byte budget or time used up), ``skipped``
    #: (encrypted / method / bad header), ``error`` (corrupt stream).
    status: str
    crc_ok: bool = True


def read(archive: Archive, e: Entry, cap: int, budget: Budget) -> Read:
    """Decompresses one entry into memory: at most ``cap`` bytes, at most what
    the shared budget has left; stops on bomb-like inflation."""
    if e.data_start < 0 or e.encrypted or e.method not in (0, 8):
        return Read(b"", "skipped")
    lim = budget.limits
    src = memoryview(archive.data)[e.data_start : e.data_start + e.csize]
    limit = min(cap, lim.max_entry_bytes)
    out = bytearray()
    status = "ok"
    if e.method == 0:
        take = min(len(src), limit + 1, budget.bytes_left + 1)
        out += src[:take]
        if len(out) > budget.bytes_left:
            status = "budget"
            budget.stop("bytes")
        elif len(out) > limit:
            status = "truncated"
        del out[min(limit, budget.bytes_left):]
        budget.bytes_left -= len(out)
        return Read(bytes(out), status, status != "ok" or (zlib.crc32(out) & 0xFFFFFFFF) == e.crc)
    d = zlib.decompressobj(-15)
    pos = 0
    pending = b""
    while True:
        if budget.time_up():
            status = "budget"
            break
        room = min(limit - len(out), budget.bytes_left)
        if room <= 0:
            if budget.bytes_left <= 0:
                status = "budget"
                budget.stop("bytes")
            else:
                status = "truncated"
            break
        if not pending:
            if pos >= len(src):
                break  # stream ended without an end marker: keep what we have, like Java
            pending = bytes(src[pos : pos + CHUNK])
            pos += len(pending)
        try:
            piece = d.decompress(pending, min(room, CHUNK * 4))
        except zlib.error:
            status = "error"
            break
        pending = d.unconsumed_tail
        consumed = pos - len(pending)
        out += piece
        budget.bytes_left -= len(piece)
        if len(out) >= lim.ratio_min_bytes and len(out) >= max(consumed, 1) * lim.ratio_max:
            status = "bomb"
            break
        if d.eof:
            break
    crc_ok = status != "ok" or (zlib.crc32(out) & 0xFFFFFFFF) == e.crc
    return Read(bytes(out), status, crc_ok)
