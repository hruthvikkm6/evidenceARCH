"""Minimal Windows Registry hive (regf) writer for building synthetic test data.

This produces small, well-formed hives so the parser can be tested without
shipping real evidence. It supports only what the tests need: named keys with
last-write times, values of any type (inline or in a data cell), and ``lf``
subkey lists. Security descriptors, class names, big-data (``db``) values and
transaction logs are not written.

Usage::

    root = Key("ROOT", subkeys=[Key("Select", values=[dword("Current", 1)])])
    write_hive(root, "SYSTEM", embedded_name="SYSTEM")
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone

REG_NONE, REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD = 0, 1, 2, 3, 4
REG_MULTI_SZ, REG_QWORD = 7, 11
DEVPROP_FILETIME = 0xFFFF0010  # how Windows stores device-property FILETIMEs

_NO_OFFSET = 0xFFFFFFFF
_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def filetime(dt: datetime | None) -> int:
    if dt is None:
        return 0
    return int((dt - _EPOCH).total_seconds() * 10_000_000)


@dataclass
class Value:
    name: str
    type: int
    data: bytes


@dataclass
class Key:
    name: str
    values: list[Value] = field(default_factory=list)
    subkeys: list["Key"] = field(default_factory=list)
    last_write: datetime | None = None

    def add(self, path: str, values: list[Value] | None = None, last_write: datetime | None = None) -> "Key":
        """Create (or reuse) nested keys along ``path`` and return the last one."""
        node = self
        for part in path.split("\\"):
            nxt = next((k for k in node.subkeys if k.name.lower() == part.lower()), None)
            if nxt is None:
                nxt = Key(part)
                node.subkeys.append(nxt)
            node = nxt
        if values:
            node.values.extend(values)
        if last_write:
            node.last_write = last_write
        return node


# Value constructors -------------------------------------------------------

def sz(name: str, text: str, type_: int = REG_SZ) -> Value:
    return Value(name, type_, (text + "\x00").encode("utf-16-le"))


def dword(name: str, number: int) -> Value:
    return Value(name, REG_DWORD, struct.pack("<I", number & 0xFFFFFFFF))


def qword(name: str, number: int) -> Value:
    return Value(name, REG_QWORD, struct.pack("<Q", number))


def binary(name: str, data: bytes) -> Value:
    return Value(name, REG_BINARY, data)


def multi_sz(name: str, items: list[str]) -> Value:
    return Value(name, REG_MULTI_SZ, ("\x00".join(items) + "\x00\x00").encode("utf-16-le"))


def devprop_time(dt: datetime) -> Value:
    return Value("", DEVPROP_FILETIME, struct.pack("<Q", filetime(dt)))


# Writer -------------------------------------------------------------------

class _Bins:
    def __init__(self) -> None:
        self.buf = bytearray(32)  # hbin header placeholder

    def alloc(self, content: bytes) -> int:
        offset = len(self.buf)
        size = (4 + len(content) + 7) // 8 * 8
        cell = struct.pack("<i", -size) + content
        self.buf += cell + b"\x00" * (size - len(cell))
        return offset

    def patch(self, offset: int, content: bytes) -> None:
        self.buf[offset + 4: offset + 4 + len(content)] = content


_NK_FMT = "<2sHQ4s" + "I" * 13 + "4sHH"


def _nk(key: Key, parent: int, is_root: bool, subkey_count: int, subkey_list: int,
        value_count: int, value_list: int) -> bytes:
    name = key.name.encode("ascii")
    flags = 0x20 | (0x04 if is_root else 0)  # KEY_COMP_NAME (+ KEY_HIVE_ENTRY)
    header = struct.pack(
        _NK_FMT, b"nk", flags, filetime(key.last_write), b"\x00" * 4, parent,
        subkey_count, 0, subkey_list, _NO_OFFSET, value_count, value_list,
        _NO_OFFSET, _NO_OFFSET, 0, 0, 0, 0, b"\x00" * 4, len(name), 0)
    return header + name


def _write_key(bins: _Bins, key: Key, parent: int, is_root: bool) -> int:
    placeholder = _nk(key, parent, is_root, 0, _NO_OFFSET, 0, _NO_OFFSET)
    offset = bins.alloc(placeholder)

    value_offsets = []
    for value in key.values:
        name = value.name.encode("ascii")
        if len(value.data) <= 4:
            data_size = len(value.data) | 0x80000000
            data_offset = int.from_bytes(value.data.ljust(4, b"\x00"), "little")
        else:
            data_size = len(value.data)
            data_offset = bins.alloc(value.data)
        vk = struct.pack("<2sHIIIHH", b"vk", len(name), data_size, data_offset, value.type,
                         1 if name else 0, 0) + name
        value_offsets.append(bins.alloc(vk))
    value_list = bins.alloc(struct.pack(f"<{len(value_offsets)}I", *value_offsets)) if value_offsets else _NO_OFFSET

    child_offsets = [_write_key(bins, child, offset, False) for child in key.subkeys]
    if child_offsets:
        entries = b"".join(struct.pack("<I4s", off, child.name.encode("ascii")[:4].ljust(4, b"\x00"))
                           for off, child in zip(child_offsets, key.subkeys))
        subkey_list = bins.alloc(b"lf" + struct.pack("<H", len(child_offsets)) + entries)
    else:
        subkey_list = _NO_OFFSET

    bins.patch(offset, _nk(key, parent, is_root, len(child_offsets), subkey_list,
                           len(value_offsets), value_list))
    return offset


def build_hive(root: Key, embedded_name: str = "", *, dirty: bool = False,
               written: datetime | None = None) -> bytes:
    bins = _Bins()
    root_offset = _write_key(bins, root, _NO_OFFSET, True)
    total = (len(bins.buf) + 4095) // 4096 * 4096
    free = total - len(bins.buf)
    if free:
        bins.buf += struct.pack("<i", free) + b"\x00" * (free - 4)
    bins.buf[0:32] = struct.pack("<4sIIIIQI", b"hbin", 0, total, 0, 0, 0, 0)

    written = written or datetime(2026, 1, 1, tzinfo=timezone.utc)
    seq2 = 2 if dirty else 1
    base = bytearray(4096)
    struct.pack_into("<4sIIQIIIIIII", base, 0, b"regf", 1, seq2, filetime(written),
                     1, 5, 0, 1, root_offset, total, 1)
    name = embedded_name.encode("utf-16-le")[:64]
    base[0x30:0x30 + len(name)] = name
    checksum = 0
    for (dword_,) in struct.iter_unpack("<I", bytes(base[:508])):
        checksum ^= dword_
    checksum = {0: 1, 0xFFFFFFFF: 0xFFFFFFFE}.get(checksum, checksum)
    struct.pack_into("<I", base, 508, checksum)
    return bytes(base) + bytes(bins.buf)


def write_hive(root: Key, path, embedded_name: str = "", **kwargs) -> str:
    with open(path, "wb") as fh:
        fh.write(build_hive(root, embedded_name, **kwargs))
    return str(path)
