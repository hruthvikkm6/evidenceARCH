"""Hive loading, validation and safe key access.

This wraps the ``regipy`` library so that the artifact parsers never touch
raw hive structures and never crash on a single damaged key:

* ``open_hive`` checks the file before handing it to regipy and maps every
  failure to a typed error from :mod:`registry_parser.errors`.
* ``Hive.key`` returns ``None`` for a missing key instead of raising.
* Damage found while reading a key or value is recorded in ``Hive.warnings``
  and the parser carries on with the rest of the hive.

Nothing here writes to the file. regipy reads the whole file into memory.
"""

from __future__ import annotations

import logging
import os
import struct
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterator

from .errors import CorruptHiveError, HiveNotFoundError, InvalidHiveError
from .timeutil import filetime_to_datetime

logger = logging.getLogger(__name__)

REGF_SIGNATURE = b"regf"
BASE_BLOCK_SIZE = 4096
HBIN_SIGNATURE = b"hbin"
# Base block + one hbin header + at least one cell.
MIN_HIVE_SIZE = BASE_BLOCK_SIZE + 32 + 8

# Hive types this module understands. SAM is recognised but no artifact
# parser uses it in Phase 1.
SYSTEM = "SYSTEM"
SOFTWARE = "SOFTWARE"
NTUSER = "NTUSER"
SAM = "SAM"
UNKNOWN = "UNKNOWN"

# How each hive is mounted on a live system, for human-readable paths.
LIVE_ROOT = {
    SYSTEM: "HKLM\\SYSTEM",
    SOFTWARE: "HKLM\\SOFTWARE",
    NTUSER: "HKCU",
    SAM: "HKLM\\SAM",
}


@dataclass
class HeaderInfo:
    primary_sequence: int
    secondary_sequence: int
    last_written: datetime | None
    major_version: int
    minor_version: int
    embedded_file_name: str
    checksum_ok: bool

    @property
    def is_dirty(self) -> bool:
        """True when the hive was not cleanly flushed (transaction logs not applied)."""
        return self.primary_sequence != self.secondary_sequence


def _read_header(data: bytes) -> HeaderInfo:
    (primary, secondary, last_written, major, minor) = struct.unpack_from("<IIQII", data, 4)
    raw_name = data[0x30:0x30 + 64]
    name = raw_name.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
    stored_checksum = struct.unpack_from("<I", data, 508)[0]
    computed = 0
    for (dword,) in struct.iter_unpack("<I", data[:508]):
        computed ^= dword
    # Per the format spec, 0 and 0xFFFFFFFF are remapped.
    if computed == 0xFFFFFFFF:
        computed = 0xFFFFFFFE
    elif computed == 0:
        computed = 1
    return HeaderInfo(
        primary_sequence=primary,
        secondary_sequence=secondary,
        last_written=filetime_to_datetime(last_written),
        major_version=major,
        minor_version=minor,
        embedded_file_name=name,
        checksum_ok=(computed == stored_checksum),
    )


class KeyView:
    """Read-only view of one Registry key with damage-tolerant accessors."""

    def __init__(self, hive: "Hive", record: Any, path: str):
        self._hive = hive
        self._record = record
        self.path = path  # relative to hive root, no leading backslash

    @property
    def name(self) -> str:
        return self._record.name

    @property
    def last_write(self) -> datetime | None:
        try:
            return filetime_to_datetime(self._record.header.last_modified)
        except Exception:  # pragma: no cover - defensive
            return None

    @property
    def live_path(self) -> str:
        root = LIVE_ROOT.get(self._hive.hive_type)
        return f"{root}\\{self.path}" if root else self.path

    def values(self) -> dict[str, Any]:
        """Return ``{value_name: data}``. Damaged values are skipped and logged."""
        return {name: data for name, (_, data) in self.typed_values().items()}

    def typed_values(self) -> dict[str, tuple[str, Any]]:
        """Return ``{value_name: (value_type, data)}`` with untrimmed data."""
        result: dict[str, tuple[str, Any]] = {}
        try:
            for value in self._record.iter_values(as_json=False, trim_values=False):
                result[value.name] = (str(value.value_type), value.value)
        except Exception as exc:
            self._hive.warn(f"Could not read all values of '{self.path}': {exc}")
        return result

    def value(self, name: str, default: Any = None) -> Any:
        for value_name, data in self.values().items():
            if value_name.lower() == name.lower():
                return data
        return default

    def subkeys(self) -> list["KeyView"]:
        result = []
        try:
            for child in self._record.iter_subkeys() or []:
                result.append(KeyView(self._hive, child, f"{self.path}\\{child.name}" if self.path else child.name))
        except Exception as exc:
            self._hive.warn(f"Could not list subkeys of '{self.path or '(root)'}': {exc}")
        return result

    def subkey(self, name: str) -> "KeyView | None":
        for child in self.subkeys():
            if child.name.lower() == name.lower():
                return child
        return None


@dataclass
class Hive:
    path: str
    header: HeaderInfo
    _regipy: Any
    hive_type: str = UNKNOWN
    warnings: list[str] = field(default_factory=list)

    def warn(self, message: str) -> None:
        logger.warning(message)
        if message not in self.warnings:
            self.warnings.append(message)

    @property
    def root(self) -> KeyView:
        return KeyView(self, self._regipy.root, "")

    def key(self, path: str) -> KeyView | None:
        """Walk ``path`` (backslash separated, relative to root). None if missing."""
        current = self.root
        for part in [p for p in path.strip("\\").split("\\") if p]:
            nxt = current.subkey(part)
            if nxt is None:
                return None
            current = nxt
        return current

    def current_control_set(self) -> str | None:
        """SYSTEM hives only: ``ControlSet00N`` named by ``Select\\Current``."""
        select = self.key("Select")
        if select is not None:
            current = select.value("Current")
            if isinstance(current, int) and 0 < current < 1000:
                name = f"ControlSet{current:03d}"
                if self.key(name) is not None:
                    return name
                self.warn(f"Select\\Current points to {name}, which is missing.")
        for candidate in ("ControlSet001", "ControlSet002"):
            if self.key(candidate) is not None:
                self.warn(f"Using {candidate}; Select\\Current was missing or invalid.")
                return candidate
        return None


def detect_hive_type(hive: Hive, source_file: str | None = None) -> str:
    """Identify the hive from its key structure, using the file name only as a tie-breaker."""
    top = {k.name.lower() for k in hive.root.subkeys()}
    if "select" in top and any(n.startswith("controlset") for n in top):
        return SYSTEM
    if "sam" in top and "domains" in {k.name.lower() for k in (hive.key("SAM").subkeys() if hive.key("SAM") else [])}:
        return SAM
    if "microsoft" in top and ("classes" in top or "policies" in top or "wow6432node" in top):
        if hive.key("Microsoft\\Windows NT\\CurrentVersion") is not None or "classes" in top:
            return SOFTWARE
    if "software" in top and ({"control panel", "environment", "network", "printers"} & top or hive.key("Software\\Microsoft") is not None):
        return NTUSER

    hints = " ".join(filter(None, [source_file, hive.header.embedded_file_name])).lower()
    if "ntuser" in hints:
        return NTUSER
    base = os.path.basename((source_file or "").lower())
    if base.startswith("system"):
        return SYSTEM
    if base.startswith("software"):
        return SOFTWARE
    if base.startswith("sam"):
        return SAM
    return UNKNOWN


def open_hive(path: str, source_file: str | None = None) -> Hive:
    """Validate and open a hive file. Raises a typed error if it cannot be used."""
    if not path or not os.path.exists(path):
        raise HiveNotFoundError(f"Hive file not found: {path!r}")
    if not os.path.isfile(path):
        raise HiveNotFoundError(f"Hive path is not a regular file: {path!r}")

    size = os.path.getsize(path)
    if size == 0:
        raise InvalidHiveError("Hive file is empty.")
    with open(path, "rb") as fh:
        head = fh.read(BASE_BLOCK_SIZE + 4)
    if head[:4] != REGF_SIGNATURE:
        raise InvalidHiveError("File does not start with the 'regf' signature; it is not a Registry hive.")
    if size < MIN_HIVE_SIZE:
        raise CorruptHiveError(f"File has a 'regf' header but is only {size} bytes; the hive data is missing or truncated.")
    if head[BASE_BLOCK_SIZE:BASE_BLOCK_SIZE + 4] != HBIN_SIGNATURE:
        raise CorruptHiveError("First hive bin ('hbin') is missing at offset 4096; the hive is corrupted.")

    header = _read_header(head)

    try:
        from regipy.registry import RegistryHive
    except ImportError as exc:  # pragma: no cover - environment problem
        raise RuntimeError("The 'regipy' package is required: pip install regipy") from exc

    try:
        reg = RegistryHive(path)
    except Exception as exc:
        raise CorruptHiveError(f"Hive structure could not be read: {exc}") from exc

    hive = Hive(path=path, header=header, _regipy=reg)
    if getattr(reg.root, "header", None) is None:
        raise CorruptHiveError("Root key could not be read.")
    try:
        list(reg.root.iter_subkeys() or [])
    except Exception as exc:
        raise CorruptHiveError(f"Root key's subkey list is unreadable: {exc}") from exc

    if not header.checksum_ok:
        hive.warn("Base block checksum does not match; header may be damaged or edited.")
    if header.is_dirty:
        hive.warn(
            "Hive is dirty (sequence numbers differ): recent changes may still be in the "
            ".LOG1/.LOG2 transaction logs, which this parser does not apply."
        )

    hive.hive_type = detect_hive_type(hive, source_file)
    return hive


def iter_keys(key: KeyView) -> Iterator[KeyView]:
    """Depth-first walk of ``key`` and all its descendants."""
    yield key
    for child in key.subkeys():
        yield from iter_keys(child)
