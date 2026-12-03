"""Helpers shared by the artifact parsers."""

from __future__ import annotations

import re
import struct
from datetime import datetime, timezone
from typing import Any

from ..hive import Hive
from ..timeutil import _MAX_PLAUSIBLE, _MIN_PLAUSIBLE, filetime_to_datetime


def to_datetime(value: Any) -> datetime | None:
    """Best-effort conversion of a Registry value to an aware UTC datetime.

    Accepts a datetime (regipy decodes REG_FILETIME / DEVPROP FILETIME), raw
    bytes holding a FILETIME, or an integer FILETIME. Returns None for
    anything that is not a plausible date.
    """
    if isinstance(value, datetime):
        result = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        result = result.astimezone(timezone.utc)
        return result if _MIN_PLAUSIBLE <= result < _MAX_PLAUSIBLE else None
    if isinstance(value, (bytes, bytearray)) and len(value) >= 8:
        return filetime_to_datetime(struct.unpack_from("<Q", value, 0)[0])
    if isinstance(value, int):
        return filetime_to_datetime(value)
    return None


def as_text(value: Any) -> str | None:
    """Return a clean string for REG_SZ-like data, or None."""
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        try:
            value = bytes(value).decode("utf-16-le")
        except UnicodeDecodeError:
            return None
    if isinstance(value, list):
        return "; ".join(str(v) for v in value)
    text = str(value).split("\x00", 1)[0].strip()
    return text or None


_USERS_DIR = re.compile(r"\\(?:Users|Documents and Settings)\\([^\\]+)", re.IGNORECASE)


def username_from_path(path: str | None) -> str | None:
    """Pull the profile folder name out of ``C:\\Users\\<name>\\...``."""
    if not path:
        return None
    match = _USERS_DIR.search(path)
    return match.group(1) if match else None


def ntuser_owner(hive: Hive) -> tuple[str | None, str | None]:
    """Identify the account an NTUSER.DAT belongs to.

    Returns ``(username, how_it_was_derived)``. This is the profile *folder*
    name, which usually but not always equals the account name; it is not a
    SID. Link to a SID through SOFTWARE ProfileList records.
    """
    folders = hive.key("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders")
    if folders is not None:
        for name in ("Desktop", "Personal", "AppData", "Local AppData"):
            user = username_from_path(as_text(folders.value(name)))
            if user:
                return user, f"profile folder in Shell Folders\\{name}"
    user = username_from_path(hive.header.embedded_file_name)
    if user:
        return user, "profile folder in hive header file name"
    return None, None


def extract_executable(command: str | None) -> str | None:
    """Pull the executable path out of a Run-key command line."""
    if not command:
        return None
    command = command.strip()
    if command.startswith('"'):
        end = command.find('"', 1)
        return command[1:end] if end > 1 else command.strip('"')
    match = re.match(r"(.+?\.(?:exe|com|bat|cmd|ps1|vbs|js|scr|dll|lnk))\b", command, re.IGNORECASE)
    if match:
        return match.group(1)
    return command.split(" ", 1)[0]
