"""RecentDocs (NTUSER.DAT): files and folders recently opened by the user.

Path: ``Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs``
plus one subkey per extension (``.docx``, ``.pdf``, ``Folder``...).

Each numbered value holds a UTF-16 file name followed by a shell item.
``MRUListEx`` lists value numbers from most to least recent. Only the most
recent entry of each list (position 0) can be dated, approximately, by the
key's last-write time; all others have no event timestamp.
"""

from __future__ import annotations

import struct

from .. import schema
from ..hive import NTUSER, Hive, KeyView
from .common import ntuser_owner

RECENTDOCS_PATH = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs"
TS_MRU0 = "RECENTDOCS_MOST_RECENT_ENTRY_KEY_LAST_WRITE_UTC"

LIMITATION = (
    "Shows that this user opened, or Explorer recorded, an item with this name. "
    "Only the name is stored, not the full path or the drive, so it does not prove "
    "where the file was stored or what it contained. Only the most recent item in "
    "each list is dated, using the key's last-write time as an approximation."
)


def _mru_order(raw) -> list[int]:
    if not isinstance(raw, (bytes, bytearray)):
        return []
    order = []
    for (index,) in struct.iter_unpack("<I", bytes(raw[: len(raw) - len(raw) % 4])):
        if index == 0xFFFFFFFF:
            break
        order.append(index)
    return order


def _file_name(data: bytes) -> str | None:
    for i in range(0, len(data) - 1, 2):
        if data[i] == 0 and data[i + 1] == 0:
            return data[:i].decode("utf-16-le", errors="replace") or None
    return None


def _parse_list(key: KeyView, ctx: schema.RecordContext, user, user_source) -> list[dict]:
    values = key.values()
    order = _mru_order(values.get("MRUListEx"))
    records = []
    for value_name, data in values.items():
        if not value_name.isdigit() or not isinstance(data, (bytes, bytearray)):
            continue
        index = int(value_name)
        position = order.index(index) if index in order else None
        name = _file_name(bytes(data))
        warnings = [] if name else ["Could not decode file name from value data."]
        is_most_recent = position == 0
        extension_list = key.name if key.path.lower() != RECENTDOCS_PATH.lower() else None
        records.append(ctx.make_record(
            artifact_type=schema.RECENT_DOC,
            key=key,
            value_name=value_name,
            data={
                "file_name": name,
                "extension_list": extension_list,
                "mru_position": position,
                "user_identifier_source": user_source,
            },
            event_timestamp=key.last_write if is_most_recent else None,
            timestamp_type=TS_MRU0 if is_most_recent else None,
            limitation=LIMITATION,
            user_identifier=user,
            warnings=warnings,
        ))
    return records


def parse(hive: Hive, ctx: schema.RecordContext) -> list[dict]:
    if hive.hive_type != NTUSER:
        return []
    root = hive.key(RECENTDOCS_PATH)
    if root is None:
        return []
    user, user_source = ntuser_owner(hive)
    records = _parse_list(root, ctx, user, user_source)
    for sub in root.subkeys():
        records.extend(_parse_list(sub, ctx, user, user_source))
    return records
