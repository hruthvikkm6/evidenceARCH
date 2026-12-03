"""UserAssist (NTUSER.DAT): programs launched through the Explorer shell.

Path: ``Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{GUID}\\Count``

Value names are ROT13-encoded. Data layouts:

* Windows 7+ (72 bytes): run count @4, focus count @8, focus time ms @12,
  last-run FILETIME @60.
* Windows XP (16 bytes): run count @4 (starts at 5), last-run FILETIME @8.

Known-folder GUID prefixes in decoded names are kept as-is and also resolved
to a readable folder name where known.
"""

from __future__ import annotations

import codecs
import struct

from .. import schema
from ..hive import NTUSER, Hive
from .common import ntuser_owner, to_datetime

USERASSIST_PATH = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist"
TS_LAST_RUN = "USERASSIST_LAST_RUN_UTC"

GUID_PURPOSE = {
    "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}": "executable_launch",
    "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}": "shortcut_launch",
    "{75048700-EF1F-11D0-9888-006097DEACF9}": "xp_application_launch",
    "{5E6AB780-7743-11CF-A12B-00AA004AE837}": "xp_ie_favorites",
}

KNOWN_FOLDERS = {
    "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": "%SystemRoot%\\System32",
    "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": "%SystemRoot%\\SysWOW64",
    "{6D809377-6AF0-444B-8957-A3773F02200E}": "%ProgramFiles%",
    "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": "%ProgramFiles(x86)%",
    "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": "%SystemRoot%",
    "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}": "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs",
    "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}": "%AppData%\\Microsoft\\Windows\\Start Menu\\Programs",
    "{9E3995AB-1F9C-4F13-B827-48B24B6C7174}": "%AppData%\\Microsoft\\Internet Explorer\\Quick Launch\\User Pinned",
    "{374DE290-123F-4565-9164-39C4925E467B}": "%UserProfile%\\Downloads",
    "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}": "%UserProfile%\\Desktop",
    "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}": "%UserProfile%\\Documents",
}

LIMITATION = (
    "Records programs this user launched through the Windows Explorer shell "
    "(Start menu, desktop, Explorer double-click). Programs started from a "
    "command line, by a service or by a scheduled task are usually absent. "
    "Only the most recent run time is kept; counts can be reset or incomplete, "
    "and focus time is approximate."
)


def _resolve(name: str) -> str:
    for guid, folder in KNOWN_FOLDERS.items():
        if name.upper().startswith(guid):
            return folder + name[len(guid):]
    return name


def _decode_data(data: bytes) -> dict:
    if len(data) >= 68:
        session, count, focus_count, focus_ms = struct.unpack_from("<IIII", data, 0)
        last_run = to_datetime(data[60:68])
        return {"format": "win7+", "session_id": session, "run_count": count,
                "focus_count": focus_count, "focus_time_ms": focus_ms, "last_run": last_run}
    if len(data) >= 16:
        session, count = struct.unpack_from("<II", data, 0)
        return {"format": "xp", "session_id": session, "run_count": max(count - 5, 0),
                "focus_count": None, "focus_time_ms": None, "last_run": to_datetime(data[8:16])}
    return {}


def parse(hive: Hive, ctx: schema.RecordContext) -> list[dict]:
    if hive.hive_type != NTUSER:
        return []
    root = hive.key(USERASSIST_PATH)
    if root is None:
        return []
    user, user_source = ntuser_owner(hive)
    records = []
    for guid_key in root.subkeys():
        count_key = guid_key.subkey("Count")
        if count_key is None:
            continue
        for value_name, data in count_key.values().items():
            decoded_name = codecs.decode(value_name, "rot_13")
            if decoded_name.upper().startswith("UEME_CTL"):
                continue  # session bookkeeping, not a program
            if not isinstance(data, (bytes, bytearray)):
                continue
            decoded = _decode_data(bytes(data))
            warnings = [] if decoded else [f"Unrecognised UserAssist data length {len(data)}."]
            last_run = decoded.pop("last_run", None)
            record_data = {
                "program": decoded_name,
                "program_resolved": _resolve(decoded_name),
                "userassist_guid": guid_key.name,
                "userassist_category": GUID_PURPOSE.get(guid_key.name.upper(), "unknown"),
                "last_run_utc": last_run,
                "user_identifier_source": user_source,
                **decoded,
            }
            records.append(ctx.make_record(
                artifact_type=schema.USERASSIST_ENTRY,
                key=count_key,
                value_name=value_name,
                data=record_data,
                event_timestamp=last_run,
                timestamp_type=TS_LAST_RUN,
                limitation=LIMITATION,
                user_identifier=user,
                warnings=warnings,
            ))
    return records
