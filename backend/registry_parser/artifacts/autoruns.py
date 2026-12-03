"""Run / RunOnce persistence entries (SOFTWARE and NTUSER.DAT).

One record per value. ``StartupApproved`` state (enabled/disabled in Task
Manager) is added when present.

No ``event_timestamp`` is set: the only time available is the Run key's
last-write time, which changes when *any* value in the key changes, so it
cannot date an individual entry. It is kept in ``extracted_data``.
"""

from __future__ import annotations

from .. import schema
from ..hive import NTUSER, SOFTWARE, Hive
from .common import as_text, extract_executable, ntuser_owner

CV = "Microsoft\\Windows\\CurrentVersion"
LOCATIONS = {
    SOFTWARE: [
        (f"{CV}\\Run", "Run", "all_users"),
        (f"{CV}\\RunOnce", "RunOnce", "all_users"),
        (f"Wow6432Node\\{CV}\\Run", "Run", "all_users_32bit"),
        (f"Wow6432Node\\{CV}\\RunOnce", "RunOnce", "all_users_32bit"),
        (f"{CV}\\Policies\\Explorer\\Run", "PolicyRun", "all_users"),
    ],
    NTUSER: [
        (f"Software\\{CV}\\Run", "Run", "this_user"),
        (f"Software\\{CV}\\RunOnce", "RunOnce", "this_user"),
        (f"Software\\{CV}\\Policies\\Explorer\\Run", "PolicyRun", "this_user"),
    ],
}
STARTUP_APPROVED = {
    SOFTWARE: [f"{CV}\\Explorer\\StartupApproved\\Run", f"{CV}\\Explorer\\StartupApproved\\Run32"],
    NTUSER: [f"Software\\{CV}\\Explorer\\StartupApproved\\Run"],
}

LIMITATION = (
    "Shows a program configured to start automatically at logon (Run) or once at "
    "the next logon (RunOnce) at the time the hive was captured. It does not prove "
    "the program ever ran or that the executable still exists. The key last-write "
    "time reflects the latest change to any value in the key, not to this entry."
)


def _approved_states(hive: Hive, hive_type: str) -> dict[str, str]:
    states: dict[str, str] = {}
    for path in STARTUP_APPROVED.get(hive_type, []):
        key = hive.key(path)
        for name, data in (key.values().items() if key else []):
            if isinstance(data, (bytes, bytearray)) and data:
                # Even first byte = enabled (0x02, 0x06); odd = disabled (0x03, 0x07).
                states[name.lower()] = "enabled" if data[0] % 2 == 0 else "disabled"
    return states


def parse(hive: Hive, ctx: schema.RecordContext) -> list[dict]:
    if hive.hive_type not in LOCATIONS:
        return []
    user, user_source = (ntuser_owner(hive) if hive.hive_type == NTUSER else (None, None))
    approved = _approved_states(hive, hive.hive_type)
    records = []
    for path, kind, scope in LOCATIONS[hive.hive_type]:
        key = hive.key(path)
        if key is None:
            continue
        for value_name, data in key.values().items():
            command = as_text(data)
            records.append(ctx.make_record(
                artifact_type=schema.AUTORUN_ENTRY,
                key=key,
                value_name=value_name,
                data={
                    "entry_name": value_name,
                    "command": command,
                    "executable_path": extract_executable(command),
                    "autorun_kind": kind,
                    "scope": scope,
                    "startup_approved_state": approved.get(value_name.lower(), "not_recorded"),
                    "user_identifier_source": user_source,
                },
                event_timestamp=None,
                timestamp_type=None,
                limitation=LIMITATION,
                user_identifier=user,
            ))
    return records
