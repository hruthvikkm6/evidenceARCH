"""BAM / DAM (SYSTEM): last execution time per user SID.

Paths (current control set):

* Windows 10 1809+: ``Services\\bam\\State\\UserSettings\\<SID>``
* Windows 10 1709-1803: ``Services\\bam\\UserSettings\\<SID>``
* Same layout under ``Services\\dam`` (Desktop Activity Moderator).

Each value name is a program path (``\\Device\\HarddiskVolumeN\\...``) or a
packaged-app ID; the first 8 bytes of its data are a FILETIME.
"""

from __future__ import annotations

from .. import schema
from ..hive import SYSTEM, Hive
from .common import to_datetime

TS_LAST_EXECUTION = "BAM_LAST_EXECUTION_UTC"
SKIP_VALUES = {"version", "sequencenumber"}

LIMITATION = (
    "Shows the last time this program ran under this user SID, as recorded by "
    "the Background or Desktop Activity Moderator (BAM/DAM, Windows 10 1709 and later). Only the most "
    "recent execution is kept, entries older than about a week can be purged at "
    "boot, and the path uses an internal volume name (\\Device\\HarddiskVolumeN), "
    "not a drive letter. It does not show how often or for how long the program ran."
)


def parse(hive: Hive, ctx: schema.RecordContext) -> list[dict]:
    if hive.hive_type != SYSTEM:
        return []
    ccs = hive.current_control_set()
    if not ccs:
        return []
    records = []
    for service, artifact_type in (("bam", schema.BAM_ENTRY), ("dam", schema.DAM_ENTRY)):
        for layout in ("State\\UserSettings", "UserSettings"):
            settings = hive.key(f"{ccs}\\Services\\{service}\\{layout}")
            if settings is None:
                continue
            for sid_key in settings.subkeys():
                for value_name, data in sid_key.values().items():
                    if value_name.lower() in SKIP_VALUES:
                        continue
                    if not isinstance(data, (bytes, bytearray)) or len(data) < 8:
                        continue
                    last_run = to_datetime(bytes(data[:8]))
                    records.append(ctx.make_record(
                        artifact_type=artifact_type,
                        key=sid_key,
                        value_name=value_name,
                        data={
                            "program_path": value_name,
                            "user_sid": sid_key.name,
                            "moderator": service.upper(),
                            "last_execution_utc": last_run,
                        },
                        event_timestamp=last_run,
                        timestamp_type=TS_LAST_EXECUTION if service == "bam" else "DAM_LAST_EXECUTION_UTC",
                        limitation=LIMITATION,
                        user_identifier=sid_key.name,
                    ))
    return records
