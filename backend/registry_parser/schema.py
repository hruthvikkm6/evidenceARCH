"""Conversion of parsed artifacts to the EvidenceARCH common evidence schema.

Every record produced by this module has exactly the fields accepted by the
backend's ``EvidenceRecordIn`` model (``extra="forbid"``)::

    evidence_id, case_id, artifact_type, source_file, source_path,
    extracted_data, event_timestamp, timestamp_type, user_identifier,
    device_identifier, file_hash, parser_version, validation_status,
    source_evidence_id

Provenance that has no top-level field (hive type, live Registry path, key
last-write time, value name, forensic limitation) is stored in
``extracted_data`` under fixed keys so every record can be traced back.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from .timeutil import isoformat
from .version import PARSER_VERSION

# Artifact type constants (shared vocabulary for Members 3 and 4).
USB_STORAGE_DEVICE = "USB_STORAGE_DEVICE"        # SYSTEM ...\Enum\USBSTOR
USB_DEVICE = "USB_DEVICE"                        # SYSTEM ...\Enum\USB
USERASSIST_ENTRY = "USERASSIST_ENTRY"            # NTUSER UserAssist
BAM_ENTRY = "BAM_ENTRY"                          # SYSTEM Services\bam
DAM_ENTRY = "DAM_ENTRY"                          # SYSTEM Services\dam
AUTORUN_ENTRY = "AUTORUN_ENTRY"                  # Run / RunOnce (SOFTWARE or NTUSER)
RECENT_DOC = "RECENT_DOC"                        # NTUSER RecentDocs
SYSTEM_INFO = "SYSTEM_INFO"                      # computer name, OS install, time zone
USER_PROFILE = "USER_PROFILE"                    # SOFTWARE ProfileList

ALL_ARTIFACT_TYPES = (
    USB_STORAGE_DEVICE, USB_DEVICE, USERASSIST_ENTRY, BAM_ENTRY, DAM_ENTRY,
    AUTORUN_ENTRY, RECENT_DOC, SYSTEM_INFO, USER_PROFILE,
)

# validation_status values.
# "VALIDATED" is deliberately NOT emitted here: it is reserved for records
# confirmed against a controlled test scenario (Section 2D of the allocation).
PARSED = "PARSED"                                # extracted cleanly
PARSED_WITH_WARNINGS = "PARSED_WITH_WARNINGS"    # extracted, but see extracted_data.parser_warnings

# Standard timestamp_type strings. All times are UTC.
TS_KEY_LAST_WRITE = "REGISTRY_KEY_LAST_WRITE_UTC"


def _jsonable(value: Any) -> Any:
    """Make extracted values JSON-safe (bytes → hex, datetime → ISO-8601)."""
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, datetime):
        return isoformat(value)
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    return value


class RecordContext:
    """Per-hive values shared by every record created from that hive."""

    def __init__(self, *, case_id: str, file_id: str, source_file: str, hive_type: str, hive_warnings: list[str]):
        self.case_id = case_id
        self.file_id = file_id
        self.source_file = source_file
        self.hive_type = hive_type
        self.hive_warnings = hive_warnings

    def make_record(
        self,
        *,
        artifact_type: str,
        key: Any,
        data: dict[str, Any],
        event_timestamp: datetime | None,
        timestamp_type: str | None,
        limitation: str,
        value_name: str | None = None,
        user_identifier: str | None = None,
        device_identifier: str | None = None,
        file_hash: str | None = None,
        warnings: list[str] | None = None,
    ) -> dict[str, Any]:
        """Build one common-schema record.

        ``key`` is the :class:`~registry_parser.hive.KeyView` the artifact came
        from. ``limitation`` states what the artifact does NOT prove.
        """
        all_warnings = list(self.hive_warnings) + list(warnings or [])
        source_path = key.path if value_name is None else f"{key.path}\\{value_name}"
        extracted = {
            **_jsonable(data),
            "hive_type": self.hive_type,
            "registry_key": key.path,
            "registry_live_path": key.live_path,
            "registry_value": value_name,
            "key_last_write_utc": isoformat(key.last_write),
            "forensic_limitation": limitation,
        }
        if all_warnings:
            extracted["parser_warnings"] = all_warnings
        if event_timestamp is None:
            timestamp_type = None
        return {
            "evidence_id": str(uuid.uuid4()),
            "case_id": self.case_id,
            "artifact_type": artifact_type,
            "source_file": self.source_file,
            "source_path": source_path,
            "extracted_data": extracted,
            "event_timestamp": isoformat(event_timestamp),
            "timestamp_type": timestamp_type,
            "user_identifier": user_identifier,
            "device_identifier": device_identifier,
            "file_hash": file_hash,
            "parser_version": PARSER_VERSION,
            "validation_status": PARSED_WITH_WARNINGS if all_warnings else PARSED,
            "source_evidence_id": self.file_id,
        }


