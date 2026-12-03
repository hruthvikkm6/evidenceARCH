"""Backend adapter: ``RegistryParser`` implements ``RegistryParserAdapter``.

Contract (backend/app/integrations/adapters.py)::

    parse(*, case_id, file_id, source_file, working_copy_path) -> list[dict]

Each dict matches ``EvidenceRecordIn``. Typed errors from
:mod:`registry_parser.errors` are raised for missing, invalid, corrupt or
unsupported files. Damage inside an otherwise readable hive does not stop
parsing: affected records are marked ``PARSED_WITH_WARNINGS`` and the problem
is listed in ``extracted_data.parser_warnings`` and in ``last_report``.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from . import schema
from .artifacts import ALL_PARSERS
from .errors import UnsupportedHiveError
from .hive import NTUSER, SOFTWARE, SYSTEM, open_hive
from .timeutil import isoformat
from .version import PARSER_NAME, PARSER_VERSION

logger = logging.getLogger(__name__)

SUPPORTED_HIVE_TYPES = (SYSTEM, SOFTWARE, NTUSER)


@dataclass
class ParseReport:
    """Summary of one parse run, for logs and the validation write-up."""

    source_file: str
    hive_type: str | None = None
    header_last_written_utc: str | None = None
    embedded_file_name: str | None = None
    is_dirty: bool | None = None
    record_counts: dict[str, int] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    artifact_errors: dict[str, str] = field(default_factory=dict)
    parser_version: str = PARSER_VERSION

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


class RegistryParser:
    name = PARSER_NAME

    def __init__(self) -> None:
        self.last_report: ParseReport | None = None

    def parse(self, *, case_id: str, file_id: str, source_file: str, working_copy_path: str) -> list[dict[str, Any]]:
        records, report = self.parse_with_report(
            case_id=case_id, file_id=file_id, source_file=source_file, working_copy_path=working_copy_path)
        return records

    def parse_with_report(self, *, case_id: str, file_id: str, source_file: str,
                          working_copy_path: str) -> tuple[list[dict[str, Any]], ParseReport]:
        report = ParseReport(source_file=source_file)
        self.last_report = report

        hive = open_hive(working_copy_path, source_file=source_file)
        report.hive_type = hive.hive_type
        report.header_last_written_utc = isoformat(hive.header.last_written)
        report.embedded_file_name = hive.header.embedded_file_name
        report.is_dirty = hive.header.is_dirty

        if hive.hive_type not in SUPPORTED_HIVE_TYPES:
            raise UnsupportedHiveError(
                f"Hive type '{hive.hive_type}' is not supported in Phase 1. "
                f"Supported: {', '.join(SUPPORTED_HIVE_TYPES)}.")

        # Hive-level warnings found while opening apply to every record.
        ctx = schema.RecordContext(case_id=case_id, file_id=file_id, source_file=source_file,
                                   hive_type=hive.hive_type, hive_warnings=list(hive.warnings))
        records: list[dict[str, Any]] = []
        for name, module in ALL_PARSERS.items():
            try:
                produced = module.parse(hive, ctx)
            except Exception as exc:  # one broken artifact must not lose the others
                logger.exception("Artifact parser %s failed on %s", name, source_file)
                report.artifact_errors[name] = f"{type(exc).__name__}: {exc}"
                continue
            records.extend(produced)
            for record in produced:
                report.record_counts[record["artifact_type"]] = report.record_counts.get(record["artifact_type"], 0) + 1

        report.warnings = list(hive.warnings)
        # Warnings raised while reading keys belong to the records from that hive.
        late = [w for w in hive.warnings if w not in ctx.hive_warnings]
        if late:
            for record in records:
                record["extracted_data"].setdefault("parser_warnings", [])
                for w in late:
                    if w not in record["extracted_data"]["parser_warnings"]:
                        record["extracted_data"]["parser_warnings"].append(w)
                record["validation_status"] = schema.PARSED_WITH_WARNINGS
        logger.info("Parsed %s (%s): %d records", source_file, hive.hive_type, len(records))
        return records, report
