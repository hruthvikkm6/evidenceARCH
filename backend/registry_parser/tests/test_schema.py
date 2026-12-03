"""Every record matches the common evidence schema and the backend's model."""

from datetime import datetime

import pytest

from registry_parser.tests.conftest import CASE_ID, FILE_ID

SCHEMA_FIELDS = {
    "evidence_id", "case_id", "artifact_type", "source_file", "source_path",
    "extracted_data", "event_timestamp", "timestamp_type", "user_identifier",
    "device_identifier", "file_hash", "parser_version", "validation_status",
    "source_evidence_id",
}
PROVENANCE_KEYS = {"hive_type", "registry_key", "registry_live_path", "registry_value",
                   "key_last_write_utc", "forensic_limitation"}


def _all(parsed):
    return [r for records, _ in parsed.values() for r in records]


def test_exact_schema_fields(parsed):
    for record in _all(parsed):
        assert set(record) == SCHEMA_FIELDS


def test_provenance_preserved(parsed):
    for name, (records, _) in parsed.items():
        for r in records:
            assert r["case_id"] == CASE_ID
            assert r["source_evidence_id"] == FILE_ID
            assert r["source_file"] == name
            assert PROVENANCE_KEYS <= set(r["extracted_data"])
            assert r["source_path"].startswith(r["extracted_data"]["registry_key"])
            assert r["extracted_data"]["forensic_limitation"]
            assert r["parser_version"].startswith("member2-registry/")
            assert r["validation_status"] in {"PARSED", "PARSED_WITH_WARNINGS"}


def test_evidence_ids_unique(parsed):
    ids = [r["evidence_id"] for r in _all(parsed)]
    assert len(ids) == len(set(ids))


def test_timestamps_are_utc_and_typed(parsed):
    for r in _all(parsed):
        if r["event_timestamp"] is None:
            assert r["timestamp_type"] is None
        else:
            assert r["timestamp_type"]
            assert datetime.fromisoformat(r["event_timestamp"]).utcoffset().total_seconds() == 0


def test_records_are_json_serialisable(parsed):
    import json
    json.dumps(_all(parsed))


def test_records_accepted_by_backend_model(parsed):
    contracts = pytest.importorskip("app.schemas.contracts", reason="backend dependencies not installed")
    for r in _all(parsed):
        # Same call the backend's /parse route makes.
        contracts.EvidenceRecordIn(**{**r, "case_id": CASE_ID, "source_evidence_id": r["source_evidence_id"]})
