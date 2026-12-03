from pathlib import Path
import pytest

from registry_parser.tests.fixtures import system_hive
from registry_parser.tests.hive_builder import Key, build_hive
from app.schemas.contracts import EvidenceRecordIn


def test_extensionless_system_hive_parses_and_preserves_provenance(client):
    case_id = client.post("/api/v1/cases", json={"name": "SYSTEM integration"}).json()["case_id"]
    hive = system_hive()
    upload = client.post(
        f"/api/v1/cases/{case_id}/evidence/upload",
        files={"file": ("SYSTEM", hive, "application/octet-stream")},
    )
    assert upload.status_code == 201, upload.text
    evidence_id = upload.json()["evidence_id"]
    assert upload.json()["category"] == "REGISTRY_HIVE"
    assert Path(upload.json()["working_copy_path"]).read_bytes() == hive

    parsed = client.post(f"/api/v1/cases/{case_id}/parse", params={"evidence_id": evidence_id})
    assert parsed.status_code == 200, parsed.text
    assert parsed.json()["is_demo"] is False
    assert parsed.json()["adapter"] == "member2-registry-parser"
    assert parsed.json()["records"]
    for record in parsed.json()["records"]:
        validated = EvidenceRecordIn(**record)
        assert validated.source_evidence_id == evidence_id
        assert validated.case_id == case_id

    stored = client.get(f"/api/v1/evidence/{evidence_id}").json()
    assert stored["records"]
    assert all(row["file_id"] == evidence_id for row in stored["records"])
    assert stored["records"][0]["artifact_type"] == "SYSTEM_INFO"


def test_invalid_registry_hive_returns_422(client):
    case_id = client.post("/api/v1/cases", json={"name": "Invalid hive"}).json()["case_id"]
    upload = client.post(
        f"/api/v1/cases/{case_id}/evidence/upload",
        files={"file": ("bad.dat", b"regf" + b"\0" * 20, "application/octet-stream")},
    )
    assert upload.status_code == 201
    response = client.post(
        f"/api/v1/cases/{case_id}/parse", params={"evidence_id": upload.json()["evidence_id"]}
    )
    assert response.status_code == 422


def test_reg_export_upload_is_preserved_but_parse_is_explicitly_unsupported(client):
    case_id = client.post("/api/v1/cases", json={"name": "REG export"}).json()["case_id"]
    export = b"Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\Example]\r\n"
    upload = client.post(
        f"/api/v1/cases/{case_id}/evidence/upload",
        files={"file": ("export.reg", export, "text/plain")},
    )
    assert upload.status_code == 201, upload.text
    assert upload.json()["category"] == "REGISTRY_EXPORT"
    assert upload.json()["processing_status"] == "STORED_UNPARSED_REGISTRY_EXPORT"
    assert Path(upload.json()["file_path"]).read_bytes() == export

    response = client.post(
        f"/api/v1/cases/{case_id}/parse", params={"evidence_id": upload.json()["evidence_id"]}
    )
    assert response.status_code == 415
    assert ".reg exports are preserved" in response.json()["detail"]


@pytest.mark.parametrize("hive_name", ["SAM", "SECURITY"])
def test_phase_one_unsupported_extensionless_hives_upload_but_parse_returns_422(client, hive_name):
    case_id = client.post("/api/v1/cases", json={"name": f"{hive_name} hive"}).json()["case_id"]
    hive = build_hive(Key("ROOT"), embedded_name=hive_name)
    upload = client.post(
        f"/api/v1/cases/{case_id}/evidence/upload",
        files={"file": (hive_name, hive, "application/octet-stream")},
    )
    assert upload.status_code == 201, upload.text
    assert upload.json()["category"] == "REGISTRY_HIVE"

    response = client.post(
        f"/api/v1/cases/{case_id}/parse", params={"evidence_id": upload.json()["evidence_id"]}
    )
    assert response.status_code == 422
    assert "supports SYSTEM, SOFTWARE, and NTUSER" in response.json()["detail"]


def test_extensionless_unknown_file_is_rejected(client):
    case_id = client.post("/api/v1/cases", json={"name": "Unknown extensionless"}).json()["case_id"]
    response = client.post(
        f"/api/v1/cases/{case_id}/evidence/upload",
        files={"file": ("payload", b"regf" + b"\0" * 5000, "application/octet-stream")},
    )
    assert response.status_code == 415


def test_extensionless_named_non_hive_is_rejected(client):
    case_id = client.post("/api/v1/cases", json={"name": "Bad extensionless"}).json()["case_id"]
    response = client.post(
        f"/api/v1/cases/{case_id}/evidence/upload",
        files={"file": ("SYSTEM", b"not a hive", "application/octet-stream")},
    )
    assert response.status_code == 415
