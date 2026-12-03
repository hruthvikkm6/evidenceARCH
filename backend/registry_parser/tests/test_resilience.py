"""Damage inside an otherwise readable hive must not lose the other artifacts."""

import struct

from registry_parser.tests import fixtures
from registry_parser.tests.conftest import run_parser

# Layout of an 'nk' record: "nk"(2) flags(2) last_write(8) access(4) parent(4)
# subkey_count(4) volatile_count(4) subkey_list_offset(4) ... name at +76.
NK_NAME_OFFSET = 76
NK_SUBKEY_LIST_FIELD = 28


def _corrupt_subkey_list(data: bytes, key_name: bytes) -> bytes:
    buf = bytearray(data)
    pos = buf.find(key_name)
    while pos != -1 and buf[pos - NK_NAME_OFFSET:pos - NK_NAME_OFFSET + 2] != b"nk":
        pos = buf.find(key_name, pos + 1)
    assert pos != -1, key_name
    struct.pack_into("<I", buf, pos - NK_NAME_OFFSET + NK_SUBKEY_LIST_FIELD, 0x0FFFFFF0)
    return bytes(buf)


def test_corrupt_usbstor_key_keeps_other_system_artifacts(tmp_path):
    path = tmp_path / "SYSTEM"
    path.write_bytes(_corrupt_subkey_list(fixtures.system_hive(), b"USBSTOR"))
    records, report = run_parser(str(path), "SYSTEM")
    types = {r["artifact_type"] for r in records}
    assert "USB_STORAGE_DEVICE" not in types
    assert {"SYSTEM_INFO", "BAM_ENTRY", "USB_DEVICE"} <= types
    assert any("USBSTOR" in w for w in report.warnings)
    assert all(r["validation_status"] == "PARSED_WITH_WARNINGS" for r in records)


def test_artifact_parser_exception_is_isolated(tmp_path, monkeypatch, hive_files):
    from registry_parser.artifacts import usb

    def boom(hive, ctx):
        raise RuntimeError("simulated failure")

    monkeypatch.setattr(usb, "parse", boom)
    records, report = run_parser(hive_files["SYSTEM"], "SYSTEM")
    assert "usb" in report.artifact_errors
    assert any(r["artifact_type"] == "BAM_ENTRY" for r in records)
