"""Invalid, missing, corrupt and unsupported input."""

import os
import struct

import pytest

from registry_parser import (CorruptHiveError, HiveNotFoundError, InvalidHiveError,
                             RegistryParser, UnsupportedHiveError)
from registry_parser.hive import NTUSER, SOFTWARE, SYSTEM, UNKNOWN, open_hive
from registry_parser.tests import fixtures
from registry_parser.tests.hive_builder import Key, build_hive, sz

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))


def _parse(path, source_file="SYSTEM"):
    return RegistryParser().parse(case_id="c", file_id="f", source_file=source_file, working_copy_path=str(path))


def test_missing_file_raises_not_found(tmp_path):
    with pytest.raises(HiveNotFoundError):
        _parse(tmp_path / "does-not-exist")


def test_directory_raises_not_found(tmp_path):
    with pytest.raises(HiveNotFoundError):
        _parse(tmp_path)


def test_empty_path_raises_not_found():
    with pytest.raises(HiveNotFoundError):
        _parse("")


def test_empty_file_is_invalid(tmp_path):
    path = tmp_path / "empty"
    path.write_bytes(b"")
    with pytest.raises(InvalidHiveError):
        _parse(path)


def test_non_registry_file_is_invalid(tmp_path):
    path = tmp_path / "notes.txt"
    path.write_bytes(b"This is a text file, not a hive." * 200)
    with pytest.raises(InvalidHiveError):
        _parse(path)


def test_reg_export_text_is_invalid():
    path = os.path.join(REPO_ROOT, "demo", "synthetic_registry_export.reg")
    with pytest.raises(InvalidHiveError):
        _parse(path)


def test_header_only_demo_fixture_is_corrupt():
    # The repository's demo file starts with 'regf' but contains no hive data.
    path = os.path.join(REPO_ROOT, "demo", "synthetic_registry_header_only.dat")
    with pytest.raises(CorruptHiveError):
        _parse(path)


def test_truncated_hive_is_corrupt(tmp_path):
    path = tmp_path / "SYSTEM"
    path.write_bytes(fixtures.system_hive()[:4100])
    with pytest.raises(CorruptHiveError):
        _parse(path)


def test_missing_hbin_is_corrupt(tmp_path):
    data = bytearray(fixtures.system_hive())
    data[4096:4100] = b"XXXX"
    path = tmp_path / "SYSTEM"
    path.write_bytes(bytes(data))
    with pytest.raises(CorruptHiveError):
        _parse(path)


def test_garbage_root_cell_is_corrupt(tmp_path):
    data = bytearray(fixtures.system_hive())
    data[4096 + 32:4096 + 32 + 200] = b"\xff" * 200
    path = tmp_path / "SYSTEM"
    path.write_bytes(bytes(data))
    with pytest.raises(CorruptHiveError):
        _parse(path)


def test_unknown_hive_type_is_unsupported(tmp_path):
    root = Key("ROOT")
    root.add("SomethingElse", [sz("x", "y")])
    path = tmp_path / "mystery.hive"
    path.write_bytes(build_hive(root, "mystery"))
    with pytest.raises(UnsupportedHiveError):
        _parse(path, source_file="mystery.hive")


@pytest.mark.parametrize("name,expected", [("SYSTEM", SYSTEM), ("SOFTWARE", SOFTWARE), ("NTUSER.DAT", NTUSER)])
def test_hive_type_detected_from_structure_not_name(tmp_path, name, expected):
    # Saved under a misleading name: detection must use the key structure.
    path = tmp_path / "evidence_upload.bin"
    path.write_bytes(fixtures.ALL[name]())
    assert open_hive(str(path), source_file="evidence_upload.bin").hive_type == expected


def test_unknown_structure_detected_as_unknown(tmp_path):
    path = tmp_path / "x"
    path.write_bytes(build_hive(Key("ROOT", subkeys=[Key("Foo")])))
    assert open_hive(str(path)).hive_type == UNKNOWN


def test_dirty_hive_is_parsed_with_warning(tmp_path):
    root_bytes = bytearray(fixtures.system_hive())
    struct.pack_into("<I", root_bytes, 8, 99)  # secondary sequence != primary
    path = tmp_path / "SYSTEM"
    path.write_bytes(bytes(root_bytes))
    records = _parse(path)
    assert records
    assert all(r["validation_status"] == "PARSED_WITH_WARNINGS" for r in records)
    assert any("dirty" in w for w in records[0]["extracted_data"]["parser_warnings"])


def test_checksum_mismatch_is_a_warning_not_a_failure(tmp_path):
    data = bytearray(fixtures.system_hive())
    struct.pack_into("<I", data, 508, 0x12345678)
    path = tmp_path / "SYSTEM"
    path.write_bytes(bytes(data))
    records = _parse(path)
    assert records
    assert any("checksum" in w for w in records[0]["extracted_data"]["parser_warnings"])


def test_parser_does_not_modify_working_copy(hive_files):
    path = hive_files["SYSTEM"]
    before = open(path, "rb").read()
    _parse(path)
    assert open(path, "rb").read() == before
