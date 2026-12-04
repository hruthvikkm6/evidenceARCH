"""Validation script: compares parser output with a list of known actions."""

import json
import os
import subprocess
import sys

import pytest

from registry_parser import validate_vm
from registry_parser.tests import fixtures as fx

MODULE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE_EXPECTED = os.path.join(MODULE_DIR, "sample_data", "expected_synthetic.json")


@pytest.fixture
def hive_dir(tmp_path):
    folder = tmp_path / "hives"
    folder.mkdir()
    for name, build in fx.ALL.items():
        (folder / name).write_bytes(build())
    (folder / "SYSTEM.LOG1").write_bytes(b"DIRT" + b"\0" * 100)  # ignored: not a hive
    return str(folder)


def _write(tmp_path, expectations):
    path = tmp_path / "expected.json"
    path.write_text(json.dumps({"expectations": expectations}), encoding="utf-8")
    return str(path)


def test_sample_expectations_all_pass(hive_dir):
    _, expectations = validate_vm.load_expectations(SAMPLE_EXPECTED)
    records, hives = validate_vm.parse_folder(hive_dir)
    assert [h["file"] for h in hives] == ["NTUSER.DAT", "SOFTWARE", "SYSTEM"]
    outcomes = validate_vm.evaluate(expectations, records)
    assert {o.expectation["id"]: o.result for o in outcomes} == {
        "SYN-USB-1": "MATCH", "SYN-USB-2": "MATCH", "SYN-EXEC-1": "MATCH", "SYN-EXEC-2": "MATCH",
        "SYN-EXEC-3": "ABSENT_AS_EXPECTED", "SYN-PERSIST-1": "MATCH", "SYN-DOC-1": "MATCH", "SYN-SYS-1": "MATCH"}


def test_each_failure_kind_is_reported(hive_dir):
    expectations = [
        {"id": "late", "artifact_type": "BAM_ENTRY", "match": {"extracted_data.program_path__contains": "notepad"},
         "expected_time": "2026-03-06T12:00:00Z", "time_tolerance_seconds": 60},
        {"id": "nots", "artifact_type": "AUTORUN_ENTRY", "match": {"extracted_data.entry_name": "updater"},
         "expected_time": "2026-03-06T09:31:00Z"},
        {"id": "gone", "artifact_type": "USB_STORAGE_DEVICE", "match": {"device_identifier": "NOPE"}},
        {"id": "unexp", "artifact_type": "USERASSIST_ENTRY", "match": {"extracted_data.program__contains": "setup"},
         "expect_absent": True},
    ]
    records, _ = validate_vm.parse_folder(hive_dir)
    results = {o.expectation["id"]: o for o in validate_vm.evaluate(expectations, records)}
    assert results["late"].result == "TIME_MISMATCH"
    assert results["late"].delta_seconds == pytest.approx(-(2 * 3600 + 40 * 60))
    assert results["nots"].result == "NO_TIMESTAMP"  # Run entries have no per-entry time
    assert results["gone"].result == "MISSING"
    assert results["unexp"].result == "UNEXPECTED"


def test_markdown_and_csv_reports(hive_dir, tmp_path):
    out_md, out_csv = tmp_path / "r.md", tmp_path / "r.csv"
    assert validate_vm.main(["--hives", hive_dir, "--expected", SAMPLE_EXPECTED, "--out", str(out_md)]) == 0
    md = out_md.read_text(encoding="utf-8")
    assert "8 of 8 expectations passed" in md
    assert "| USB_STORAGE_DEVICE | 2 | 2 | 2 |" in md
    assert validate_vm.main(["--hives", hive_dir, "--expected", SAMPLE_EXPECTED, "--out", str(out_csv),
                             "--format", "csv"]) == 0
    assert out_csv.read_text(encoding="utf-8").startswith("id,scenario,artifact_type")


def test_failing_run_exits_1(hive_dir, tmp_path):
    expected = _write(tmp_path, [{"id": "x", "artifact_type": "BAM_ENTRY", "match": {"user_identifier": "S-1-0"}}])
    assert validate_vm.main(["--hives", hive_dir, "--expected", expected, "--out", str(tmp_path / "o.md")]) == 1


@pytest.mark.parametrize("payload,message", [
    ({"expectations": []}, "non-empty"),
    ({"expectations": [{"id": "a", "artifact_type": "X"}]}, "missing 'match'"),
    ({"expectations": [{"id": "a", "artifact_type": "X", "match": {"a": 1}},
                       {"id": "a", "artifact_type": "X", "match": {"a": 1}}]}, "Duplicate"),
    ({"expectations": [{"id": "a", "artifact_type": "X", "match": {"a": 1}, "expected_time": "yesterday"}]}, "Bad timestamp"),
])
def test_bad_expectations_rejected(tmp_path, payload, message):
    path = tmp_path / "e.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        validate_vm.load_expectations(str(path))


def test_folder_errors(tmp_path):
    with pytest.raises(FileNotFoundError):
        validate_vm.parse_folder(str(tmp_path / "missing"))
    (tmp_path / "notes.txt").write_text("hello")
    with pytest.raises(FileNotFoundError, match="No Registry hive"):
        validate_vm.parse_folder(str(tmp_path))


def test_corrupt_hive_in_folder_is_reported_not_fatal(hive_dir):
    with open(os.path.join(hive_dir, "BROKEN.hive"), "wb") as fh:
        fh.write(b"regf" + b"\0" * 50)
    records, hives = validate_vm.parse_folder(hive_dir)
    broken = [h for h in hives if h["file"] == "BROKEN.hive"][0]
    assert broken["status"].startswith("CorruptHiveError")
    assert records


def test_template_is_valid_shape(tmp_path):
    path = tmp_path / "t.json"
    assert validate_vm.main(["--template", str(path)]) == 0
    data = json.loads(path.read_text(encoding="utf-8"))
    assert len(data["expectations"]) >= 6


def test_runs_in_isolated_mode(hive_dir, tmp_path):
    # python -I ignores the current directory and PYTHON* variables.
    script = os.path.join(MODULE_DIR, "validate_vm.py")
    out = tmp_path / "iso.md"
    proc = subprocess.run([sys.executable, "-I", script, "--hives", hive_dir, "--expected", SAMPLE_EXPECTED,
                           "--out", str(out)], cwd=str(tmp_path), capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    assert "8 of 8 expectations passed" in out.read_text(encoding="utf-8")
