import json

from registry_parser.__main__ import main


def test_cli_writes_records(hive_files, tmp_path):
    out = tmp_path / "out.json"
    assert main([hive_files["SYSTEM"], "--case-id", "c1", "--out", str(out), "--report"]) == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["report"]["hive_type"] == "SYSTEM"
    assert payload["records"] and payload["records"][0]["case_id"] == "c1"


def test_cli_reports_invalid_file(tmp_path, capsys):
    bad = tmp_path / "bad"
    bad.write_bytes(b"nope")
    assert main([str(bad)]) == 2
    assert "InvalidHiveError" in capsys.readouterr().err
