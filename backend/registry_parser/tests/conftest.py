import os
import sys

import pytest

pytest.importorskip("regipy")

# Make ``registry_parser`` importable when pytest runs from the repo root.
BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from registry_parser import RegistryParser  # noqa: E402
from registry_parser.tests import fixtures  # noqa: E402

CASE_ID = "case-0001"
FILE_ID = "file-0001"


@pytest.fixture
def hive_files(tmp_path):
    paths = {}
    for name, build in fixtures.ALL.items():
        path = tmp_path / name
        path.write_bytes(build())
        paths[name] = str(path)
    return paths


def run_parser(path, source_file):
    parser = RegistryParser()
    records = parser.parse(case_id=CASE_ID, file_id=FILE_ID, source_file=source_file, working_copy_path=path)
    return records, parser.last_report


@pytest.fixture
def parsed(hive_files):
    return {name: run_parser(path, name) for name, path in hive_files.items()}
