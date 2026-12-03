"""EvidenceARCH Member 2: Windows Registry parser and forensic validation.

Usage from the backend::

    from registry_parser import RegistryParser
    parser = RegistryParser()
    records = parser.parse(case_id=..., file_id=..., source_file="SYSTEM",
                           working_copy_path="/path/to/working/copy")
"""

from .errors import (CorruptHiveError, HiveNotFoundError, InvalidHiveError,
                     RegistryParserError, UnsupportedHiveError)
from .parser import ParseReport, RegistryParser
from .version import PARSER_NAME, PARSER_VERSION

__all__ = [
    "RegistryParser", "ParseReport", "PARSER_NAME", "PARSER_VERSION",
    "RegistryParserError", "HiveNotFoundError", "InvalidHiveError",
    "CorruptHiveError", "UnsupportedHiveError",
]
