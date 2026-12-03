"""Typed errors raised by the Registry parser.

The backend adapter boundary catches these. Each error says *why* a file was
rejected so the investigator can tell a missing file from a corrupt or
unsupported one.
"""


class RegistryParserError(Exception):
    """Base class for every error raised by this module."""


class HiveNotFoundError(RegistryParserError):
    """The working-copy path does not exist or is not a regular file."""


class InvalidHiveError(RegistryParserError):
    """The file is not a Windows Registry hive (bad signature, too small, empty)."""


class CorruptHiveError(RegistryParserError):
    """The file has a ``regf`` header but its structure cannot be read."""


class UnsupportedHiveError(RegistryParserError):
    """The file is a valid hive, but not a type this parser extracts artifacts from."""
