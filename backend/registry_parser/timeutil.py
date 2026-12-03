"""Timestamp conversion helpers.

All returned datetimes are timezone-aware UTC. Windows FILETIME values are
stored in UTC by the operating system, so no local-time conversion is done.
A zero or out-of-range value returns ``None``: the parser never invents a time.
"""

from datetime import datetime, timedelta, timezone

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
# Ignore anything before 1990 or after 2100: such values are unset or garbage.
_MIN_PLAUSIBLE = datetime(1990, 1, 1, tzinfo=timezone.utc)
_MAX_PLAUSIBLE = datetime(2100, 1, 1, tzinfo=timezone.utc)


def filetime_to_datetime(value: int | None) -> datetime | None:
    """Convert a 64-bit Windows FILETIME (100 ns ticks since 1601-01-01 UTC)."""
    if not value:
        return None
    try:
        result = _FILETIME_EPOCH + timedelta(microseconds=value / 10)
    except (OverflowError, ValueError):
        return None
    if not (_MIN_PLAUSIBLE <= result < _MAX_PLAUSIBLE):
        return None
    return result


def unix_to_datetime(value: int | None) -> datetime | None:
    """Convert a 32-bit Unix epoch value (seconds, UTC)."""
    if not value:
        return None
    try:
        result = datetime.fromtimestamp(int(value), tz=timezone.utc)
    except (OverflowError, ValueError, OSError):
        return None
    if not (_MIN_PLAUSIBLE <= result < _MAX_PLAUSIBLE):
        return None
    return result


def isoformat(value: datetime | None) -> str | None:
    """ISO-8601 string with explicit UTC offset, or None."""
    return value.isoformat() if value else None
