"""
Centralized UTC datetime and timezone utilities for Intrusence.

Architecture:
  - Internal storage timezone: UTC (SQLite stores naive UTC strings; helpers normalize cleanly)
  - API & WebSocket wire format: ISO 8601 with explicit UTC suffix ('...Z')
  - Default human display timezone: Asia/Kolkata (IST, UTC+05:30)
  - Elapsed durations: always computed via monotonic clocks (never affected by display TZ)
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

UTC = timezone.utc
DEFAULT_DISPLAY_TIMEZONE = "Asia/Kolkata"
IST = ZoneInfo("Asia/Kolkata")
SERVER_STARTUP_UTC = datetime.now(UTC)

_TZ_ABBR_MAP = {
    "Asia/Kolkata": "IST",
    "Asia/Calcutta": "IST",
    "UTC": "UTC",
    "Etc/UTC": "UTC",
}

_RELATIVE_SECONDS = {
    "5m": 5 * 60,
    "15m": 15 * 60,
    "30m": 30 * 60,
    "1h": 3600,
    "6h": 6 * 3600,
    "12h": 12 * 3600,
    "24h": 24 * 3600,
    "7d": 7 * 86400,
    "30d": 30 * 86400,
}


def utc_now() -> datetime:
    """Return current timezone-aware UTC datetime."""
    return datetime.now(UTC)


def get_zone(tz_name: str | None = DEFAULT_DISPLAY_TIMEZONE) -> ZoneInfo | timezone:
    """Resolve an IANA timezone name (or UTC) into a tzinfo object."""
    if not tz_name or tz_name.strip().upper() in ("UTC", "ETC/UTC", "Z"):
        if not tz_name:
            return IST
        return UTC
    name = tz_name.strip()
    if name.lower() == "local":
        return datetime.now().astimezone().tzinfo or UTC
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError as exc:
        raise ValueError(f"Unsupported timezone: {name}") from exc


def tz_abbreviation(dt: datetime, tz_name: str | None = None) -> str:
    """Return a clean timezone abbreviation (IST, UTC, or tzname())."""
    if tz_name and tz_name in _TZ_ABBR_MAP:
        return _TZ_ABBR_MAP[tz_name]
    if dt.tzinfo is UTC:
        return "UTC"
    key = getattr(dt.tzinfo, "key", None)
    if key and key in _TZ_ABBR_MAP:
        return _TZ_ABBR_MAP[key]
    return dt.tzname() or "UTC"


def to_ist(value: datetime) -> datetime:
    """Convert a timezone-aware datetime to IST. Rejects naive datetimes."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Timestamp timezone is unknown")
    return value.astimezone(IST)


def to_timezone(value: datetime, tz_name: str = DEFAULT_DISPLAY_TIMEZONE) -> datetime:
    """Convert a timezone-aware datetime to the requested IANA timezone."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Timestamp timezone is unknown")
    return value.astimezone(get_zone(tz_name))


def ensure_utc(value: datetime | None, *, assume_utc_if_naive: bool = True) -> datetime | None:
    """Normalize a datetime object to timezone-aware UTC."""
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        if not assume_utc_if_naive:
            raise ValueError("Timestamp timezone is unknown")
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def from_unix_timestamp(ts: float | int) -> datetime:
    """Convert Unix epoch seconds into a timezone-aware UTC datetime."""
    if not isinstance(ts, (int, float)):
        raise ValueError("Unix timestamp must be numeric")
    return datetime.fromtimestamp(float(ts), tz=UTC)


def parse_iso_timestamp(value: str) -> datetime:
    """
    Parse an ISO 8601 timestamp string with explicit timezone offset or 'Z' into aware UTC.
    Rejects naive or malformed strings with ValueError.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Timestamp string is empty")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"Malformed ISO 8601 timestamp: {value!r}") from exc
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"Timestamp timezone is unknown: {value!r}")
    return dt.astimezone(UTC)


def validate_timestamp(value: Any) -> bool:
    """Return True if value can be safely interpreted as a timezone-aware timestamp."""
    if value is None:
        return False
    if isinstance(value, datetime):
        return value.tzinfo is not None and value.utcoffset() is not None
    if isinstance(value, (int, float)):
        try:
            datetime.fromtimestamp(float(value), tz=UTC)
            return True
        except (OSError, OverflowError, ValueError):
            return False
    if isinstance(value, str):
        try:
            parse_iso_timestamp(value)
            return True
        except ValueError:
            return False
    return False


def _coerce_utc(value: datetime | float | int | str | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return ensure_utc(value, assume_utc_if_naive=True)
    if isinstance(value, (int, float)):
        return from_unix_timestamp(value)
    if isinstance(value, str):
        return parse_iso_timestamp(value)
    raise ValueError(f"Unsupported timestamp type: {type(value).__name__}")


def serialize_utc(
    value: datetime | float | int | str | None,
    *,
    include_ms: bool = False,
) -> str | None:
    """
    Serialize a timestamp as canonical ISO 8601 UTC with explicit 'Z' suffix.
    Example (include_ms=False): '2026-12-24T06:08:18Z'
    Example (include_ms=True):  '2026-12-24T06:08:18.923Z'
    """
    if value is None:
        return None
    dt = _coerce_utc(value)
    if dt is None:
        return None
    if include_ms:
        ms = dt.microsecond // 1000
        return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def format_display(
    value: datetime | float | int | str | None,
    *,
    tz_name: str = DEFAULT_DISPLAY_TIMEZONE,
    include_ms: bool = False,
    use_24h: bool = False,
) -> str:
    """
    Format a timestamp for human-readable output (e.g. PDF reports).
    Default output: '24 Dec 2026, 11:38:18 AM IST'
    """
    if value is None:
        return "—"
    try:
        utc_dt = _coerce_utc(value)
        if utc_dt is None:
            return "—"
        local_dt = utc_dt.astimezone(get_zone(tz_name))
    except (ValueError, OSError, OverflowError):
        return "—"

    date_part = local_dt.strftime("%d %b %Y")
    if use_24h:
        time_part = local_dt.strftime("%H:%M:%S")
        if include_ms:
            time_part += f".{local_dt.microsecond // 1000:03d}"
        suffix = ""
    else:
        time_part = local_dt.strftime("%I:%M:%S")
        if include_ms:
            time_part += f".{local_dt.microsecond // 1000:03d}"
        suffix = " " + local_dt.strftime("%p")
    abbr = tz_abbreviation(local_dt, tz_name)
    return f"{date_part}, {time_part}{suffix} {abbr}"


def local_date_range_to_utc(
    start_date: str,
    end_date: str | None = None,
    tz_name: str = DEFAULT_DISPLAY_TIMEZONE,
) -> tuple[datetime, datetime]:
    """
    Convert local calendar dates (YYYY-MM-DD) into UTC query boundaries:
    [inclusive start 00:00:00 local, exclusive next-day 00:00:00 local).

    Example:
      start_date='2026-12-24', tz_name='Asia/Kolkata'
      -> (2026-12-23T18:30:00+00:00, 2026-12-24T18:30:00+00:00)
    """
    zone = get_zone(tz_name)
    sd = date.fromisoformat(start_date.strip())
    ed = date.fromisoformat(end_date.strip()) if end_date and end_date.strip() else sd
    if ed < sd:
        raise ValueError("end_date must not be earlier than start_date")

    start_local = datetime(sd.year, sd.month, sd.day, 0, 0, 0, tzinfo=zone)
    end_next = ed + timedelta(days=1)
    end_local = datetime(end_next.year, end_next.month, end_next.day, 0, 0, 0, tzinfo=zone)
    return start_local.astimezone(UTC), end_local.astimezone(UTC)


def preset_range_to_utc(
    preset: str | None,
    tz_name: str = DEFAULT_DISPLAY_TIMEZONE,
    now: datetime | None = None,
) -> tuple[datetime | None, datetime | None]:
    """
    Convert a rolling or calendar time range preset into (start_utc, end_utc) bounds.
    Supports: 5m, 15m, 30m, 1h, 6h, 12h, 24h, today, yesterday, 7d, 30d, all.
    Returns inclusive start and exclusive end (or None when unbounded).
    """
    if not preset or preset.strip().lower() == "all":
        return None, None
    key = preset.strip().lower()
    ref_utc = ensure_utc(now, assume_utc_if_naive=False) if now is not None else utc_now()
    assert ref_utc is not None

    if key in _RELATIVE_SECONDS:
        return ref_utc - timedelta(seconds=_RELATIVE_SECONDS[key]), None

    zone = get_zone(tz_name)
    local_now = ref_utc.astimezone(zone)
    if key == "today":
        start_local = datetime(local_now.year, local_now.month, local_now.day, 0, 0, 0, tzinfo=zone)
        end_local = start_local + timedelta(days=1)
        return start_local.astimezone(UTC), end_local.astimezone(UTC)
    if key == "yesterday":
        y = local_now.date() - timedelta(days=1)
        start_local = datetime(y.year, y.month, y.day, 0, 0, 0, tzinfo=zone)
        end_local = start_local + timedelta(days=1)
        return start_local.astimezone(UTC), end_local.astimezone(UTC)

    raise ValueError(f"Unsupported time range preset: {preset!r}")


def resolve_time_bounds(
    *,
    time_range: str | None = None,
    start_date: str | None = None,
    end_date: str | None = None,
    hours: int | None = None,
    tz_name: str = DEFAULT_DISPLAY_TIMEZONE,
    now: datetime | None = None,
) -> tuple[datetime | None, datetime | None]:
    """Unified resolver for API query time bounds (inclusive start, exclusive end)."""
    if start_date:
        return local_date_range_to_utc(start_date, end_date, tz_name=tz_name)
    if time_range and time_range.lower() not in ("all", "custom"):
        return preset_range_to_utc(time_range, tz_name=tz_name, now=now)
    if hours is not None:
        ref = ensure_utc(now, assume_utc_if_naive=False) if now is not None else utc_now()
        assert ref is not None
        return ref - timedelta(hours=hours), None
    return None, None
