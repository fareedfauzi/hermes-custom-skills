"""Conservative timestamp conversion with explicit timezone uncertainty."""
from __future__ import annotations

from datetime import datetime, timezone, timedelta
from decimal import Decimal, InvalidOperation
import re
from typing import Any

_OFFSET_RE = re.compile(r"([+-])(\d{2}):?(\d{2})$")


def _precision(raw: str) -> str:
    match = re.search(r"[.,](\d+)", raw)
    if match:
        digits = len(match.group(1))
        return "nanosecond" if digits > 6 else ("microsecond" if digits > 3 else "millisecond")
    return "second" if re.search(r"\d:\d{2}:\d{2}", raw) else "unknown"


def timestamp_object(raw_value: Any, *, semantic: str, source_field: str, timezone_hint: str | None = None, epoch: str | None = None) -> dict[str, Any]:
    raw = "" if raw_value is None else str(raw_value).strip()
    result = {
        "semantic": semantic,
        "source_field": source_field,
        "raw": raw,
        "utc": None,
        "offset_minutes": None,
        "timezone_name": timezone_hint,
        "epoch": epoch,
        "precision": _precision(raw),
        "quality": "unknown",
        "conversion_status": "not_applicable" if not raw else "invalid",
        "assumption": None,
    }
    if not raw:
        return result
    try:
        if epoch:
            number = Decimal(raw)
            seconds = number
            if epoch == "windows_webkit_microseconds":
                seconds = number / Decimal(1_000_000) - Decimal(11644473600)
            elif epoch == "unix_milliseconds":
                seconds = number / Decimal(1000)
            elif epoch == "unix_microseconds":
                seconds = number / Decimal(1_000_000)
            elif epoch != "unix_seconds":
                return result
            # Split epoch seconds without using binary float so far-future,
            # pre-1970 and subsecond values round-trip deterministically.
            whole = int(seconds)
            micros = int((seconds - Decimal(whole)) * Decimal(1_000_000))
            if micros < 0:
                whole -= 1
                micros += 1_000_000
            value = datetime.fromtimestamp(whole, tz=timezone.utc).replace(microsecond=micros)
            result.update(utc=value.isoformat(timespec="microseconds").replace("+00:00", "Z"), offset_minutes=0, timezone_name="UTC", quality="exact", conversion_status="converted")
            return result
    except (InvalidOperation, ValueError, OSError, OverflowError):
        result["conversion_status"] = "out_of_range"
        return result

    candidate = raw.replace("Z", "+00:00")
    # Hayabusa can emit a space before the numeric UTC offset
    # (e.g. "2013-10-24 00:22:40.004 +08:00").
    candidate = re.sub(r"\s+([+-]\d{2}:?\d{2})$", r"\1", candidate)
    # ExifTool uses YYYY:MM:DD before the time component.
    candidate = re.sub(r"^(\d{4}):(\d{2}):(\d{2})(?=\s)", r"\1-\2-\3", candidate)
    # Python accepts only six fractional digits. Truncate deterministically, retaining raw.
    had_subsecond = bool(re.search(r"[.,]\d+", raw))
    candidate = re.sub(r"([.,]\d{6})\d+", r"\1", candidate).replace(",", ".")
    try:
        value = datetime.fromisoformat(candidate)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%m/%d/%Y %H:%M:%S"):
            try:
                value = datetime.strptime(candidate, fmt)
                break
            except ValueError:
                value = None
        if value is None:
            return result
    if value.tzinfo is None:
        if timezone_hint in ("UTC", "Z", "+00:00", "UTC+00:00"):
            value = value.replace(tzinfo=timezone.utc)
            result["assumption"] = "timezone supplied by parser/evidence metadata"
        else:
            result.update(conversion_status="timezone_unknown", quality="unknown")
            return result
    offset = value.utcoffset()
    if offset is None:
        result["conversion_status"] = "timezone_unknown"
        return result
    utc_value = value.astimezone(timezone.utc)
    result.update(
        utc=utc_value.isoformat(timespec="microseconds").replace("+00:00", "Z"),
        offset_minutes=int(offset.total_seconds() // 60),
        timezone_name=result["timezone_name"] or ("UTC" if offset == timedelta(0) else value.strftime("UTC%z")),
        quality="exact",
        conversion_status="converted",
    )
    if had_subsecond and value.microsecond == 0:
        result["precision"] = "subsecond_lost"
    return result
