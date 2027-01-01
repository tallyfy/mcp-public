"""
Date and time extraction utilities for parsing natural language dates from user input.
"""

import logging
import re
from datetime import (
    datetime,
    time as _time,
    timedelta,
    timezone as _dt_timezone,
    tzinfo as _tzinfo,
)
from typing import Any, Optional, Tuple
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import dateparser

from constants import (
    DATE_PARSING_FUTURE_YEAR_LIMIT,
    DATE_PARSING_MAX_ATTEMPTS,
    TIME_MAPPINGS,
)

try:
    import pytz
    _PYTZ_AVAILABLE = True
except ImportError:
    _PYTZ_AVAILABLE = False

logger = logging.getLogger(__name__)

class DateExtractor:
    """Utility class for extracting dates from natural language text."""

    def __init__(self):
        """Initialize the DateExtractor with common patterns."""
        # Use centralized time mappings
        self.time_mappings = TIME_MAPPINGS

        # Specific deadline extraction patterns
        self.deadline_patterns = [
            r"(?:deadline|due)\s+(?:is\s+)?(.+?)(?:\s+with\s|\s+and\s|$)",
            r"by\s+(.+?)(?:\s+with\s|\s+and\s|$)",
            r"before\s+(.+?)(?:\s+with\s|\s+and\s|$)",
            r"until\s+(.+?)(?:\s+with\s|\s+and\s|$)",
        ]

    def extract_date_from_text(self, text: str, timezone: Optional[str] = None) -> Tuple[Optional[str], str]:
        """
        Extract date/time from text and return cleaned text.

        Args:
            text: Input text that may contain date/time information
            timezone: Optional IANA timezone name. When provided, relative dates are
                interpreted in that timezone and the result is returned as UTC.

        Returns:
            Tuple of (extracted_datetime_string, cleaned_text)
            extracted_datetime_string is in "YYYY-mm-dd HH:mm:ss" format (UTC) or None
        """
        if not text:
            return None, text

        logger.debug(f"Extracting date from text: {text}")

        # First try specific deadline patterns
        for pattern in self.deadline_patterns:
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                date_text = match.group(1).strip()
                logger.debug(f"Found deadline pattern: {date_text}")

                # Parse the extracted date text
                parsed_date = self._parse_date_with_fallbacks(date_text, timezone=timezone)
                if parsed_date:
                    # Remove the deadline phrase from the original text
                    cleaned_text = re.sub(pattern, "", text, flags=re.IGNORECASE).strip()
                    cleaned_text = re.sub(r'\s+', ' ', cleaned_text)
                    return parsed_date, cleaned_text

        # Try to find dates within the text using broader patterns
        # Look for "next [day]", "tomorrow", specific dates, etc.
        date_patterns = [
            r"next\s+(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday)(?:\s+at\s+(?:\d{1,2}(?::\d{2})?\s*(?:am|pm)?|midday|noon|midnight|morning|afternoon|evening|night)|\s+\d{1,2}\s*(?:am|pm))?",
            r"tomorrow(?:\s+(?:at\s+)?(?:morning|afternoon|evening|night|midday|noon|midnight|\d{1,2}(?::\d{2})?\s*(?:am|pm)?|\d{1,2}am|\d{1,2}pm))?",
            r"(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday)(?:\s+at\s+\d{1,2}(?::\d{2})?\s*(?:am|pm)?|\s+\d{1,2}\s*(?:am|pm))?",
            r"\d{4}-\d{2}-\d{2}(?:\s+\d{2}:\d{2}:\d{2})?",
            r"(?:january|february|march|april|may|june|july|august|september|october|november|december)\s+\d{1,2}(?:st|nd|rd|th)?(?:\s+\d{4})?(?:\s+at\s+\d{1,2}:\d{2}\s*(?:am|pm)?)?",
            r"(?:in\s+)?\d{1,2}\s+(?:days?|weeks?|months?)",
            r"after\s+\d{1,2}\s+(?:days?|weeks?|months?)",
            r"\d{1,2}/\d{1,2}/\d{4}(?:\s+\d{1,2}:\d{2}(?::\d{2})?\s*(?:am|pm)?)?",
            r"(?:for\s+)?(?:next\s+)?\w+day\s+\d{1,2}(?:am|pm)",
        ]

        for pattern in date_patterns:
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                date_candidate = match.group(0)
                parsed_date = self._parse_date_with_fallbacks(date_candidate, timezone=timezone)
                if parsed_date:
                    logger.debug(f"Found date candidate: {date_candidate} -> {parsed_date}")
                    # Remove the date from the text
                    cleaned_text = re.sub(re.escape(date_candidate), "", text, flags=re.IGNORECASE).strip()
                    cleaned_text = re.sub(r'\s+', ' ', cleaned_text)
                    return parsed_date, cleaned_text

        logger.debug("No date found in text")
        return None, text

    def _parse_date_with_fallbacks(self, date_text: str, timezone: Optional[str] = None) -> Optional[str]:
        """
        Parse a date string using multiple fallback approaches.

        Args:
            date_text: Text that potentially contains a date/time
            timezone: Optional IANA timezone name. When provided, relative dates are
                interpreted in that timezone and the result is returned as UTC.

        Returns:
            Formatted datetime string in "YYYY-mm-dd HH:mm:ss" format or None
        """
        if not date_text.strip():
            return None

        # Use centralized configuration constants
        max_parsing_attempts = DATE_PARSING_MAX_ATTEMPTS
        future_year_limit = DATE_PARSING_FUTURE_YEAR_LIMIT

        # Try manual parsing for common patterns first
        manual_result = self._manual_date_parse(date_text, timezone=timezone)
        if manual_result:
            return manual_result

        # Preprocess the text
        processed_text = self._preprocess_date_text(date_text)
        logger.debug(f"Preprocessed: '{date_text}' -> '{processed_text}'")

        # Base dateparser settings — apply timezone if provided so that relative
        # expressions are resolved in the user's locale and the result is UTC.
        base_settings: dict = {'PREFER_DATES_FROM': 'future', 'RETURN_AS_TIMEZONE_AWARE': False}
        if timezone:
            base_settings['TIMEZONE'] = timezone
            base_settings['TO_TIMEZONE'] = 'UTC'

        # Try multiple parsing approaches
        for attempt in range(max_parsing_attempts):
            try:
                if attempt == 0:
                    # First attempt: strict parsing with future preference
                    parsed_dt = dateparser.parse(
                        processed_text,
                        settings={**base_settings, 'STRICT_PARSING': True},
                    )
                elif attempt == 1:
                    # Second attempt: more flexible parsing
                    parsed_dt = dateparser.parse(
                        processed_text,
                        settings={**base_settings, 'STRICT_PARSING': False},
                    )
                else:
                    # Third attempt: try with current date as base
                    settings = {**base_settings, 'STRICT_PARSING': False}
                    settings.pop('PREFER_DATES_FROM', None)
                    parsed_dt = dateparser.parse(processed_text, settings=settings)

                if parsed_dt:
                    # Validate the parsed date makes sense
                    now = datetime.now()

                    # If the date is more than future_year_limit years in the future, it's probably wrong
                    if parsed_dt.year > now.year + future_year_limit:
                        logger.debug(f"Date too far in future: {parsed_dt}")
                        continue

                    # If no time was specified and we got midnight, set reasonable default
                    if (parsed_dt.hour == 0 and parsed_dt.minute == 0 and
                            'midnight' not in processed_text.lower() and
                            not re.search(r'\d{1,2}:\d{2}|00:00', date_text)):
                        parsed_dt = parsed_dt.replace(hour=9, minute=0, second=0)

                    result = parsed_dt.strftime("%Y-%m-%d %H:%M:%S")
                    logger.debug(f"Successfully parsed '{date_text}' -> '{result}' (attempt {attempt + 1})")
                    return result

            except Exception as e:
                logger.debug(f"Parsing attempt {attempt + 1} failed for '{date_text}': {e}")
                continue

        logger.warning(f"All parsing attempts failed for '{date_text}'")
        return None

    def _localize_and_convert_to_utc(self, naive_dt: datetime, timezone: str) -> datetime:
        """Convert a naive datetime (in user's timezone) to a naive UTC datetime."""
        if _PYTZ_AVAILABLE:
            tz = pytz.timezone(timezone)
            local_dt = tz.localize(naive_dt)
            return local_dt.astimezone(pytz.utc).replace(tzinfo=None)
        return naive_dt

    def _manual_date_parse(self, date_text: str, timezone: Optional[str] = None) -> Optional[str]:
        """
        Manually parse common date patterns that dateparser struggles with.

        Args:
            date_text: Raw date text
            timezone: Optional IANA timezone name (e.g. "Asia/Manila"). When provided,
                relative dates are computed in this timezone and the result is converted to UTC.

        Returns:
            Formatted datetime string or None
        """
        text = date_text.lower().strip()

        # Compute "now" in the user's timezone so relative dates (tomorrow, next Monday)
        # are resolved correctly for that locale.
        if timezone and _PYTZ_AVAILABLE:
            try:
                tz = pytz.timezone(timezone)
                now = datetime.now(tz).replace(tzinfo=None)
            except Exception:
                now = datetime.now()
        else:
            now = datetime.now()

        # Handle "next [weekday]" patterns
        next_weekday_match = re.search(
            r'next\s+(monday|tuesday|wednesday|thursday|friday|saturday|sunday)(?:\s+at\s+(\d{1,2})(?::(\d{2}))?\s*(am|pm)?|\s+(\d{1,2})\s*(am|pm)|\s+at\s+(midday|noon|midnight|morning|afternoon|evening|night))?',
            text)
        if next_weekday_match:
            weekday_name = next_weekday_match.group(1)
            hour_part = next_weekday_match.group(2) or next_weekday_match.group(5)
            minute_part = next_weekday_match.group(3) or "0"
            am_pm = next_weekday_match.group(4) or next_weekday_match.group(6)

            weekdays = {'monday': 0, 'tuesday': 1, 'wednesday': 2, 'thursday': 3, 'friday': 4, 'saturday': 5,
                        'sunday': 6}
            target_weekday = weekdays[weekday_name]

            # Calculate next occurrence of this weekday
            days_ahead = target_weekday - now.weekday()
            if days_ahead <= 0:  # Target day already happened this week
                days_ahead += 7

            target_date = now + timedelta(days=days_ahead)

            # Parse time if provided
            if hour_part:
                hour = int(hour_part)
                minute = int(minute_part) if minute_part else 0

                if am_pm:
                    if am_pm.lower() == 'pm' and hour != 12:
                        hour += 12
                    elif am_pm.lower() == 'am' and hour == 12:
                        hour = 0

                target_date = target_date.replace(hour=hour, minute=minute, second=0, microsecond=0)
            elif am_pm and am_pm.lower() in ['midday', 'noon']:
                target_date = target_date.replace(hour=12, minute=0, second=0, microsecond=0)
            elif am_pm and am_pm.lower() == 'midnight':
                target_date = target_date.replace(hour=0, minute=0, second=0, microsecond=0)
            elif am_pm and am_pm.lower() in self.time_mappings:
                # Convert named time to hour
                time_str = self.time_mappings[am_pm.lower()].replace(' ', '')
                try:
                    time_obj = datetime.strptime(time_str, "%I:%M%p").time()
                    target_date = target_date.replace(hour=time_obj.hour, minute=time_obj.minute, second=0,
                                                      microsecond=0)
                except Exception:
                    target_date = target_date.replace(hour=9, minute=0, second=0, microsecond=0)
            else:
                target_date = target_date.replace(hour=9, minute=0, second=0, microsecond=0)

            if timezone:
                target_date = self._localize_and_convert_to_utc(target_date, timezone)
            result = target_date.strftime("%Y-%m-%d %H:%M:%S")
            logger.debug(f"Manual parse: '{date_text}' -> '{result}'")
            return result

        # Handle "tomorrow" patterns
        tomorrow_match = re.search(r'tomorrow(?:\s+(morning|afternoon|evening|night|\d{1,2}(?::\d{2})?\s*(?:am|pm)?))?',
                                   text)
        if tomorrow_match:
            target_date = now + timedelta(days=1)
            time_part = tomorrow_match.group(1) if tomorrow_match.group(1) else None

            if time_part:
                if time_part in self.time_mappings:
                    # Convert to standard time format
                    time_str = self.time_mappings[time_part].replace(' ', '')  # Remove space from "12:00 PM"
                    try:
                        time_obj = datetime.strptime(time_str, "%I:%M%p").time()
                        target_date = target_date.replace(hour=time_obj.hour, minute=time_obj.minute, second=0,
                                                          microsecond=0)
                    except Exception:
                        target_date = target_date.replace(hour=9, minute=0, second=0, microsecond=0)
                else:
                    # Try to parse time directly
                    time_match = re.search(r'(\d{1,2})(?::(\d{2}))?\s*(am|pm)?', time_part)
                    if time_match:
                        hour = int(time_match.group(1))
                        minute = int(time_match.group(2)) if time_match.group(2) else 0
                        am_pm = time_match.group(3)

                        if am_pm:
                            if am_pm.lower() == 'pm' and hour != 12:
                                hour += 12
                            elif am_pm.lower() == 'am' and hour == 12:
                                hour = 0

                        target_date = target_date.replace(hour=hour, minute=minute, second=0, microsecond=0)
                    else:
                        target_date = target_date.replace(hour=9, minute=0, second=0, microsecond=0)
            else:
                target_date = target_date.replace(hour=9, minute=0, second=0, microsecond=0)

            if timezone:
                target_date = self._localize_and_convert_to_utc(target_date, timezone)
            result = target_date.strftime("%Y-%m-%d %H:%M:%S")
            logger.debug(f"Manual parse: '{date_text}' -> '{result}'")
            return result

        return None

    def _preprocess_date_text(self, date_text: str) -> str:
        """
        Preprocess date text to handle common expressions.

        Args:
            date_text: Raw date text

        Returns:
            Preprocessed date text
        """
        text = date_text.strip()

        # Handle common time expressions
        for expression, replacement in self.time_mappings.items():
            text = re.sub(r'\b' + expression + r'\b', replacement, text, flags=re.IGNORECASE)

        # Normalize time formats
        text = re.sub(r'(\d{1,2})\s*(pm|am)', r'\1 \2', text, flags=re.IGNORECASE)
        text = re.sub(r'\bat\s+(\d{1,2})\s*(pm|am)', r'at \1 \2', text, flags=re.IGNORECASE)

        # Handle "3PM" without space
        text = re.sub(r'(\d{1,2})(pm|am)', r'\1 \2', text, flags=re.IGNORECASE)

        return text


# ---------------------------------------------------------------------------
# Exact local deadlines (#1385)
#
# api-v2 has no timezone handling for a task deadline. `is_proper_date` only
# checks that Carbon can parse the string, the app timezone is UTC, and
# `core.run_tasks.deadline` is `timestamp without time zone`, which silently
# DROPS any offset in its input. So whatever this server sends is read as UTC,
# and an offset string would be stored as its wall-clock digits. The
# conversion therefore has to happen here, and the value sent has to be a bare
# UTC timestamp.
#
# The tools used to take natural language and hand it to DateExtractor, which
# read "tomorrow at 5pm" as 09:00 and "Friday" as a date weeks in the past.
# The calling model now does the date arithmetic and sends an exact local time;
# this module only does the timezone arithmetic, which it can do exactly.
# ---------------------------------------------------------------------------

API_DATETIME_FORMAT = "%Y-%m-%d %H:%M:%S"

# The default for a date given with no time, stated in the parameter
# description. Applied in LOCAL time, before conversion.
DEFAULT_DEADLINE_TIME = _time(9, 0)

_LOCAL_DEADLINE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}"
    r"(?:[ T]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)?$"
)

# A timezone is normally an IANA name. A bare offset is read too.
_OFFSET_RE = re.compile(r"^(?:UTC|GMT)?\s*([+-])(\d{1,2})(?::?(\d{2}))?$", re.IGNORECASE)


class DeadlineFormatError(ValueError):
    """The deadline could not be turned into an exact UTC timestamp."""


def resolve_zone(tz_name: Optional[str]) -> Optional[_tzinfo]:
    """Return a tzinfo for an IANA name or a fixed offset, or None if neither."""
    if not tz_name or not isinstance(tz_name, str):
        return None
    name = tz_name.strip()
    if name.upper() in ("UTC", "GMT", "Z"):
        return _dt_timezone.utc
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        pass
    match = _OFFSET_RE.match(name)
    if match:
        sign, hours, minutes = match.groups()
        delta = timedelta(hours=int(hours), minutes=int(minutes or 0))
        if delta < timedelta(hours=15):
            return _dt_timezone(-delta if sign == "-" else delta)
    return None


def _set_name(value: Any) -> Optional[str]:
    return value.strip() if isinstance(value, str) and value.strip() else None


def member_timezone(member: Any) -> Optional[str]:
    """The timezone in the profile of the SDK's ``User``, or None.

    api-v2 answers "UTC" for a person who is no member of the organization, our
    support staff for one, and sends no role with it. That is not a profile. A
    name that nothing can be converted with, such as "CST", counts as none, as
    it does in the chat host. A bare offset such as "+08:00" is used here and
    not there; no member on production has one (read 2026-12-30).
    """
    zone = _set_name(member.timezone) if member.role else None
    return zone if resolve_zone(zone) is not None else None


def organization_timezone(sdk: Any, org_id: str) -> Optional[str]:
    """The organization's timezone, or None when it has none set.

    An organization the SDK cannot read raises (TallyfyUnexpectedResponseError)
    rather than being taken for one with no timezone, which would show every
    time in UTC.
    """
    return _set_name(sdk.organizations.get_organization(org_id).timezone)


def local_deadline_to_utc(value: str, tz_name: Optional[str]) -> str:
    """Convert an exact local deadline to the bare UTC string api-v2 stores.

    ``value`` is ``YYYY-MM-DD HH:MM[:SS]`` in the local time of ``tz_name``, or
    a date alone, which means DEFAULT_DEADLINE_TIME local. An explicit offset or
    ``Z`` is honoured instead of ``tz_name``. ``tz_name`` None means no
    timezone is configured, and a naive value is then taken as UTC.

    Raises DeadlineFormatError for anything else, including natural language,
    and for a naive value when ``tz_name`` is set but cannot be resolved:
    guessing UTC there would store the wrong deadline without a word. Also for
    a year before 1900, and for a date that leaves Python's range on conversion
    to UTC.
    """
    text = (value or "").strip()
    if not _LOCAL_DEADLINE_RE.match(text):
        raise DeadlineFormatError(
            f"deadline {value!r} is not an exact date and time"
        )
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as e:
        raise DeadlineFormatError(f"deadline {value!r} is not a real date: {e}") from e
    if len(text) == 10:
        parsed = datetime.combine(parsed.date(), DEFAULT_DEADLINE_TIME)

    if parsed.tzinfo is None:
        if tz_name:
            zone = resolve_zone(tz_name)
            if zone is None:
                raise DeadlineFormatError(
                    f"the timezone {tz_name!r} is not recognised, so "
                    "a local time cannot be converted. Add the UTC offset, e.g. "
                    "'2026-10-02 17:00-05:00'"
                )
        else:
            zone = _dt_timezone.utc
        parsed = parsed.replace(tzinfo=zone)

    # A well-formed date near year 1 or 9999 can leave Python's date range
    # when it is moved to UTC, and astimezone then raises OverflowError.
    try:
        in_utc = parsed.astimezone(_dt_timezone.utc)
    except OverflowError as e:
        raise DeadlineFormatError(
            f"deadline {value!r} is outside the range of dates that can be stored"
        ) from e
    # On Linux strftime writes year 1 as "1", and api-v2 reads "1-01-01" as the
    # year 2001 (tallyfy/work-queue#3543). Nobody means a year before 1900.
    if in_utc.year < 1900:
        raise DeadlineFormatError(f"deadline {value!r} is before the year 1900")
    return in_utc.strftime(API_DATETIME_FORMAT)


def parse_api_deadline(value: Optional[str]) -> Optional[datetime]:
    """Read a task deadline as an aware UTC datetime, or None if it cannot.

    Two shapes reach this: the bare ``YYYY-MM-DD HH:MM:SS`` this server sends,
    and the ISO 8601 string api-v2 answers with, such as
    ``2026-10-05T14:00:00Z`` (read back on staging 2026-09-29, #1435). A value
    with no offset is UTC, because api-v2 stores every task deadline as UTC.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text[-1] in "Zz":
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=_dt_timezone.utc)
    try:
        return parsed.astimezone(_dt_timezone.utc)
    except OverflowError:
        return None


def utc_to_local_string(utc_value: str, tz_name: Optional[str]) -> Optional[str]:
    """Render a bare UTC timestamp in ``tz_name``, or None if it cannot."""
    zone = resolve_zone(tz_name)
    if zone is None:
        return None
    try:
        utc_dt = datetime.strptime(utc_value, API_DATETIME_FORMAT).replace(
            tzinfo=_dt_timezone.utc
        )
    except (TypeError, ValueError):
        return None
    # This runs after a task write has landed, so it must answer None rather
    # than raise: an OverflowError here reported a created task as a failure.
    try:
        return utc_dt.astimezone(zone).strftime(f"%Y-%m-%d %H:%M ({tz_name})")
    except OverflowError:
        return None


def now_local_string(tz_name: Optional[str]) -> str:
    """The current time in ``tz_name`` (UTC when unresolvable), with the weekday."""
    zone = resolve_zone(tz_name)
    label = tz_name if zone is not None else "UTC"
    now = datetime.now(zone or _dt_timezone.utc)
    return now.strftime(f"%Y-%m-%d %H:%M, %A ({label})")
