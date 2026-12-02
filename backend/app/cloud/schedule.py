"""Scan schedules: parsing, validation and the next-run calculation. Pure functions, no database.

A schedule is read in the company's own time zone. Times are local wall-clock times ("HH:MM").
Two clock edge cases are decided here and tested:
  * a local time that does not exist (the hour skipped when clocks go forward) runs at the next valid moment;
  * a local time that happens twice (clocks go back) runs once, at the first of the two.
A monthly rule for a day that a short month does not have (the 31st) runs on that month's last day.
"""
import calendar
import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

KINDS = ("security", "cost")
FREQUENCIES = ("daily", "weekly", "monthly", "interval")
MAX_TIMES = 6
TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
MONTH_RULE_RE = re.compile(r"^(date:([1-9]|[12]\d|3[01])|first:[0-6]|last)$")
UTC = timezone.utc


class ScheduleError(ValueError):
    """code is a short reason code, safe to show and to audit."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Spec:
    frequency: str
    times: tuple[str, ...]            # sorted, unique "HH:MM"
    weekdays: tuple[int, ...] = ()    # Monday = 0
    month_rule: str = ""
    interval_hours: int | None = None


def zone(name: str) -> ZoneInfo:
    try:
        if not name or len(name) > 64 or name.startswith(("/", ".")) or ".." in name:
            raise ZoneInfoNotFoundError(name)
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        raise ScheduleError("invalid_timezone") from None


def _minutes(t: str) -> int:
    return int(t[:2]) * 60 + int(t[3:])


def parse(frequency: str, times: list[str] | None, weekdays: list[int] | None, month_rule: str | None,
          interval_hours: int | None, min_gap: timedelta) -> Spec:
    """Validates and normalises input. Raises ScheduleError(code)."""
    if frequency not in FREQUENCIES:
        raise ScheduleError("invalid_frequency")
    gap_min = int(min_gap.total_seconds() // 60)
    if frequency == "interval":
        if interval_hours is None or interval_hours < 1 or interval_hours > 24 * 31:
            raise ScheduleError("invalid_interval")
        if interval_hours * 60 < gap_min:
            raise ScheduleError("too_frequent")
        return Spec("interval", (), interval_hours=interval_hours)
    ts = sorted(set(times or []))
    if not ts or len(ts) > MAX_TIMES:
        raise ScheduleError("invalid_times")
    if not all(isinstance(t, str) and TIME_RE.match(t) for t in ts):
        raise ScheduleError("invalid_time")
    mins = [_minutes(t) for t in ts]
    steps = [b - a for a, b in zip(mins, mins[1:])]
    if frequency == "daily" and len(mins) > 1:
        steps.append(mins[0] + 24 * 60 - mins[-1])        # the wrap to the next day counts too
    if any(s < gap_min for s in steps):
        raise ScheduleError("too_frequent")
    wd: tuple[int, ...] = ()
    rule = ""
    if frequency == "weekly":
        wd = tuple(sorted(set(weekdays or [])))
        if not wd or not all(isinstance(d, int) and 0 <= d <= 6 for d in wd):
            raise ScheduleError("invalid_weekdays")
    elif frequency == "monthly":
        rule = month_rule or ""
        if not MONTH_RULE_RE.match(rule):
            raise ScheduleError("invalid_month_rule")
    return Spec(frequency, tuple(ts), wd, rule)


def _matches(spec: Spec, d: date) -> bool:
    if spec.frequency == "daily":
        return True
    if spec.frequency == "weekly":
        return d.weekday() in spec.weekdays
    last = calendar.monthrange(d.year, d.month)[1]
    kind, _, arg = spec.month_rule.partition(":")
    if kind == "date":
        return d.day == min(int(arg), last)
    if kind == "first":
        return d.day <= 7 and d.weekday() == int(arg)
    return d.day == last                                    # "last"


def _to_utc(d: date, hhmm: str, tz: ZoneInfo) -> datetime:
    # fold=0 gives the first of two equal local times, and for a skipped time the moment right after the gap
    local = datetime(d.year, d.month, d.day, int(hhmm[:2]), int(hhmm[3:]), tzinfo=tz, fold=0)
    return local.astimezone(UTC)


def next_run(spec: Spec, tz: ZoneInfo, after: datetime, last_run_at: datetime | None = None) -> datetime:
    """The first scheduled instant strictly after `after` (aware, any zone). Returns an aware UTC datetime."""
    after = after.astimezone(UTC)
    if spec.frequency == "interval":
        base = (last_run_at or after).astimezone(UTC)
        step = timedelta(hours=spec.interval_hours or 24)
        nxt = base + step
        if nxt <= after:                                     # long outage: one catch-up slot, not one per missed slot
            nxt = after + step
        return nxt
    day = after.astimezone(tz).date() - timedelta(days=1)    # the local date may differ from the UTC one
    for _ in range(0, 400):
        day += timedelta(days=1)
        if not _matches(spec, day):
            continue
        for hhmm in spec.times:
            at = _to_utc(day, hhmm, tz)
            if at > after:
                return at
    raise ScheduleError("no_next_run")                        # unreachable for a validated spec


def jitter(schedule_id: int, minutes: int) -> timedelta:
    """A fixed 0..minutes offset per schedule, so tenants do not all scan in the same minute."""
    if minutes <= 0:
        return timedelta(0)
    return timedelta(seconds=(schedule_id * 2654435761) % (minutes * 60 + 1))


def runs_per_month(spec: Spec) -> int:
    if spec.frequency == "daily":
        return round(len(spec.times) * 30.4)
    if spec.frequency == "weekly":
        return round(len(spec.times) * len(spec.weekdays) * 4.35)
    if spec.frequency == "monthly":
        return len(spec.times)
    return round(730 / (spec.interval_hours or 24))


def spec_of(row) -> Spec:
    """Rebuilds the Spec from a stored ScanSchedule row."""
    return Spec(row.frequency, tuple(t for t in row.times.split(",") if t),
                tuple(int(d) for d in row.weekdays.split(",") if d != ""), row.month_rule or "", row.interval_hours)
