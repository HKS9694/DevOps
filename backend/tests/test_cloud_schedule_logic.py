from datetime import datetime, timedelta, timezone

import pytest

from app.cloud import schedule as sch

GAP = timedelta(hours=6)
UTC = timezone.utc


def P(freq="daily", times=("03:00",), weekdays=None, rule=None, hours=None, gap=GAP):
    return sch.parse(freq, list(times) if times is not None else None, weekdays, rule, hours, gap)


def nxt(spec, tzname, after, last=None):
    return sch.next_run(spec, sch.zone(tzname), after, last)


def at(*a):
    return datetime(*a, tzinfo=UTC)


# ---- validation
@pytest.mark.parametrize("kw,code", [
    (dict(freq="hourly"), "invalid_frequency"),
    (dict(times=()), "invalid_times"),
    (dict(times=("1:00",)), "invalid_time"),
    (dict(times=("24:00",)), "invalid_time"),
    (dict(times=("00:00", "01:00", "02:00", "03:00", "04:00", "05:00", "06:00")), "invalid_times"),
    (dict(times=("03:00", "05:00")), "too_frequent"),
    (dict(times=("00:00", "12:00", "20:00")), "too_frequent"),        # 20:00 to 00:00 next day is only 4h
    (dict(freq="weekly"), "invalid_weekdays"),
    (dict(freq="weekly", weekdays=[7]), "invalid_weekdays"),
    (dict(freq="monthly"), "invalid_month_rule"),
    (dict(freq="monthly", rule="date:32"), "invalid_month_rule"),
    (dict(freq="monthly", rule="first:7"), "invalid_month_rule"),
    (dict(freq="interval", times=None), "invalid_interval"),
    (dict(freq="interval", times=None, hours=2), "too_frequent"),
    (dict(freq="interval", times=None, hours=999), "invalid_interval"),
])
def test_rejects_bad_input_with_a_code(kw, code):
    with pytest.raises(sch.ScheduleError) as e:
        P(**kw)
    assert e.value.code == code


def test_accepts_good_input_and_normalises():
    s = P(times=("15:00", "03:00", "03:00"))
    assert s.times == ("03:00", "15:00")
    assert P("weekly", ["09:00"], [4, 0]).weekdays == (0, 4)
    assert P("interval", None, hours=6).interval_hours == 6
    assert P(times=("00:00", "06:00", "12:00", "18:00")).times[-1] == "18:00"        # exactly the minimum gap is allowed


def test_a_smaller_minimum_gap_allows_more_scans():
    assert P(times=("03:00", "05:00"), gap=timedelta(hours=1)).times == ("03:00", "05:00")


@pytest.mark.parametrize("name", ["Mars/Base", "", "../etc/passwd", "/UTC", "A" * 80])
def test_unknown_or_hostile_zone_names_are_refused(name):
    with pytest.raises(sch.ScheduleError) as e:
        sch.zone(name)
    assert e.value.code == "invalid_timezone"


# ---- next run
def test_daily_several_times_picks_the_next_slot_in_the_company_zone():
    s = P(times=("03:00", "15:00"))
    # Kolkata is UTC+5:30: 03:00 local is 21:30 UTC the day before
    assert nxt(s, "Asia/Kolkata", at(2026, 6, 1, 0, 0)) == at(2026, 6, 1, 9, 30)      # 15:00 local on 1 June
    assert nxt(s, "Asia/Kolkata", at(2026, 6, 1, 9, 30)) == at(2026, 6, 1, 21, 30)    # strictly after: next is 03:00 on 2 June
    assert nxt(s, "Asia/Kolkata", at(2026, 6, 1, 21, 30)) == at(2026, 6, 2, 9, 30)


def test_weekly_runs_only_on_the_chosen_days():
    s = P("weekly", ["09:00"], [0, 3])                      # Monday and Thursday
    assert nxt(s, "UTC", at(2026, 6, 1, 10, 0)) == at(2026, 6, 4, 9, 0)              # 1 June 2026 is a Monday
    assert nxt(s, "UTC", at(2026, 6, 4, 9, 0)) == at(2026, 6, 8, 9, 0)


def test_monthly_date_and_the_31st_in_short_months():
    s = P("monthly", ["09:00"], rule="date:31")
    assert nxt(s, "UTC", at(2026, 1, 31, 9, 0)) == at(2026, 2, 28, 9, 0)             # February has no 31st
    assert nxt(s, "UTC", at(2026, 2, 28, 9, 0)) == at(2026, 3, 31, 9, 0)
    assert nxt(s, "UTC", at(2026, 3, 31, 9, 0)) == at(2026, 4, 30, 9, 0)
    assert nxt(s, "UTC", at(2028, 1, 31, 9, 0)) == at(2028, 2, 29, 9, 0)             # leap year


def test_monthly_first_weekday_and_last_day():
    first_mon = P("monthly", ["09:00"], rule="first:0")
    assert nxt(first_mon, "UTC", at(2026, 6, 1, 9, 0)) == at(2026, 7, 6, 9, 0)
    assert nxt(first_mon, "UTC", at(2026, 5, 31, 0, 0)) == at(2026, 6, 1, 9, 0)
    last = P("monthly", ["23:30"], rule="last")
    assert nxt(last, "UTC", at(2026, 12, 31, 23, 30)) == at(2027, 1, 31, 23, 30)      # year boundary


def test_the_local_date_can_differ_from_the_utc_date():
    s = P(times=("01:00",))
    # 20:00 UTC on 1 June is already 01:30 on 2 June in Kolkata, so the next 01:00 local is on 3 June
    assert nxt(s, "Asia/Kolkata", at(2026, 6, 1, 20, 0)) == at(2026, 6, 2, 19, 30)
    assert nxt(s, "Pacific/Auckland", at(2026, 6, 1, 20, 0)) == at(2026, 6, 2, 13, 0)     # UTC+12 in June


def test_clocks_going_forward_london_skipped_time_runs_right_after_the_gap():
    # 29 March 2026: 01:00 became 02:00, so 01:30 does not exist
    s = P(times=("01:30",))
    assert nxt(s, "Europe/London", at(2026, 3, 28, 12, 0)) == at(2026, 3, 29, 1, 30)     # = 02:30 BST, the first valid moment after the gap
    assert nxt(s, "Europe/London", at(2026, 3, 29, 1, 30)) == at(2026, 3, 30, 0, 30)     # next day 01:30 BST


def test_clocks_going_back_new_york_repeated_time_runs_once_at_the_first():
    # 1 November 2026: 01:30 happens twice (EDT then EST)
    s = P(times=("01:30",))
    first = nxt(s, "America/New_York", at(2026, 10, 31, 12, 0))
    assert first == at(2026, 11, 1, 5, 30)                                              # 01:30 EDT, UTC-4
    assert nxt(s, "America/New_York", first) == at(2026, 11, 2, 6, 30)                  # next is the next day, not the repeat


def test_no_dst_zone_is_stable_all_year():
    s = P(times=("03:00",))
    a, b = nxt(s, "Asia/Kolkata", at(2026, 1, 10, 0, 0)), nxt(s, "Asia/Kolkata", at(2026, 7, 10, 0, 0))
    assert (a.hour, a.minute) == (b.hour, b.minute) == (21, 30)


def test_interval_counts_from_the_last_run_and_catches_up_once():
    s = P("interval", None, hours=12)
    last = at(2026, 6, 1, 0, 0)
    assert nxt(s, "UTC", at(2026, 6, 1, 1, 0), last) == at(2026, 6, 1, 12, 0)
    # a long outage: one slot after now, not a burst of missed ones
    assert nxt(s, "UTC", at(2026, 6, 9, 5, 0), last) == at(2026, 6, 9, 17, 0)


def test_jitter_is_stable_bounded_and_off_when_zero():
    assert sch.jitter(7, 0) == timedelta(0)
    assert sch.jitter(7, 5) == sch.jitter(7, 5)
    assert all(timedelta(0) <= sch.jitter(i, 5) <= timedelta(minutes=5) for i in range(1, 200))
    assert len({sch.jitter(i, 5) for i in range(1, 200)}) > 20                           # actually spreads


def test_runs_per_month_estimates():
    assert sch.runs_per_month(P(times=("03:00", "15:00"))) == 61
    assert sch.runs_per_month(P("weekly", ["09:00"], [0, 3])) == 9
    assert sch.runs_per_month(P("monthly", ["09:00"], rule="last")) == 1
    assert sch.runs_per_month(P("interval", None, hours=12)) == 61
