from datetime import datetime, timedelta, timezone

import pytest

from app.keys import flags

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def ev(**o):
    base = dict(label="AKIA...K9LM", name="backup-svc", kind="access_key", status="active", created=NOW - timedelta(days=10),
                last_used=NOW - timedelta(days=1), privilege="normal", privilege_detail="", has_owner=True, unused_days=90, rotate_days=90, now=NOW)
    return flags.evaluate(**{**base, **o})


def codes(**o):
    return [f.code for f in ev(**o)]


def test_a_healthy_key_raises_nothing():
    assert ev() == []


def test_unused_at_the_threshold_and_never_used_counts_from_creation():
    assert codes(last_used=NOW - timedelta(days=89)) == []
    assert codes(last_used=NOW - timedelta(days=90), created=NOW - timedelta(days=89)) == ["unused"]
    assert codes(last_used=None, created=NOW - timedelta(days=100), rotate_days=365) == ["unused"]
    assert codes(last_used=None, created=NOW - timedelta(days=5)) == []


def test_unused_admin_key_is_critical_otherwise_high():
    assert ev(last_used=NOW - timedelta(days=200))[0].severity == "high"
    got = {f.code: f.severity for f in ev(last_used=NOW - timedelta(days=200), privilege="admin")}
    assert got["unused"] == "critical"


def test_old_uses_the_rotation_age_but_not_for_oauth_apps():
    assert codes(created=NOW - timedelta(days=91)) == ["old"]
    assert codes(created=NOW - timedelta(days=91), rotate_days=180) == []
    assert codes(created=NOW - timedelta(days=500), kind="oauth_app") == []


@pytest.mark.parametrize("priv", ["admin", "broad"])
def test_overprivileged(priv):
    f = ev(privilege=priv, privilege_detail="AdministratorAccess")
    assert [x.code for x in f] == ["overprivileged"] and "AdministratorAccess" in f[0].title and f[0].severity == "high"


def test_no_owner_is_low_unless_the_key_is_powerful():
    assert [(f.code, f.severity) for f in ev(has_owner=False)] == [("no_owner", "low")]
    assert ("no_owner", "medium") in [(f.code, f.severity) for f in ev(has_owner=False, privilege="broad")]


@pytest.mark.parametrize("status", ["inactive", "gone"])
def test_disabled_or_vanished_keys_raise_nothing(status):
    assert ev(status=status, last_used=NOW - timedelta(days=400), privilege="admin", has_owner=False) == []


def test_flag_text_never_contains_more_than_the_masked_label():
    for f in ev(last_used=NOW - timedelta(days=200), privilege="admin", has_owner=False, created=NOW - timedelta(days=400)):
        assert "AKIA...K9LM" in f.title and f.why and f.fix


def test_reminders_only_for_actionable_flags_and_once_per_period():
    assert flags.due_for_reminder(last_used_flag_codes=["no_owner"], last_reminded=None, now=NOW) is False
    assert flags.due_for_reminder(last_used_flag_codes=["old"], last_reminded=None, now=NOW) is True
    assert flags.due_for_reminder(last_used_flag_codes=["old"], last_reminded=NOW - timedelta(days=29), now=NOW) is False
    assert flags.due_for_reminder(last_used_flag_codes=["unused"], last_reminded=NOW - timedelta(days=30), now=NOW) is True


@pytest.mark.parametrize("kind", ["app_credential", "oauth_app"])
def test_unknown_usage_is_never_reported_as_unused(kind):
    assert "unused" not in codes(kind=kind, last_used=None, created=NOW - timedelta(days=900))
