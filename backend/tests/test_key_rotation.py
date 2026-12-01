import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select

from app import crypto, jobs, rekey
from app import models as m

OLD, NEW = Fernet.generate_key().decode(), Fernet.generate_key().decode()


@pytest.fixture(autouse=True)
def _keys(monkeypatch):
    monkeypatch.delenv("SLACK_TOKEN_ENCRYPTION_KEY", raising=False)
    monkeypatch.setenv("ENCRYPTION_KEY", OLD)


def test_single_key_behaviour_is_unchanged_and_the_old_env_name_still_works(monkeypatch):
    assert crypto.decrypt(crypto.encrypt("hello")) == "hello"
    monkeypatch.delenv("ENCRYPTION_KEY")
    monkeypatch.setenv("SLACK_TOKEN_ENCRYPTION_KEY", NEW)
    assert crypto.decrypt(crypto.encrypt("x")) == "x"


def test_a_key_list_encrypts_with_the_first_and_decrypts_with_any(monkeypatch):
    old_value = crypto.encrypt("secret-under-old")
    monkeypatch.setenv("ENCRYPTION_KEY", f"{NEW},{OLD}")
    assert crypto.decrypt(old_value) == "secret-under-old"                      # still readable during rotation
    fresh = crypto.encrypt("secret-under-new")
    assert crypto.uses_primary_key(fresh) and not crypto.uses_primary_key(old_value)
    monkeypatch.setenv("ENCRYPTION_KEY", NEW)                                   # the old key has been retired
    assert crypto.decrypt(fresh) == "secret-under-new"
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt(old_value)


def test_spaces_and_empty_entries_in_the_list_are_ignored(monkeypatch):
    monkeypatch.setenv("ENCRYPTION_KEY", f" {NEW} , ,{OLD},")
    assert crypto.decrypt(crypto.encrypt("v")) == "v"


@pytest.mark.parametrize("value", ["", " , ", "not-a-key", f"{NEW},not-a-key"])
def test_missing_or_invalid_keys_fail_without_echoing_them(monkeypatch, value):
    monkeypatch.setenv("ENCRYPTION_KEY", value)
    with pytest.raises(crypto.CryptoError) as e:
        crypto.encrypt("x")
    assert "not-a-key" not in str(e.value) and NEW not in str(e.value)


def test_rotate_keeps_the_plaintext(monkeypatch):
    v = crypto.encrypt("same")
    monkeypatch.setenv("ENCRYPTION_KEY", f"{NEW},{OLD}")
    r = crypto.rotate(v)
    assert r != v and crypto.decrypt(r) == "same" and crypto.uses_primary_key(r)


def seed(Session):
    with Session() as db:
        t1, t2 = m.Tenant(name="A", api_key_hash="h1"), m.Tenant(name="B", api_key_hash="h2")
        db.add_all([t1, t2])
        db.flush()
        db.add_all([
            m.SlackWorkspace(tenant_id=t1.id, team_id="T1", bot_token_enc=crypto.encrypt("xoxb-secret-token-1")),
            m.IdentityIntegration(tenant_id=t2.id, provider="m365", config_enc=crypto.encrypt('{"client_secret": "s3cr3t"}')),
            m.TeamsBot(tenant_id=t1.id, bot_key="k" * 24, aad_tenant_id="11111111-1111-1111-1111-111111111111", app_id="app", app_secret_enc=crypto.encrypt("teams-secret")),
            m.AwsConnection(tenant_id=t2.id, account_id="123456789012", role_arn="arn:aws:iam::123456789012:role/x", external_id_enc=crypto.encrypt("ext-1")),
        ])
        db.commit()


def values(Session):
    with Session() as db:
        return {
            "slack": db.scalars(select(m.SlackWorkspace.bot_token_enc)).one(), "idp": db.scalars(select(m.IdentityIntegration.config_enc)).one(),
            "teams": db.scalars(select(m.TeamsBot.app_secret_enc)).one(), "aws": db.scalars(select(m.AwsConnection.external_id_enc)).one()}


def test_reencrypt_moves_every_credential_to_the_new_key_and_is_idempotent(Session, monkeypatch):
    seed(Session)
    before = values(Session)
    monkeypatch.setenv("ENCRYPTION_KEY", f"{NEW},{OLD}")
    with Session() as db:
        r = rekey.reencrypt_all(db)
    assert (r.rotated, r.already_current, r.unreadable) == (4, 0, 0)
    after = values(Session)
    assert all(after[k] != before[k] for k in before)
    monkeypatch.setenv("ENCRYPTION_KEY", NEW)                                   # drop the old key: everything still works
    assert crypto.decrypt(after["slack"]) == "xoxb-secret-token-1" and "s3cr3t" in crypto.decrypt(after["idp"])
    assert crypto.decrypt(after["teams"]) == "teams-secret" and crypto.decrypt(after["aws"]) == "ext-1"
    with Session() as db:
        again = rekey.reencrypt_all(db)
    assert (again.rotated, again.already_current) == (0, 4)


def test_unreadable_values_are_left_untouched_and_reported(Session, monkeypatch):
    seed(Session)
    stranger = Fernet.generate_key().decode()
    with Session() as db:
        db.get(m.TeamsBot, 1).app_secret_enc = Fernet(stranger.encode()).encrypt(b"unknown key").decode()
        db.commit()
    monkeypatch.setenv("ENCRYPTION_KEY", f"{NEW},{OLD}")
    kept = values(Session)["teams"]
    with Session() as db:
        r = rekey.reencrypt_all(db)
    assert (r.rotated, r.unreadable) == (3, 1) and values(Session)["teams"] == kept


def test_the_job_audits_counts_per_company_and_never_a_value(Session, monkeypatch):
    seed(Session)
    monkeypatch.setenv("ENCRYPTION_KEY", f"{NEW},{OLD}")
    with Session() as db:
        rekey.reencrypt_all(db)
    with Session() as db:
        rows = [(a.tenant_id, a.event, a.detail) for a in db.scalars(select(m.AuditLog)) if a.event == "crypto.reencrypted"]
        blob = " ".join(f"{a.event} {a.detail}" for a in db.scalars(select(m.AuditLog)))
    assert sorted(rows) == [(1, "crypto.reencrypted", "2 value(s)"), (2, "crypto.reencrypted", "2 value(s)")]
    assert "xoxb" not in blob and "s3cr3t" not in blob and OLD not in blob and NEW not in blob


def test_free_scan_addresses_and_empty_values_are_handled(Session, monkeypatch):
    import datetime as dt
    with Session() as db:
        now = dt.datetime.now(dt.timezone.utc)
        db.add_all([m.FreeScan(token_hash="a" * 64, email_hash="b" * 64, email_enc=crypto.encrypt("x@y.com"), consent_version="v", expires_at=now),
                    m.FreeScan(token_hash="c" * 64, email_hash="d" * 64, email_enc=None, consent_version="v", expires_at=now)])
        db.commit()
    monkeypatch.setenv("ENCRYPTION_KEY", f"{NEW},{OLD}")
    with Session() as db:
        r = rekey.reencrypt_all(db)
    assert r.rotated == 1 and r.unreadable == 0


def test_cli_job(Session, monkeypatch, capsys):
    seed(Session)
    monkeypatch.setattr(jobs, "SessionLocal", Session)
    monkeypatch.setenv("ENCRYPTION_KEY", f"{NEW},{OLD}")
    assert jobs.main(["reencrypt"]) == 0
    assert "rotated=4" in capsys.readouterr().out
