import pytest
from sqlalchemy import select

from app import models as m
from app.redaction import redact_for_llm, redact_secrets
from tests.conftest import BOT, hdr, make_tenant, register_workspace, tenant_id_of

SECRETS = [
    ("my password is hunter2", "hunter2"),
    ("password: S3cret!pass", "S3cret!pass"),
    ("pwd=abc123xyz", "abc123xyz"),
    ('{"password": "p@ss w0rd"}', "p@ss w0rd"),
    ("the api key = 9f8e7d6c5b", "9f8e7d6c5b"),
    ("client secret is Zx9~abcDEF", "Zx9~abcDEF"),
    ("use token: abcd1234", "abcd1234"),
    ("my otp is 493021", "493021"),
    ("xoxb-1234567890-abcdefghij", "xoxb-1234567890"),
    ("key AKIAABCDEFGHIJKLMNOP leaked", "AKIAABCDEFGHIJKLMNOP"),
    ("ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4", "ghp_a1B2c3D4"),
    ("sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123", "sk-ant-api03"),
    ("AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q", "AIzaSyA1b2"),
    ("Authorization: Bearer abcdefghijklmnop1234567890", "abcdefghijklmnop1234567890"),
    ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N",
     "eyJhbGciOiJIUzI1NiJ9"),
    ("db at postgres://admin:Sup3rS3cret@db.corp.example/app", "Sup3rS3cret"),
    ("hash 5f4dcc3b5aa765d61d8327deb882cf995f4dcc3b5aa765d6", "5f4dcc3b5aa765d6"),
    ("card 4111 1111 1111 1111 please", "4111 1111 1111 1111"),
    ("card 4111-1111-1111-1111", "4111-1111-1111-1111"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nabc\n-----END RSA PRIVATE KEY-----",
     "MIIEowIBAAKCAQEA"),
    ("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg (truncated paste)", "MIIEvQIBADANBg"),
]


@pytest.mark.parametrize("text,secret", SECRETS)
def test_secrets_removed(text, secret):
    out = redact_secrets(text)
    assert secret not in out and "[REDACTED]" in out
    assert secret not in redact_for_llm(text)


@pytest.mark.parametrize("text", [
    "I forgot my password and can't log in",
    "my password is not working",
    "password is incorrect",
    "the token expired yesterday",
    "Outlook crashes when I open a shared mailbox",
    "please add me to group bbbbbbbb-0000-0000-0000-000000000001",  # a GUID is not a secret
    "order 1234567890123456 not a card",   # fails Luhn
    "meeting in room 4B at 10:30",
    "supercalifragilisticexpialidocious_is_a_very_long_word_without_digits",
    "ticket 4521 about printer on floor 3",
])
def test_ordinary_text_untouched(text):
    assert redact_secrets(text) == text


def test_label_is_kept_value_masked():
    assert redact_secrets("my password is hunter2") == "my password is [REDACTED]"


def test_llm_redaction_also_masks_identifiers_but_secret_level_keeps_them():
    t = "Mail jane.doe@corp.example or call +1 (415) 555-0132 about the printer"
    assert "jane.doe@corp.example" in redact_secrets(t)  # emails are normal ticket content
    out = redact_for_llm(t)
    assert "jane.doe" not in out and "555-0132" not in out
    assert "[EMAIL]" in out and "[PHONE]" in out and "printer" in out


def test_idempotent():
    once = redact_for_llm("password is hunter2 mail a@b.co")
    assert redact_for_llm(once) == once


# ---- stored text is redacted on every entry path
def test_rest_ticket_text_is_redacted_before_storage(client, Session):
    key = make_tenant(client, "A")
    r = client.post("/tickets", json={"text": "my password is hunter2, please reset it"},
                    headers=hdr(key, "emp@x.com"))
    assert r.status_code == 201
    assert "hunter2" not in r.text and r.json()["category"] == "password_reset"
    with Session() as db:
        assert "hunter2" not in db.scalar(select(m.Ticket.text))
        events = [a for a in db.scalars(select(m.AuditLog))
                  if a.event == "ticket.secret_redacted"]
        assert len(events) == 1 and events[0].detail == ""  # signal only, no content


def test_bot_path_is_redacted_too(client, Session):
    make_tenant(client, "A")
    register_workspace(client, tenant_id_of(Session, "A"), "T_A")
    r = client.post("/bot/tickets", headers=BOT, json={
        "team_id": "T_A", "email": "emp@x.com", "slack_user_id": "U1",
        "text": "my password is hunter2 and AKIAABCDEFGHIJKLMNOP"})
    assert r.status_code == 201 and "hunter2" not in r.text
    with Session() as db:
        stored = db.scalar(select(m.Ticket.text))
        assert "hunter2" not in stored and "AKIA" not in stored


def test_clean_ticket_has_no_redaction_audit_row(client, Session):
    key = make_tenant(client, "A")
    client.post("/tickets", json={"text": "printer is jammed"}, headers=hdr(key, "emp@x.com"))
    with Session() as db:
        assert not [a for a in db.scalars(select(m.AuditLog))
                    if a.event == "ticket.secret_redacted"]


# ---- ticket visibility inside a tenant
def test_employees_only_see_their_own_tickets_admins_see_all(client):
    key = make_tenant(client, "A")
    client.post("/users", json={"email": "bob@x.com", "name": "Bob"},
                headers={"X-API-Key": key})
    client.post("/tickets", json={"text": "printer is jammed"}, headers=hdr(key, "emp@x.com"))
    client.post("/tickets", json={"text": "laptop screen broken"}, headers=hdr(key, "bob@x.com"))
    assert [t["text"] for t in client.get("/tickets", headers=hdr(key, "emp@x.com")).json()
            ] == ["printer is jammed"]
    assert [t["text"] for t in client.get("/tickets", headers=hdr(key, "bob@x.com")).json()
            ] == ["laptop screen broken"]
    assert len(client.get("/tickets", headers=hdr(key, "admin@A.com")).json()) == 2
    assert client.get("/tickets", headers=hdr(key, "boss@x.com")).json() == []  # managers too


def test_admin_visibility_stays_inside_the_tenant(client):
    ka = make_tenant(client, "A")
    kb = make_tenant(client, "B")
    client.post("/tickets", json={"text": "printer is jammed"}, headers=hdr(ka, "emp@x.com"))
    assert client.get("/tickets", headers=hdr(kb, "admin@B.com")).json() == []
