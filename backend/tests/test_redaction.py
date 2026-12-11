import pytest

from app.redaction import redact_for_llm, redact_secrets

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


# ---- ticket visibility inside a tenant


