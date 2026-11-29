import json
import time
from urllib.parse import urlencode

import pytest
from cryptography.fernet import Fernet
from slack_bolt.request import BoltRequest
from slack_sdk.signature import SignatureVerifier

from it_slack_bot.app import create_app
from it_slack_bot.core import Bot
from tests.fakes import FakeBackend, FakeGateway, gateways

SECRET = "test-signing-secret"


@pytest.fixture()
def rig(monkeypatch):
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("SLACK_TOKEN_ENCRYPTION_KEY", key)
    be = FakeBackend(token_enc=Fernet(key.encode()).encrypt(b"xoxb-test").decode())
    gw = FakeGateway({"U_EMP": "emp@x.com", "U_BOSS": "boss@x.com", "U_OTHER": "other@x.com"})
    bot = Bot(be, gateways({"T_A": gw}))
    return create_app(bot, be, SECRET), be, gw


def signed(body: str, content_type="application/x-www-form-urlencoded", ts=None, secret=SECRET):
    ts = str(ts or int(time.time()))
    sig = SignatureVerifier(secret).generate_signature(timestamp=ts, body=body)
    return BoltRequest(body=body, headers={"content-type": [content_type],
                                           "x-slack-request-timestamp": [ts],
                                           "x-slack-signature": [sig]})


def command(text="I forgot my password", user="U_EMP", team="T_A"):
    return urlencode({"command": "/it", "text": text, "user_id": user, "team_id": team,
                      "team_domain": "x", "channel_id": "C1", "response_url": "https://x/y",
                      "trigger_id": "t"})


def button(user, action_id="decision_approve", value="3", team="T_A"):
    payload = {"type": "block_actions", "team": {"id": team}, "user": {"id": user},
               "container": {"channel_id": "D1", "message_ts": "1.1"},
               "message": {"ts": "1.1", "text": "Emp wants a reset"},
               "actions": [{"action_id": action_id, "value": value, "type": "button"}]}
    return urlencode({"payload": json.dumps(payload)})


def test_valid_signature_creates_ticket(rig):
    app, be, _ = rig
    r = app.dispatch(signed(command()))
    assert r.status == 200 and "asked your manager" in r.body
    assert len(be.tickets_created) == 1


def test_bad_signature_rejected_and_nothing_runs(rig):
    app, be, _ = rig
    r = app.dispatch(signed(command(), secret="wrong-secret"))
    assert r.status == 401 and be.tickets_created == []


def test_missing_signature_rejected(rig):
    app, be, _ = rig
    r = app.dispatch(BoltRequest(body=command(), headers={
        "content-type": ["application/x-www-form-urlencoded"]}))
    assert r.status == 401 and be.tickets_created == []


def test_stale_timestamp_rejected(rig):
    app, be, _ = rig
    r = app.dispatch(signed(command(), ts=int(time.time()) - 3600))
    assert r.status == 401 and be.tickets_created == []


def test_tampered_body_rejected(rig):
    app, be, _ = rig
    req = signed(command())
    req.raw_body = command(text="reset the CEO password")
    assert app.dispatch(req).status == 401 and be.tickets_created == []


def test_unknown_workspace_not_handled(rig):
    app, be, _ = rig
    r = app.dispatch(signed(command(team="T_EVIL")))
    assert be.tickets_created == []
    assert "asked your manager" not in (r.body or "")


def test_unknown_user_via_command(rig):
    app, be, gw = rig
    gw.users["U_NEW"] = "stranger@evil.com"
    r = app.dispatch(signed(command(user="U_NEW")))
    assert "contact your IT admin" in r.body and be.tickets_created == []


def test_button_by_approver_approves(rig):
    app, be, gw = rig
    r = app.dispatch(signed(button("U_BOSS")))
    assert r.status == 200
    assert be.decisions == [("T_A", "boss@x.com", 3, True)] and gw.updates


def test_button_by_wrong_user_denied(rig):
    app, be, gw = rig
    app.dispatch(signed(button("U_OTHER")))
    assert be.decisions[0][1] == "other@x.com"
    assert gw.updates == [] and gw.ephemerals


def test_button_bad_signature_never_decides(rig):
    app, be, _ = rig
    r = app.dispatch(signed(button("U_BOSS"), secret="nope"))
    assert r.status == 401 and be.decisions == []
