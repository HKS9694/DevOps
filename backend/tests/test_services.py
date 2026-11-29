import pytest
from sqlalchemy import select

from app import models as m
from app import services
from app.integrations import FakeIdentityProvider
from tests.conftest import make_tenant


def test_services_without_http(client, Session):
    make_tenant(client, "A")
    with Session() as db:
        emp = db.scalar(select(m.User).where(m.User.email == "emp@x.com"))
        boss = db.scalar(select(m.User).where(m.User.email == "boss@x.com"))
        provider = FakeIdentityProvider()
        t = services.create_ticket(db, emp, "forgot my password")
        assert t["status"] == "waiting_approval"
        with pytest.raises(services.ServiceError) as e:
            services.decide_action(db, emp, t["approval_action_id"], True, lambda db, tid: provider)
        assert e.value.status_code == 403 and provider.sent == []
        r = services.decide_action(db, boss, t["approval_action_id"], True, lambda db, tid: provider)
        assert r["status"] == "done" and provider.sent == ["emp@x.com"]
