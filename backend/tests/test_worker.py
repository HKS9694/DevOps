from app import worker


def test_worker_refuses_to_start_without_redis(monkeypatch, capsys):
    monkeypatch.delenv("REDIS_URL", raising=False)
    assert worker.main() == 1
    assert "REDIS_URL" in capsys.readouterr().err


def test_worker_listens_on_the_default_queue(monkeypatch):
    monkeypatch.setenv("REDIS_URL", "redis://example.invalid:6379/0")
    seen = {}

    class FakeWorker:
        def __init__(self, queues, connection, serializer=None):
            seen["queues"] = [q.name for q in queues]
            seen["serializer"] = serializer

        def work(self, with_scheduler):
            seen["worked"] = True

    class FakeQueue:
        def __init__(self, name, connection, serializer=None):
            self.name = name
            seen["queue_serializer"] = serializer

    import redis
    monkeypatch.setattr(redis.Redis, "from_url", classmethod(lambda cls, url: object()))
    monkeypatch.setattr("rq.Worker", FakeWorker)
    monkeypatch.setattr("rq.Queue", FakeQueue)
    from rq.serializers import JSONSerializer
    assert worker.main() == 0
    assert seen == {"queues": ["default"], "worked": True, "serializer": JSONSerializer, "queue_serializer": JSONSerializer}


def test_the_queue_uses_json_and_a_pickled_payload_is_refused(monkeypatch):
    """Redis is private, but if it were ever written to, job data must never be unpickled."""
    import pickle

    import pytest
    from rq.serializers import JSONSerializer

    from app import queue as q
    seen = {}

    class FakeQueue:
        def __init__(self, name, connection, serializer=None):
            seen["serializer"] = serializer

    import redis
    monkeypatch.setattr(redis.Redis, "from_url", classmethod(lambda cls, url: object()))
    monkeypatch.setattr("rq.Queue", FakeQueue)
    q.RqQueue("redis://example.invalid:6379/0")
    assert seen["serializer"] is JSONSerializer
    assert JSONSerializer.loads(JSONSerializer.dumps({"args": [7]})) == {"args": [7]}
    evil = pickle.dumps(type("X", (), {"__reduce__": lambda self: (print, ("pwned",))})())
    with pytest.raises(Exception):
        JSONSerializer.loads(evil)
