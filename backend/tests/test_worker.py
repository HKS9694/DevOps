from app import worker


def test_worker_refuses_to_start_without_redis(monkeypatch, capsys):
    monkeypatch.delenv("REDIS_URL", raising=False)
    assert worker.main() == 1
    assert "REDIS_URL" in capsys.readouterr().err


def test_worker_listens_on_the_default_queue(monkeypatch):
    monkeypatch.setenv("REDIS_URL", "redis://example.invalid:6379/0")
    seen = {}

    class FakeWorker:
        def __init__(self, queues, connection):
            seen["queues"] = [q.name for q in queues]

        def work(self, with_scheduler):
            seen["worked"] = True

    class FakeQueue:
        def __init__(self, name, connection):
            self.name = name

    import redis
    monkeypatch.setattr(redis.Redis, "from_url", classmethod(lambda cls, url: object()))
    monkeypatch.setattr("rq.Worker", FakeWorker)
    monkeypatch.setattr("rq.Queue", FakeQueue)
    assert worker.main() == 0 and seen == {"queues": ["default"], "worked": True}
