import threading
import urllib.error
import urllib.request

from it_slack_bot.health import STALE_SECONDS, Heartbeat, make_server


def get(port, path):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def test_heartbeat_goes_stale_and_recovers():
    now = [1000.0]
    hb = Heartbeat(clock=lambda: now[0])
    assert hb.healthy()
    now[0] += STALE_SECONDS + 1
    assert not hb.healthy()
    hb.beat()
    assert hb.healthy()


def test_health_server_reports_the_poller_and_nothing_else():
    now = [0.0]
    hb = Heartbeat(clock=lambda: now[0])
    srv = make_server(hb, 0, "127.0.0.1")
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        assert get(port, "/healthz") == (200, b'{"ok": true}')
        assert get(port, "/")[0] == 404 and get(port, "/slack/events")[0] == 404
        now[0] += STALE_SECONDS + 1
        assert get(port, "/healthz") == (503, b'{"ok": false}')
    finally:
        srv.shutdown()
        srv.server_close()
