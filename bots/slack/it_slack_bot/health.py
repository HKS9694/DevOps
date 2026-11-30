"""A tiny health endpoint for the container platform. The Slack HTTP server has no health route, and
"the port is open" does not prove the notification poller is alive, so this one reports both: it
answers 200 only while the poller has run recently."""
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STALE_SECONDS = 120


class Heartbeat:
    def __init__(self, clock=time.monotonic):
        self._clock, self._last = clock, clock()
        self._lock = threading.Lock()

    def beat(self) -> None:
        with self._lock:
            self._last = self._clock()

    def healthy(self) -> bool:
        with self._lock:
            return self._clock() - self._last < STALE_SECONDS


def make_server(heartbeat: Heartbeat, port: int, host: str = "0.0.0.0") -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            ok = self.path == "/healthz" and heartbeat.healthy()
            code = 200 if ok else (404 if self.path != "/healthz" else 503)
            body = b'{"ok": true}' if ok else b'{"ok": false}'
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):   # no access log noise
            pass

    return ThreadingHTTPServer((host, port), Handler)
