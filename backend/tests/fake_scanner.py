from app.watchdog.scanner import RawFinding, ScanError


class FakeScanRunner:
    def __init__(self, results=None):
        self.results: list[RawFinding] = results or []
        self.fail: str | None = None
        self.calls: list[tuple[dict, list[str], list[str]]] = []

    def run(self, env, regions, checks):
        self.calls.append((dict(env), list(regions), list(checks)))
        if self.fail:
            raise ScanError(self.fail)
        return list(self.results)
