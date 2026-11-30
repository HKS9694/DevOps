from app.compliance.evidence import ScanUnavailable, StoreError


class MemoryStore:
    def __init__(self):
        self.objects: dict[str, bytes] = {}
        self.fail_put = self.fail_delete = False

    def put(self, key, data):
        if self.fail_put:
            raise StoreError("unavailable")
        self.objects[key] = data

    def get(self, key):
        if key not in self.objects:
            raise StoreError("not_found")
        return self.objects[key]

    def delete(self, key):
        if self.fail_delete:
            raise StoreError("unavailable")
        self.objects.pop(key, None)


class FakeScanner:
    """Reports anything containing EICAR-TEST as infected."""

    def __init__(self):
        self.down = False
        self.scanned: list[int] = []

    def scan(self, data):
        if self.down:
            raise ScanUnavailable
        self.scanned.append(len(data))
        return b"EICAR-TEST" not in data
