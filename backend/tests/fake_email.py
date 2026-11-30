from app.emailer import EmailError


class FakeEmailSender:
    def __init__(self):
        self.sent: list[tuple[str, str, str]] = []
        self.fail: str | None = None

    def send(self, to, subject, body):
        if self.fail:
            raise EmailError(self.fail)
        self.sent.append((to, subject, body))
