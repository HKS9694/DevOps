from app.breach import Breach, BreachSourceError


class FakeBreachSource:
    """Scripted breach data; records every lookup (so tests can prove what was NOT asked)."""

    def __init__(self):
        self.by_email: dict[str, list[Breach]] = {}
        self.by_domain: dict[str, dict[str, list[str]]] = {}
        self.details: dict[str, Breach] = {}
        self.fail: str | None = None
        self.fail_emails: dict[str, str] = {}
        self.email_calls: list[str] = []
        self.domain_calls: list[str] = []

    def _maybe_fail(self):
        if self.fail:
            raise BreachSourceError(self.fail)

    def lookup_email(self, email):
        self.email_calls.append(email)
        self._maybe_fail()
        if email.lower() in self.fail_emails:
            raise BreachSourceError(self.fail_emails[email.lower()])
        return list(self.by_email.get(email.lower(), []))

    def lookup_domain(self, domain):
        self.domain_calls.append(domain)
        self._maybe_fail()
        return dict(self.by_domain.get(domain, {}))

    def breach_details(self, name):
        self._maybe_fail()
        if name not in self.details:
            raise BreachSourceError("not_found")
        return self.details[name]
