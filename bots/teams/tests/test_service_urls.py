import pytest

from it_teams_bot.service_urls import clean_service_url

# The backend has its own copy of these rules (it validates before storing); both must agree.
ACCEPT = [
    ("https://smba.trafficmanager.net/emea/", "https://smba.trafficmanager.net/emea"),
    ("https://SMBA.TrafficManager.net/amer", "https://smba.trafficmanager.net/amer"),
    ("https://smba.trafficmanager.net:443/in/", "https://smba.trafficmanager.net/in"),
    ("https://smba.infra.gcc.teams.microsoft.com/teams", "https://smba.infra.gcc.teams.microsoft.com/teams"),
    ("https://smba.infra.gov.teams.microsoft.us/", "https://smba.infra.gov.teams.microsoft.us"),
]
REJECT = [
    "http://smba.trafficmanager.net/emea/", "https://evil.example/emea/",
    "https://smba.trafficmanager.net.evil.example/", "https://evil.example/smba.trafficmanager.net/",
    "https://smba.trafficmanager.net@evil.example/", "https://user:pw@smba.trafficmanager.net/",
    "https://smba.trafficmanager.net:8443/", "https://127.0.0.1/", "https://localhost/",
    "https://[::1]/", "https://169.254.169.254/latest", "https://smba.trafficmanager.net/../admin",
    "https://smba.trafficmanager.net/a?x=1", "https://smba.trafficmanager.net/a#x",
    "https://smba.trafficmanager.net/a b", "https://smba.trafficmanager.net/\n",
    "ftp://smba.trafficmanager.net/", "", "//smba.trafficmanager.net/",
    "https://smba.trafficmanager.net/" + "a" * 300, None, 123,
]


@pytest.mark.parametrize("url,expected", ACCEPT)
def test_accepts_known_teams_hosts(url, expected):
    assert clean_service_url(url) == expected


@pytest.mark.parametrize("url", REJECT)
def test_rejects_everything_else(url):
    assert clean_service_url(url) is None


def test_extra_hosts_come_from_configuration_only(monkeypatch):
    assert clean_service_url("https://smba.example.org/x") is None
    monkeypatch.setenv("TEAMS_SERVICE_URL_HOSTS", "smba.example.org")
    assert clean_service_url("https://smba.example.org/x") == "https://smba.example.org/x"
