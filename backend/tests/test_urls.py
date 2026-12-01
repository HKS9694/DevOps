import pytest

from app.google import GoogleConfig, GoogleProvider
from app.m365 import M365Config, M365Provider
from app.urls import is_public_https_url

GOOD = ["https://aka.ms/sspr", "https://account.activedirectory.windowsazure.com/passwordreset/", "https://accounts.google.com/signin/recovery?x=1",
        "https://reset.example.co.uk:8443/path?a=b#c", "https://xn--80ak6aa92e.com/reset"]
BAD = ["http://aka.ms/x", "javascript:alert(1)", "https://", "https:///x", "https://localhost/x", "https://127.0.0.1/x", "https://[::1]/x",
       "https://169.254.169.254/latest", "https://10.0.0.5/x", "https://evil.com@aka.ms/x", "https://user:pw@aka.ms/x", "https://aka.ms@evil.com/",
       "https://aka.ms/ x", "https://aka.ms/x\nSet-Cookie:a=b", "https://aka.ms/x\x00", "https://aka.ms/\t", "https://intranet/x", "https://foo.internal/x",
       "https://foo.local/x", "https://api.it-helpdesk-prod.internal:8000/", "https://aka.ms:notaport/x", "https://aka.ms/" + "a" * 2100, "", None, 42]


@pytest.mark.parametrize("url", GOOD)
def test_ordinary_reset_pages_pass(url):
    assert is_public_https_url(url)


@pytest.mark.parametrize("url", BAD)
def test_phishing_style_or_internal_urls_are_refused(url):
    assert not is_public_https_url(url)


def test_both_providers_use_the_validator():
    from app.integrations import ProviderError
    d, c = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
    for bad in ("https://evil.com@aka.ms/x", "https://127.0.0.1/x", "https://aka.ms/ x"):
        with pytest.raises(ProviderError, match="invalid_config:sspr_url"):
            M365Provider(M365Config(d, c, "s", bad))
        with pytest.raises(ProviderError, match="invalid_config:recovery_url"):
            GoogleProvider(GoogleConfig("sa@x.iam.gserviceaccount.com", "-----BEGIN PRIVATE KEY-----", "admin@x.com", bad))
    M365Provider(M365Config(d, c, "s", "https://aka.ms/sspr"))
