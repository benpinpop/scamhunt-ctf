import pytest

from scamhunt.validation.domains import DomainError, apex_of, export_url, normalize_site_url, refang


@pytest.mark.parametrize("raw, domain", [
    ("https://www.Example-Scam.com/login?next=/x#frag", "example-scam.com"),
    ("example-scam.com", "example-scam.com"),
    ("http://user:pass@Scam.example.org:8443/path", "scam.example.org"),
    ("hxxps://evil[.]example[.]com/claim", "evil.example.com"),
    ("hxxp://evil(.)io", "evil.io"),
    ("https://airdrop.www.example.com", "airdrop.www.example.com"),  # only a leading www. is stripped
    ("https://www.com", "www.com"),                                   # www. + TLD stays intact
    ("https://example.com.", "example.com"),
    ("//free-gift.pages.dev", "free-gift.pages.dev"),
    ("example.com:8080/login", "example.com"),
    ("https://xn--80ak6aa92e.com", "xn--80ak6aa92e.com"),
    ("https://аррӏе.com", "xn--80ak6aa92e.com"),                      # Cyrillic homoglyphs -> punycode
    ("HTTPS://BÜCHER.DE/", "xn--bcher-kva.de"),
    ("https://under_score.example.com", "under_score.example.com"),
])
def test_normalization(raw, domain):
    assert normalize_site_url(raw).domain == domain


def test_display_is_unicode():
    assert normalize_site_url("https://аррӏе.com").display == "аррӏе.com"


def test_site_url_kept_as_entered():
    assert normalize_site_url("  hxxps://evil[.]com/x  ").site_url == "hxxps://evil[.]com/x"


@pytest.mark.parametrize("raw, fragment", [
    ("", "Enter"),
    ("ftp://example.com", "http"),
    ("javascript:alert(1)", "http"),
    ("mailto:x@example.com", "http"),
    ("data:text/html,hi", "http"),
    ("https://192.168.1.10/login", "IP address"),
    ("http://[2001:db8::1]/", "IP address"),
    ("localhost", "full domain"),
    ("https://exa mple.com", "spaces"),
    ("https://-bad-.com", "invalid characters"),
    ("https://example.c0m", "invalid characters"),
    ("https://" + "a" * 64 + ".com", "invalid characters"),
    ("https://example.com/" + "x" * 2100, "2048"),
])
def test_rejections(raw, fragment):
    with pytest.raises(DomainError) as exc:
        normalize_site_url(raw)
    assert fragment in str(exc.value)


@pytest.mark.parametrize("domain, apex", [
    ("scam.example.com", "example.com"),
    ("login.bank-secure.co.uk", "bank-secure.co.uk"),
    ("example.com.au", "example.com.au"),
    ("a.b.c.example.org", "example.org"),
    ("free-gift.pages.dev", "pages.dev"),
])
def test_apex(domain, apex):
    assert apex_of(domain) == apex


def test_refang_and_export_url():
    assert refang("hxxps://evil[.]com[/]x") == "https://evil.com/x"
    assert export_url("evil[.]com/claim") == "https://evil.com/claim"
    assert export_url("http://evil.com") == "http://evil.com"
