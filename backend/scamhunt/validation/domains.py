"""Site URL -> normalized domain (stdlib only).

Rules: accept defanged notation (hxxps://evil[.]example), http/https only,
strip scheme, credentials, port, path, query, fragment and a single leading
"www.", lowercase, IDNA-encode internationalized names (so homoglyph domains
dedupe on their punycode form), and reject IP addresses.

Dedup happens on the full hostname (minus www.), so two different
subdomains of a free host (a.pages.dev, b.pages.dev) are different sites.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_URL_LENGTH = 2048

_DEFANG = (
    (re.compile(r"^hxxp(s?)://", re.I), r"http\1://"),
    (re.compile(r"^fxp://", re.I), "ftp://"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.I), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[/\]"), "/"),
)
# "javascript:", "data:", "mailto:" … (a colon NOT followed by a port number)
_OTHER_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*:(?!\d)", re.I)
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")

# Common multi-label public suffixes, for deriving the registrable ("apex")
# domain used by the RDAP/WHOIS fallback. Deliberately small: URLScan
# reports apex-domain age itself, so this only matters for the fallback.
_MULTI_LABEL_SUFFIXES = frozenset("""
co.uk org.uk ac.uk gov.uk me.uk ltd.uk plc.uk net.uk sch.uk
com.au net.au org.au edu.au gov.au id.au co.nz net.nz org.nz govt.nz
co.jp ne.jp or.jp ac.jp go.jp co.kr or.kr ne.kr go.kr
com.br net.br org.br gov.br com.cn net.cn org.cn gov.cn com.hk net.hk org.hk
com.tw net.tw org.tw com.sg net.sg org.sg com.my net.my org.my com.ph net.ph
com.vn net.vn co.id or.id web.id co.in net.in org.in firm.in gen.in ind.in
co.za org.za net.za com.mx org.mx com.ar com.co com.pe com.ve com.ec com.uy
com.tr net.tr org.tr com.ua net.ua org.ua com.pl net.pl org.pl co.il org.il
com.eg com.sa net.sa com.ng co.ke com.pk com.bd co.th in.th com.kh com.np
com.ru org.ru net.ru com.es com.pt com.gr com.cy com.mt co.at or.at
""".split())


class DomainError(ValueError):
    """User-facing reason a site URL was rejected."""


@dataclass(frozen=True)
class NormalizedSite:
    site_url: str       # as entered (trimmed)
    domain: str         # normalized hostname (A-label)
    apex_domain: str    # registrable domain (best effort)
    display: str        # Unicode form for display

    @property
    def export_url(self) -> str:
        return export_url(self.site_url)


def refang(text: str) -> str:
    for pattern, replacement in _DEFANG:
        text = pattern.sub(replacement, text)
    return text


def export_url(raw: str) -> str:
    """The submitted URL, refanged and with a scheme — for JSON exports."""
    url = refang(raw.strip())
    return url if "://" in url else "https://" + url


def apex_of(domain: str) -> str:
    labels = domain.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _to_unicode(domain: str) -> str:
    try:
        return domain.encode("ascii").decode("idna")
    except UnicodeError:
        return domain


def normalize_site_url(raw: str | None) -> NormalizedSite:
    site_url = (raw or "").strip()
    if not site_url:
        raise DomainError("Enter the scam site's URL.")
    if len(site_url) > MAX_URL_LENGTH:
        raise DomainError(f"URLs are limited to {MAX_URL_LENGTH} characters.")
    if any(ch.isspace() for ch in site_url):
        raise DomainError("The URL contains spaces.")

    url = refang(site_url)
    if "://" not in url:
        if _OTHER_SCHEME_RE.match(url):
            raise DomainError("Only http:// and https:// sites can be submitted.")
        url = "http://" + url.lstrip("/")
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
    except ValueError as exc:
        raise DomainError("That doesn't look like a valid URL.") from exc
    if parts.scheme.lower() not in ("http", "https"):
        raise DomainError("Only http:// and https:// sites can be submitted.")
    host = host.rstrip(".")
    if not host:
        raise DomainError("That URL has no domain name.")

    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    else:
        raise DomainError("Submit the site's domain name, not an IP address.")

    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise DomainError("That internationalized domain name is not valid.") from exc
    host = host.lower()

    if host.startswith("www.") and host.count(".") >= 2:
        host = host[4:]

    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2:
        raise DomainError("Enter a full domain name such as scam-site.com.")
    if not all(_LABEL_RE.match(label) for label in labels[:-1]) or not _TLD_RE.match(labels[-1]):
        raise DomainError("That domain name contains invalid characters.")

    return NormalizedSite(site_url=site_url, domain=host, apex_domain=apex_of(host), display=_to_unicode(host))
