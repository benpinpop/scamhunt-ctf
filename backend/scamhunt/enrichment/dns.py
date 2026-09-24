"""Domain liveness via DNS (A / AAAA, following CNAMEs).

Uses dnspython when installed (it's in requirements.txt: gives CNAME detail
and a hard timeout), otherwise the system resolver via getaddrinfo.

    NXDOMAIN, or resolves with no A/AAAA  -> not live (definitive)
    SERVFAIL / timeout                    -> TransientError (retried; a flaky
                                            resolver must not zero a score)
"""
from __future__ import annotations

import socket
from dataclasses import asdict, dataclass, field

from . import TransientError


@dataclass
class DnsResult:
    is_live: bool
    status: str  # resolved | nxdomain | no_address
    records: dict[str, list[str]] = field(default_factory=lambda: {"A": [], "AAAA": [], "CNAME": []})
    resolver: str = ""

    def as_json(self) -> dict:
        return asdict(self)


def check_liveness(domain: str, timeout: float = 5.0) -> DnsResult:
    try:
        import dns.resolver  # noqa: F401
    except ImportError:
        return check_with_getaddrinfo(domain)
    return check_with_dnspython(domain, timeout)


def check_with_dnspython(domain: str, timeout: float = 5.0, resolver=None) -> DnsResult:
    import dns.exception
    import dns.resolver

    res = resolver or dns.resolver.Resolver()
    res.lifetime = timeout
    records: dict[str, list[str]] = {"A": [], "AAAA": [], "CNAME": []}
    transient: Exception | None = None
    for rtype in ("A", "AAAA"):
        try:
            answer = res.resolve(domain, rtype)
        except dns.resolver.NXDOMAIN:
            return DnsResult(False, "nxdomain", records, "dnspython")
        except dns.resolver.NoAnswer:
            continue
        except (dns.resolver.NoNameservers, dns.exception.Timeout) as exc:
            transient = exc
            continue
        records[rtype] = sorted({rr.to_text() for rr in answer})
        chaining = getattr(answer, "chaining_result", None)
        for rrset in getattr(chaining, "cnames", None) or []:
            for rr in rrset:
                target = rr.target.to_text().rstrip(".")
                if target not in records["CNAME"]:
                    records["CNAME"].append(target)
    if records["A"] or records["AAAA"]:
        return DnsResult(True, "resolved", records, "dnspython")
    if transient is not None:
        raise TransientError(f"DNS lookup failed ({type(transient).__name__})")
    return DnsResult(False, "no_address", records, "dnspython")


def check_with_getaddrinfo(domain: str, getaddrinfo=socket.getaddrinfo) -> DnsResult:
    records: dict[str, list[str]] = {"A": [], "AAAA": [], "CNAME": []}
    try:
        infos = getaddrinfo(domain, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        definitive = {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}
        if exc.errno in definitive:
            return DnsResult(False, "nxdomain", records, "getaddrinfo")
        raise TransientError(f"DNS lookup failed ({exc})") from exc
    records["A"] = sorted({info[4][0] for info in infos if info[0] == socket.AF_INET})
    records["AAAA"] = sorted({info[4][0] for info in infos if info[0] == socket.AF_INET6})
    live = bool(records["A"] or records["AAAA"])
    return DnsResult(live, "resolved" if live else "no_address", records, "getaddrinfo")
