"""Subdomain takeover classification logic.

For each subdomain the checker resolves its CNAME, matches the target
against the bundled fingerprint dataset, and then classifies it:

- ``vulnerable`` — the CNAME points at a takeover-prone service AND the
  service answers with its "resource deleted" signature (or the CNAME
  target no longer resolves for services where that alone is the signal);
- ``claimed`` — the CNAME points at a known service that responds
  normally, i.e. the resource still exists;
- ``unknown`` — no CNAME, an unrecognised target, or an inconclusive
  result that needs manual review.

DNS and HTTP are injectable callables so the classifier is fully testable
offline with mocked resolution and responses.
"""

from __future__ import annotations

import socket
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

try:
    import dns.exception
    import dns.resolver
    _HAS_DNSPYTHON = True
except ImportError:  # pragma: no cover - exercised by the fallback tests
    dns = None  # type: ignore[assignment]
    _HAS_DNSPYTHON = False

from .fingerprints import Fingerprint, load_fingerprints, match_service

HttpGetFn = Callable[[str], Tuple[int, str]]


class SystemResolver:
    """DNS resolution.

    ``cname()`` performs a real CNAME query (dnspython) instead of relying
    on ``socket.gethostbyname_ex()`` aliases: the stdlib resolver only
    exposes aliases it happens to see while resolving an A/AAAA record,
    so CNAMEs it hides are missed or misreported. If dnspython is
    unavailable, or the query itself fails at the transport level
    (timeout, no nameserver answering), it falls back to the stdlib
    aliases as a best-effort answer rather than failing outright. A
    definitive "no such record" answer (NoAnswer / NXDOMAIN) is trusted
    and returns ``None`` without falling back.
    """

    def cname(self, host: str) -> Optional[str]:
        name = host.rstrip(".")
        if _HAS_DNSPYTHON:
            try:
                answers = dns.resolver.resolve(name, "CNAME")
                target = answers[0].target.to_text().rstrip(".")
                return target or None
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN,
                    UnicodeError):
                return None
            except Exception:
                pass  # transport failure: fall through to stdlib fallback
        try:
            _, aliases, _ = socket.gethostbyname_ex(name)
        except (socket.gaierror, UnicodeError):
            return None
        return aliases[0] if aliases else None

    def resolves(self, host: str) -> bool:
        try:
            socket.getaddrinfo(host.rstrip("."), None)
            return True
        except (socket.gaierror, UnicodeError):
            return False


def http_get(host: str, timeout: int = 10) -> Tuple[int, str]:
    """Fetch https://<host>/, falling back to http://, return (status, body).

    HTTPS is tried first: an HTTPS-only service answers nothing on plain
    HTTP, so an HTTP-only fetch returns status 0 and the classifier would
    wrongly report the resource as "claimed". (0, '') only when both
    schemes fail. An HTTP error status (e.g. 404) is a real answer from
    the service, so it is returned immediately without falling back.
    """
    for scheme in ("https", "http"):
        req = urllib.request.Request(
            f"{scheme}://{host}/",
            headers={"User-Agent": "takeover-check/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read(8192).decode("utf-8", errors="replace")
                return resp.status, body
        except urllib.error.HTTPError as exc:
            body = exc.read(8192).decode("utf-8", errors="replace") if exc.fp else ""
            return exc.code, body
        except Exception:
            continue  # transport failure on this scheme: try the next one
    return 0, ""


@dataclass
class Result:
    subdomain: str
    cname: Optional[str]
    service: Optional[str]
    status: str  # vulnerable | claimed | unknown
    evidence: str
    remediation: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "subdomain": self.subdomain,
            "cname": self.cname,
            "service": self.service,
            "status": self.status,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


REMEDIATION_VULNERABLE = (
    "Remove the dangling DNS record immediately, or re-create the resource "
    "on the service under your own account. Audit DNS for other records "
    "pointing at the same service."
)
REMEDIATION_CLAIMED = (
    "No action needed — the service resource still exists. Re-check if the "
    "resource is ever deleted."
)
REMEDIATION_UNKNOWN = (
    "Review manually: confirm the CNAME target is still in use, and remove "
    "the record if the service is no longer used."
)


def check_subdomain(subdomain: str, resolver,
                    http_get_fn: HttpGetFn,
                    fingerprints: List[Fingerprint]) -> Result:
    cname = resolver.cname(subdomain)
    if not cname:
        return Result(subdomain, None, None, "unknown",
                      "No CNAME record found for this subdomain.",
                      REMEDIATION_UNKNOWN)

    entry = match_service(cname, fingerprints)
    if entry is None:
        return Result(subdomain, cname, None, "unknown",
                      f"CNAME points to {cname}, which does not match any "
                      "known takeover-prone service in the dataset.",
                      REMEDIATION_UNKNOWN)

    if not resolver.resolves(cname):
        if entry.nxdomain_vulnerable:
            return Result(
                subdomain, cname, entry.service, "vulnerable",
                f"CNAME target {cname} ({entry.service}) no longer resolves "
                "(NXDOMAIN). The name can be registered by an attacker.",
                REMEDIATION_VULNERABLE)
        return Result(
            subdomain, cname, entry.service, "unknown",
            f"CNAME target {cname} ({entry.service}) does not resolve, but "
            "this service is not normally claimable via NXDOMAIN alone — "
            "verify manually.",
            REMEDIATION_UNKNOWN)

    status, body = http_get_fn(subdomain)
    if status == 0:
        # http_get() returns 0 only when both HTTPS and HTTP failed: the
        # service never answered at all, so "claimed" would be a lie.
        # Inconclusive — the resource may or may not still exist.
        return Result(
            subdomain, cname, entry.service, "unknown",
            f"CNAME points to {entry.service} but the service could not "
            "be reached (HTTP probe returned status 0 — both HTTPS and "
            "HTTP failed), so it cannot be confirmed that the resource "
            "still exists.",
            REMEDIATION_UNKNOWN)
    matched = entry.match_body(body)
    if matched:
        return Result(
            subdomain, cname, entry.service, "vulnerable",
            f"{entry.service} returned its unclaimed-resource signature "
            f"(HTTP {status}): \"{matched}\"",
            REMEDIATION_VULNERABLE)

    return Result(
        subdomain, cname, entry.service, "claimed",
        f"CNAME points to {entry.service} and the service responds "
        f"(HTTP {status}) without an unclaimed-resource signature.",
        REMEDIATION_CLAIMED)


def check_subdomains(subdomains: List[str], resolver=None,
                     http_get_fn: Optional[HttpGetFn] = None,
                     fingerprints: Optional[List[Fingerprint]] = None
                     ) -> List[Result]:
    if resolver is None:
        resolver = SystemResolver()
    if http_get_fn is None:
        http_get_fn = http_get
    if fingerprints is None:
        fingerprints = load_fingerprints()
    return [check_subdomain(sub, resolver, http_get_fn, fingerprints)
            for sub in subdomains]
