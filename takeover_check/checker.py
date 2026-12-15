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

CNAME chains are followed (bounded, with loop detection): a subdomain
pointing at an intermediate host that in turn CNAMEs to a deleted
service resource is just as takeover-able as a direct CNAME. A body
signature only counts as ``vulnerable`` on a status the service is
documented to serve its unclaimed-resource page with (error statuses
by default), so a live page merely quoting the signature text is not
a false positive; likewise a 5xx with no signature is inconclusive
(``unknown``), not proof the resource is claimed.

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


# Real chains are short; the bound only guards against resolver loops
# and pathological zones, it is not a detection limit in practice.
MAX_CNAME_CHAIN = 8


def resolve_cname_chain(subdomain: str, resolver,
                        fingerprints: List[Fingerprint]):
    """Follow the CNAME chain from ``subdomain``.

    Returns ``(chain, entry)`` where ``chain`` is the list of CNAME
    targets in order (empty when the subdomain has no CNAME) and
    ``entry`` is the matched fingerprint for the first target that
    belongs to a known service, or ``None``. Following stops at the
    first known service (its target is what an attacker would claim),
    at a host with no further CNAME, on a loop, or after
    ``MAX_CNAME_CHAIN`` hops.
    """
    chain: List[str] = []
    seen = {subdomain.rstrip(".").lower()}
    current = subdomain
    for _ in range(MAX_CNAME_CHAIN):
        target = resolver.cname(current)
        if not target:
            break
        chain.append(target)
        entry = match_service(target, fingerprints)
        if entry is not None:
            return chain, entry
        normalised = target.rstrip(".").lower()
        if normalised in seen:
            break  # CNAME loop: further hops would repeat forever
        seen.add(normalised)
        current = target
    return chain, None


def check_subdomain(subdomain: str, resolver,
                    http_get_fn: HttpGetFn,
                    fingerprints: List[Fingerprint]) -> Result:
    chain, entry = resolve_cname_chain(subdomain, resolver, fingerprints)
    if not chain:
        return Result(subdomain, None, None, "unknown",
                      "No CNAME record found for this subdomain.",
                      REMEDIATION_UNKNOWN)

    cname = chain[-1]
    via = (f" (via CNAME chain {' -> '.join(chain)})"
           if len(chain) > 1 else "")
    if entry is None:
        return Result(subdomain, cname, None, "unknown",
                      f"CNAME points to {cname}{via}, which does not match "
                      "any known takeover-prone service in the dataset.",
                      REMEDIATION_UNKNOWN)

    if not resolver.resolves(cname):
        if entry.nxdomain_vulnerable:
            return Result(
                subdomain, cname, entry.service, "vulnerable",
                f"CNAME target {cname}{via} ({entry.service}) no longer resolves "
                "(NXDOMAIN). The name can be registered by an attacker.",
                REMEDIATION_VULNERABLE)
        return Result(
            subdomain, cname, entry.service, "unknown",
            f"CNAME target {cname}{via} ({entry.service}) does not resolve, but "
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
    matched = entry.match_response(status, body)
    if matched:
        return Result(
            subdomain, cname, entry.service, "vulnerable",
            f"{entry.service} returned its unclaimed-resource signature "
            f"(HTTP {status}){via}: \"{matched}\"",
            REMEDIATION_VULNERABLE)

    quoted = entry.match_body(body)
    if quoted:
        # The signature text is present but served with a status the
        # service does not use for unclaimed resources (e.g. a live
        # 200 page quoting "No such app"). That is not proof of a
        # takeover -- and not proof the resource is claimed either.
        return Result(
            subdomain, cname, entry.service, "unknown",
            f"CNAME points to {entry.service}{via} and the response "
            f"(HTTP {status}) contains the unclaimed-resource signature "
            f"\"{quoted}\", but {entry.service} does not serve that "
            "page with this status, so it may be quoted or custom "
            "content on a claimed resource -- verify manually.",
            REMEDIATION_UNKNOWN)

    if status >= 500:
        # A server error with no signature proves neither that the
        # resource exists nor that it was deleted.
        return Result(
            subdomain, cname, entry.service, "unknown",
            f"CNAME points to {entry.service}{via} but the service "
            f"returned HTTP {status} without an unclaimed-resource "
            "signature, so whether the resource still exists cannot "
            "be confirmed.",
            REMEDIATION_UNKNOWN)

    return Result(
        subdomain, cname, entry.service, "claimed",
        f"CNAME points to {entry.service}{via} and the service responds "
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
