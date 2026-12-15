"""Bundled fingerprint dataset of dangling-service signatures.

The dataset follows the conventions of public subdomain-takeover research
(notably the community-maintained "Can I take over XYZ" catalogue): each
entry names a service, the CNAME suffixes that point at it, the HTTP body
signature the service returns when the underlying resource has been
deleted, and whether a non-resolving (NXDOMAIN) CNAME target is itself a
takeover signal for that service.

False-positive guard: a body signature alone is not always proof. Some
signatures are short, generic phrases ("No such app", "There's nothing
here.") that a live site can legitimately serve on a successful (2xx)
page -- quoting the phrase, or as a custom error page of a claimed
resource. So by default a signature only counts as ``vulnerable`` on an
HTTP error status (4xx/5xx), which is how the documented
unclaimed-resource pages for almost every service in the dataset are
served. The few services whose unclaimed page is documented to be
served with a success status list those statuses explicitly in
``vulnerable_statuses``.
"""

from __future__ import annotations

import html
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

DATA_FILE = Path(__file__).parent / "data" / "fingerprints.json"

# A signature shorter than this is too generic to distinguish an
# unclaimed-resource page from ordinary page content.
MIN_FINGERPRINT_LEN = 8

_WHITESPACE = re.compile(r"\s+")
_CURLY_QUOTES = {"\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"'}


def normalise_body(text: str) -> str:
    """Normalise a response body (or a fingerprint) for matching.

    Services do not always serve their signature byte-for-byte as
    documented: apostrophes arrive as typographic quotes or HTML
    entities (``isn&rsquo;t``) and line breaks / indentation split
    phrases. Unescaping entities, folding curly quotes to ASCII and
    collapsing whitespace makes the match robust to those cosmetic
    differences without loosening it to fuzzy matching.
    """
    text = html.unescape(text)
    for curly, ascii_quote in _CURLY_QUOTES.items():
        text = text.replace(curly, ascii_quote)
    return _WHITESPACE.sub(" ", text)


@dataclass
class Fingerprint:
    service: str
    cname_suffixes: List[str]
    http_fingerprints: List[str]
    nxdomain_vulnerable: bool
    notes: str = ""
    # HTTP statuses on which a body signature counts as proof of an
    # unclaimed resource. Empty means "any error status (400-599)".
    vulnerable_statuses: List[int] = field(default_factory=list)

    def matched_suffix_length(self, cname: str) -> int:
        """Length of the longest CNAME suffix matching ``cname``, or 0.

        Label-boundary suffix match: 'user.github.io' matches
        'github.io', and 'bucket.s3-website-us-east-1.amazonaws.com'
        matches the partial label 's3-website', while 'notgithub.io'
        matches neither -- and neither does 'user.github.io.evil.com':
        the suffix must end the hostname, or continue the same label
        with a hyphen.
        """
        target = cname.rstrip(".").lower()
        best = 0
        for suffix in self.cname_suffixes:
            suffix = suffix.lower()
            if target == suffix or target.endswith("." + suffix):
                best = max(best, len(suffix))
            # Partial-label suffix (e.g. 's3-website'): the suffix is the
            # start of a longer label, continued with a hyphen. A dot
            # after the suffix would mean another label follows, so it
            # must not match. Hyphen continuation is only allowed for
            # dotless (partial-label) suffixes: a dotted suffix such as
            # 'github.io' is a complete domain suffix, so
            # 'x.github.io-attacker.com' must not match either.
            elif "." not in suffix and ("." + suffix + "-") in target:
                best = max(best, len(suffix))
        return best

    def matches_cname(self, cname: str) -> bool:
        return self.matched_suffix_length(cname) > 0

    def match_body(self, body: str) -> Optional[str]:
        """Return the matched HTTP fingerprint string, if any.

        Matching is done on the normalised body (see
        :func:`normalise_body`); the fingerprint is returned exactly as
        written in the dataset, for use as evidence.
        """
        normalised = normalise_body(body)
        for fingerprint in self.http_fingerprints:
            if normalise_body(fingerprint) in normalised:
                return fingerprint
        return None

    def status_allows_vulnerable(self, status: int) -> bool:
        """Whether a body signature served with ``status`` is proof.

        Explicit ``vulnerable_statuses`` win; otherwise only error
        statuses count, so a signature quoted on a live 200 page is
        not reported as a takeover.
        """
        if self.vulnerable_statuses:
            return status in self.vulnerable_statuses
        return 400 <= status <= 599

    def match_response(self, status: int, body: str) -> Optional[str]:
        """Matched fingerprint if the response proves an unclaimed
        resource, else ``None`` (including a signature served with a
        status that does not allow a vulnerable verdict)."""
        if not self.status_allows_vulnerable(status):
            return None
        return self.match_body(body)


def _validate(fingerprints: List[Fingerprint]) -> None:
    """Reject a malformed dataset loudly instead of misclassifying.

    A duplicated suffix across two services would make the verdict
    depend on dataset order, and an empty/generic signature would
    match ordinary pages -- both are dataset bugs, not findings.
    """
    services = set()
    suffix_owner = {}
    for entry in fingerprints:
        if not entry.service or entry.service in services:
            raise ValueError(
                f"duplicate or empty service name: {entry.service!r}")
        services.add(entry.service)
        if not entry.cname_suffixes:
            raise ValueError(f"{entry.service}: no cname_suffixes")
        for suffix in entry.cname_suffixes:
            if (not suffix or suffix != suffix.lower()
                    or any(c in suffix for c in "/: \t")
                    or suffix.startswith(".") or suffix.endswith(".")):
                raise ValueError(
                    f"{entry.service}: malformed CNAME suffix {suffix!r}")
            owner = suffix_owner.setdefault(suffix, entry.service)
            if owner != entry.service:
                raise ValueError(
                    f"CNAME suffix {suffix!r} claimed by both "
                    f"{owner} and {entry.service}")
        for fingerprint in entry.http_fingerprints:
            if len(fingerprint.strip()) < MIN_FINGERPRINT_LEN:
                raise ValueError(
                    f"{entry.service}: HTTP fingerprint too short/generic: "
                    f"{fingerprint!r}")
        if not entry.http_fingerprints and not entry.nxdomain_vulnerable:
            raise ValueError(
                f"{entry.service}: not detectable (no HTTP fingerprint "
                "and NXDOMAIN is not a signal)")
        for status in entry.vulnerable_statuses:
            if not isinstance(status, int) or not 100 <= status <= 599:
                raise ValueError(
                    f"{entry.service}: invalid vulnerable status {status!r}")


def load_fingerprints(path: Optional[Path] = None) -> List[Fingerprint]:
    with open(path or DATA_FILE, "r", encoding="utf-8") as handle:
        raw = json.load(handle)
    fingerprints = [Fingerprint(**entry) for entry in raw]
    _validate(fingerprints)
    return fingerprints


def match_service(cname: str,
                  fingerprints: List[Fingerprint]) -> Optional[Fingerprint]:
    """Best-matching service for a CNAME target.

    When suffixes overlap (e.g. a specific 'blob.core.windows.net'
    versus a broader suffix), the longest -- most specific -- suffix
    wins, so the verdict never depends on dataset ordering.
    """
    best: Optional[Fingerprint] = None
    best_length = 0
    for fingerprint in fingerprints:
        length = fingerprint.matched_suffix_length(cname)
        if length > best_length:
            best, best_length = fingerprint, length
    return best
