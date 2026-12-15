"""False-positive guards, CNAME chains and the expanded dataset.

All DNS/HTTP is mocked with fixtures -- no live probing. Fingerprints
are the documented unclaimed-resource signatures from the public
"Can I take over XYZ" catalogue conventions.
"""

import json

import pytest

from takeover_check import checker
from takeover_check.fingerprints import (
    Fingerprint,
    load_fingerprints,
    match_service,
    normalise_body,
)

FPS = load_fingerprints()


class FakeResolver:
    def __init__(self, cnames=None, resolving=None):
        self.cnames = cnames or {}
        self.resolving = resolving or {}
        self.queries = []

    def cname(self, host):
        self.queries.append(host)
        return self.cnames.get(host)

    def resolves(self, host):
        return self.resolving.get(host.rstrip("."), True)


def http_returning(body, status=404):
    def _get(host):
        return status, body
    return _get


def check(sub, resolver, http_fn):
    return checker.check_subdomain(sub, resolver, http_fn, FPS)


# --- expanded dataset: documented fingerprints ------------------------------

@pytest.mark.parametrize("cname,body,service", [
    ("oldblog.wordpress.com", "Do you want to register oldblog.wordpress.com?",
     "WordPress.com"),
    ("help.zendesk.com", "Help Center Closed", "Zendesk"),
    ("docs.readme.io", "Project doesnt exist... yet!", "ReadMe"),
    ("proxy-ssl.webflow.com",
     "The page you are looking for doesn't exist or has been moved",
     "Webflow"),
    ("promo.unbouncepages.com",
     "The requested URL was not found on this server", "Unbounce"),
    ("site.acquia-sites.com",
     "The site you are looking for could not be found", "Acquia"),
    ("docs.helpscoutdocs.com",
     "No settings were found for this company", "Help Scout Docs"),
    ("ext-cust.squarespace.com", "No Such Account", "Squarespace"),
    ("support.freshdesk.com", "There is no helpdesk here", "Freshdesk"),
])
def test_new_service_unclaimed_is_vulnerable(cname, body, service):
    resolver = FakeResolver({"sub.example.com": cname})
    result = check("sub.example.com", resolver, http_returning(body))
    assert result.status == "vulnerable"
    assert result.service == service


def test_elastic_beanstalk_dangling_cname_is_vulnerable():
    resolver = FakeResolver(
        {"app.example.com": "old-env.elasticbeanstalk.com"},
        resolving={"old-env.elasticbeanstalk.com": False})
    result = check("app.example.com", resolver, http_returning("", 0))
    assert result.status == "vulnerable"
    assert result.service == "AWS Elastic Beanstalk"


@pytest.mark.parametrize("cname", [
    "old.cloudapp.azure.com",
    "old.azureedge.net",
    "old.blob.core.windows.net",
    "old.azure-api.net",
])
def test_azure_additional_suffixes_match(cname):
    assert match_service(cname, FPS).service == "Microsoft Azure"


def test_dataset_now_covers_25_services():
    assert len(FPS) == 25


# --- false-positive guard: signature needs a plausible status ---------------

def test_signature_quoted_on_live_200_page_is_not_vulnerable():
    """A claimed Heroku app whose page merely quotes 'No such app'
    (docs, a blog post) must not be reported as a takeover."""
    resolver = FakeResolver({"app.example.com": "x.herokudns.com"})
    result = check("app.example.com", resolver, http_returning(
        "<html>Fixing the Heroku 'No such app' error</html>", 200))
    assert result.status == "unknown"
    assert result.service == "Heroku"
    assert "verify manually" in result.evidence


def test_signature_on_redirect_status_is_not_vulnerable():
    resolver = FakeResolver({"blog.example.com": "user.github.io"})
    result = check("blog.example.com", resolver, http_returning(
        "There isn't a GitHub Pages site here.", 301))
    assert result.status == "unknown"


@pytest.mark.parametrize("cname,body,service", [
    ("oldblog.wordpress.com", "Do you want to register oldblog.wordpress.com?",
     "WordPress.com"),
    ("help.zendesk.com", "Help Center Closed", "Zendesk"),
])
def test_documented_200_unclaimed_pages_still_vulnerable(cname, body, service):
    """WordPress.com/Zendesk serve their unclaimed page with 200, so
    those entries explicitly allow it -- the guard is per-service."""
    resolver = FakeResolver({"sub.example.com": cname})
    result = check("sub.example.com", resolver, http_returning(body, 200))
    assert result.status == "vulnerable"
    assert result.service == service


def test_server_error_without_signature_is_unknown_not_claimed():
    """A bare 502 proves neither existence nor deletion."""
    resolver = FakeResolver({"www.example.com": "site.netlify.app"})
    result = check("www.example.com", resolver,
                   http_returning("Bad Gateway", 502))
    assert result.status == "unknown"
    assert "HTTP 502" in result.evidence


def test_server_error_with_signature_is_vulnerable():
    """Fastly's unknown-domain page is a 500: signature + error status
    is still proof."""
    resolver = FakeResolver({"cdn.example.com": "x.fastly.net"})
    result = check("cdn.example.com", resolver,
                   http_returning("Fastly error: unknown domain", 500))
    assert result.status == "vulnerable"
    assert result.service == "Fastly"


def test_match_response_status_rules():
    heroku = match_service("x.herokudns.com", FPS)
    assert heroku.match_response(404, "No such app") == "No such app"
    assert heroku.match_response(200, "No such app") is None
    wordpress = match_service("x.wordpress.com", FPS)
    assert wordpress.match_response(200, "Do you want to register") \
        == "Do you want to register"
    assert wordpress.match_response(500, "Do you want to register") is None


# --- body normalisation: entities, curly quotes, whitespace -----------------

def test_curly_apostrophe_signature_matches():
    resolver = FakeResolver({"blog.example.com": "user.github.io"})
    result = check("blog.example.com", resolver, http_returning(
        "There isn\u2019t a GitHub Pages site here."))
    assert result.status == "vulnerable"


def test_html_entity_and_whitespace_signature_matches():
    resolver = FakeResolver({"blog.example.com": "user.github.io"})
    result = check("blog.example.com", resolver, http_returning(
        "There isn&rsquo;t a GitHub\n   Pages   site here."))
    assert result.status == "vulnerable"


def test_normalise_body_folds_quotes_and_space():
    assert normalise_body("a\u2019b\n  c &amp; d") == "a'b c & d"


# --- CNAME chains -------------------------------------------------------------

def test_cname_chain_to_deleted_service_is_vulnerable():
    resolver = FakeResolver({
        "blog.example.com": "cdn.internal.example.net",
        "cdn.internal.example.net": "user.github.io",
    })
    result = check("blog.example.com", resolver, http_returning(
        "There isn't a GitHub Pages site here."))
    assert result.status == "vulnerable"
    assert result.service == "GitHub Pages"
    assert result.cname == "user.github.io"
    assert "CNAME chain" in result.evidence


def test_cname_chain_to_unknown_end_is_unknown():
    resolver = FakeResolver({
        "www.example.com": "lb.example.net",
        "lb.example.net": "server1.hosting-provider.net",
    })
    result = check("www.example.com", resolver, http_returning("ok", 200))
    assert result.status == "unknown"
    assert result.cname == "server1.hosting-provider.net"
    assert "CNAME chain" in result.evidence


def test_cname_loop_terminates_as_unknown():
    resolver = FakeResolver({
        "a.example.com": "b.example.net",
        "b.example.net": "a.example.com",
    })
    result = check("a.example.com", resolver, http_returning("ok", 200))
    assert result.status == "unknown"
    assert len(resolver.queries) <= checker.MAX_CNAME_CHAIN


def test_chain_stops_at_first_known_service():
    """Once a known service is reached, its own CNAME (if any) is not
    followed: the service target is what an attacker would claim."""
    resolver = FakeResolver({
        "blog.example.com": "user.github.io",
        "user.github.io": "pages.github.io",
    })
    result = check("blog.example.com", resolver,
                   http_returning("<html>live</html>", 200))
    assert result.status == "claimed"
    assert resolver.queries == ["blog.example.com"]


def test_long_chain_is_bounded():
    cnames = {f"h{i}.example.net": f"h{i + 1}.example.net"
              for i in range(50)}
    resolver = FakeResolver({"start.example.com": "h0.example.net", **cnames})
    result = check("start.example.com", resolver, http_returning("ok", 200))
    assert result.status == "unknown"
    assert len(resolver.queries) == checker.MAX_CNAME_CHAIN


# --- longest-suffix matching ---------------------------------------------------

def test_longest_suffix_wins_over_dataset_order():
    broad = Fingerprint("Broad", ["windows.net"], ["broad signature here"],
                        False)
    specific = Fingerprint("Specific", ["blob.core.windows.net"],
                           ["specific signature here"], True)
    # Broad listed first: order must not decide the verdict.
    assert match_service("old.blob.core.windows.net",
                         [broad, specific]).service == "Specific"
    assert match_service("old.blob.core.windows.net",
                         [specific, broad]).service == "Specific"


# --- dataset validation ---------------------------------------------------------

def write_dataset(tmp_path, entries):
    path = tmp_path / "fingerprints.json"
    path.write_text(json.dumps(entries), encoding="utf-8")
    return path


def entry(**overrides):
    base = {"service": "Example", "cname_suffixes": ["example.net"],
            "http_fingerprints": ["this resource is gone"],
            "nxdomain_vulnerable": False}
    base.update(overrides)
    return base


def test_dataset_validation_rejects_duplicate_suffix(tmp_path):
    path = write_dataset(tmp_path, [
        entry(), entry(service="Other")])  # same suffix, two services
    with pytest.raises(ValueError, match="claimed by both"):
        load_fingerprints(path)


def test_dataset_validation_rejects_generic_fingerprint(tmp_path):
    path = write_dataset(tmp_path, [entry(http_fingerprints=["404"])])
    with pytest.raises(ValueError, match="too short"):
        load_fingerprints(path)


def test_dataset_validation_rejects_undetectable_service(tmp_path):
    path = write_dataset(tmp_path, [entry(http_fingerprints=[])])
    with pytest.raises(ValueError, match="not detectable"):
        load_fingerprints(path)


@pytest.mark.parametrize("suffix", [
    "https://example.net", ".example.net", "EXAMPLE.net", "exa mple.net",
])
def test_dataset_validation_rejects_malformed_suffix(tmp_path, suffix):
    path = write_dataset(tmp_path, [entry(cname_suffixes=[suffix])])
    with pytest.raises(ValueError, match="malformed"):
        load_fingerprints(path)


def test_dataset_validation_rejects_bad_status(tmp_path):
    path = write_dataset(tmp_path, [entry(vulnerable_statuses=[999])])
    with pytest.raises(ValueError, match="invalid vulnerable status"):
        load_fingerprints(path)
