"""Dataset integrity, report rendering and CLI tests for takeover-check."""

import json
import socket

import pytest

from takeover_check import checker, cli, report
from takeover_check.checker import Result
from takeover_check.fingerprints import load_fingerprints, match_service

FPS = load_fingerprints()


# --- dataset -------------------------------------------------------------------

def test_dataset_has_expected_size():
    assert len(FPS) >= 14


def test_dataset_entries_are_complete():
    for entry in FPS:
        assert entry.service
        assert entry.cname_suffixes
        assert isinstance(entry.nxdomain_vulnerable, bool)
        # every service must be detectable somehow
        assert entry.http_fingerprints or entry.nxdomain_vulnerable


def test_dataset_services_unique():
    services = [e.service for e in FPS]
    assert len(services) == len(set(services))


def test_dataset_covers_well_known_services():
    services = {e.service for e in FPS}
    for expected in ["GitHub Pages", "Heroku", "Amazon S3", "Shopify",
                     "Netlify", "Vercel", "Microsoft Azure"]:
        assert expected in services


def test_match_service_suffix_matching():
    assert match_service("user.github.io", FPS).service == "GitHub Pages"
    assert match_service("shop.myshopify.com", FPS).service == "Shopify"
    assert match_service("x.herokudns.com", FPS).service == "Heroku"
    assert match_service("bucket.s3.amazonaws.com", FPS).service == "Amazon S3"


def test_match_service_trailing_dot_and_case():
    assert match_service("User.GitHub.IO.", FPS).service == "GitHub Pages"


def test_match_service_no_match():
    assert match_service("hosting-provider.net", FPS) is None


def test_match_service_evil_suffix_does_not_match():
    """TC-01: the suffix must be end-anchored — a lookalike domain that
    merely contains the suffix must not match the service."""
    for cname in ("user.github.io.evil.com",
                  "app.herokuapp.com.evil.com",
                  "site.azurewebsites.net.evil.com",
                  "bucket.s3-website.evil.com"):
        assert match_service(cname, FPS) is None, cname


def test_match_service_partial_label_suffix_still_matches():
    """TC-01: the documented partial-label behaviour is kept —
    's3-website' matches the regional S3 website endpoint."""
    assert match_service(
        "bucket.s3-website-us-east-1.amazonaws.com", FPS).service \
        == "Amazon S3"


def test_match_service_hyphen_continuation_only_for_partial_label():
    """A dotted suffix is a complete domain suffix: 'github.io' followed
    by a hyphen is a different domain, not GitHub Pages."""
    assert match_service("x.github.io-attacker.com", FPS) is None


def test_fingerprint_body_matching():
    entry = match_service("user.github.io", FPS)
    assert entry.match_body("...There isn't a GitHub Pages site here...") \
        == "There isn't a GitHub Pages site here"
    assert entry.match_body("a perfectly normal page") is None


# --- reports ---------------------------------------------------------------------

def sample_result(status="vulnerable"):
    return Result(subdomain="blog.example.com", cname="user.github.io",
                  service="GitHub Pages", status=status,
                  evidence="signature matched",
                  remediation="Remove the dangling DNS record.")


def test_json_report_counts():
    data = json.loads(report.to_json([sample_result(),
                                      sample_result("claimed")]))
    assert data["tool"] == "takeover-check"
    assert data["checked"] == 2
    assert data["vulnerable"] == 1


def test_markdown_report_table_and_remediation():
    md = report.to_markdown([sample_result()])
    assert "| blog.example.com |" in md
    assert "VULNERABLE" in md
    assert "Remove the dangling DNS record." in md


def test_markdown_report_empty():
    assert "No subdomains were checked" in report.to_markdown([])


def test_terminal_report_summary_line():
    out = report.to_terminal([sample_result(), sample_result("unknown")])
    assert "2 checked, 1 vulnerable." in out


# --- CLI ---------------------------------------------------------------------------

class FakeResolver:
    def cname(self, host):
        return {"blog.example.com": "user.github.io"}.get(host)

    def resolves(self, host):
        return True


def fake_http(host):
    return 404, "There isn't a GitHub Pages site here."


def patch_dns(monkeypatch):
    monkeypatch.setattr(checker, "SystemResolver", FakeResolver)
    monkeypatch.setattr(checker, "http_get", fake_http)


def test_cli_detects_vulnerable_and_exits_1(monkeypatch, capsys):
    patch_dns(monkeypatch)
    code = cli.main(["blog.example.com"])
    assert code == 1
    assert "VULNERABLE" in capsys.readouterr().out


def test_cli_no_fail_flag(monkeypatch):
    patch_dns(monkeypatch)
    assert cli.main(["blog.example.com", "--no-fail"]) == 0


def test_cli_json_format(monkeypatch, capsys):
    patch_dns(monkeypatch)
    cli.main(["blog.example.com", "--format", "json", "--no-fail"])
    data = json.loads(capsys.readouterr().out)
    assert data["vulnerable"] == 1


def test_cli_subdomains_from_file(monkeypatch, tmp_path, capsys):
    patch_dns(monkeypatch)
    f = tmp_path / "subs.txt"
    f.write_text("# comment\nblog.example.com\n", encoding="utf-8")
    code = cli.main(["--file", str(f), "--no-fail"])
    assert code == 0
    assert "blog.example.com" in capsys.readouterr().out


def test_cli_no_targets_errors():
    with pytest.raises(SystemExit):
        cli.main([])


# --- SystemResolver: real CNAME via dnspython, stdlib fallback -------------

class _FakeTarget:
    """Mimics a dnspython CNAME rdata's .target name object."""

    def __init__(self, text):
        self._text = text

    def to_text(self):
        return self._text


class _FakeRdata:
    """Stands in for a dnspython CNAME rdata: has a .target name."""

    def __init__(self, target):
        self.target = _FakeTarget(target)


class _FakeAnswer:
    def __init__(self, target):
        self._target = target

    def __getitem__(self, index):
        assert index == 0
        return _FakeRdata(self._target)


def test_system_resolver_uses_real_cname_query(monkeypatch):
    """With dnspython present, cname() issues a CNAME query and returns
    the record's target — including for a dangling target that no longer
    resolves (the case gethostbyname_ex() can never see). The stdlib
    lookup must not be consulted at all on this path."""
    import dns.resolver

    def fake_resolve(name, rdtype):
        assert rdtype == "CNAME"
        return _FakeAnswer("old.azurewebsites.net.")

    monkeypatch.setattr(dns.resolver, "resolve", fake_resolve)
    monkeypatch.setattr(checker, "_HAS_DNSPYTHON", True)
    monkeypatch.setattr(
        "socket.gethostbyname_ex",
        lambda host: (_ for _ in ()).throw(AssertionError("stdlib must not be used")),
    )
    assert checker.SystemResolver().cname("old.example.com") == "old.azurewebsites.net"


def test_system_resolver_falls_back_when_cname_query_fails(monkeypatch):
    """A failed CNAME query at the transport level falls back to the
    stdlib alias lookup instead of raising."""
    import dns.resolver

    def fake_resolve(name, rdtype):
        raise dns.resolver.NoNameservers(request=None, errors={})

    monkeypatch.setattr(dns.resolver, "resolve", fake_resolve)
    monkeypatch.setattr(checker, "_HAS_DNSPYTHON", True)
    monkeypatch.setattr(
        "socket.gethostbyname_ex",
        lambda host: (host, ["alias.example.net"], ["93.184.216.34"]))
    assert checker.SystemResolver().cname("x.example.com") == "alias.example.net"


def test_system_resolver_falls_back_when_dnspython_absent(monkeypatch):
    """Without dnspython installed, cname() uses the stdlib alias lookup."""
    monkeypatch.setattr(checker, "_HAS_DNSPYTHON", False)
    monkeypatch.setattr(
        "socket.gethostbyname_ex",
        lambda host: (host, ["alias.example.net"], ["93.184.216.34"]))
    assert checker.SystemResolver().cname("x.example.com") == "alias.example.net"


def test_system_resolver_returns_none_when_nothing_resolves(monkeypatch):
    monkeypatch.setattr(checker, "_HAS_DNSPYTHON", False)
    monkeypatch.setattr(
        "socket.gethostbyname_ex",
        lambda host: (_ for _ in ()).throw(socket.gaierror("Name or service not known")))
    assert checker.SystemResolver().cname("gone.example.com") is None
