# takeover-check

> A subdomain takeover fingerprint checker — finds dangling CNAMEs that point at deleted cloud/hosting resources an attacker can re-register, with evidence and remediation for every result.

![CI](https://github.com/MrVempiree/takeover-check/actions/workflows/ci.yml/badge.svg)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)

## Why this matters

When a team deletes a GitHub Pages site, a Heroku app, an S3 bucket or a Shopify store but forgets the DNS record, the subdomain keeps pointing at the service — and anyone can often claim the deleted resource name and serve their own content on the victim's subdomain. That means phishing pages, cookie/session theft and reputation damage on a domain the owner still trusts. takeover-check finds those records before attackers do.

## Features

- **Evidence-based classification** — every subdomain is labelled `vulnerable`, `claimed` or `unknown`, always with the evidence that produced the verdict (matched fingerprint text, NXDOMAIN, HTTP status).
- **Bundled fingerprint dataset** — 25 well-known services (GitHub Pages, GitLab Pages, Heroku, Amazon S3, Microsoft Azure, Netlify, Vercel, Shopify, Fastly, Bitbucket, Surge, Pantheon, Ghost, Tumblr, Fly.io, WordPress.com, Zendesk, ReadMe, Webflow, Unbounce, Acquia, Help Scout Docs, Squarespace, Freshdesk, AWS Elastic Beanstalk), following the conventions of the public "Can I take over XYZ" research catalogue. The dataset is validated on load (duplicate/ambiguous suffixes and too-generic signatures are rejected), and when suffixes overlap the longest, most specific one wins.
- **Two detection modes** — HTTP body signatures of deleted resources, plus dangling (NXDOMAIN) CNAME detection for services where a non-resolving target is itself the signal.
- **Careful matching** — label-boundary CNAME suffix matching, so `user.github.io` matches GitHub Pages but `notgithub.io` does not. CNAME chains are followed (bounded, with loop detection), so `blog.example.com → cdn.example.net → user.github.io` is still caught.
- **False-positive guard** — a body signature only counts as `vulnerable` on a status the service actually serves its unclaimed-resource page with (HTTP error statuses by default; WordPress.com and Zendesk explicitly allow 200, where theirs is documented). A live page merely quoting e.g. "No such app" is reported `unknown` for manual review, not as a takeover — and a bare 5xx with no signature is likewise `unknown`, never `claimed`. Signature matching tolerates HTML entities, curly apostrophes and whitespace differences in the served page.
- **Three report formats** — terminal, JSON and Markdown (Markdown includes a results table and per-finding remediation).
- **Real CNAME lookups** — CNAMEs are resolved with a genuine DNS CNAME query (dnspython), not the standard library's `gethostbyname_ex()` aliases, which hide CNAMEs the resolver does not expose. If the DNS query fails at the transport level it falls back to the stdlib aliases as a best-effort answer.
- **One small dependency** — dnspython only; DNS and HTTP layers are injectable, so the classifier is fully unit-tested offline.

## Installation

```bash
git clone https://github.com/MrVempiree/takeover-check.git
cd takeover-check
pip install .
```

## Usage

```bash
# A few subdomains
takeover-check blog.example.com shop.example.com old.example.com

# A whole subdomain inventory (e.g. from your recon), JSON output
takeover-check --file subdomains.txt --format json -o results.json

# Markdown report for a ticket / client deliverable
takeover-check --file subdomains.txt --format markdown -o report.md
```

The exit code is `1` when any vulnerable subdomain is found (use `--no-fail` to always exit `0`), so it can gate CI or a cron-driven DNS audit.

## Sample output

```text
[VULNERABLE] blog.example.com
    CNAME:    user.github.io
    Service:  GitHub Pages
    Evidence: GitHub Pages returned its unclaimed-resource signature
              (HTTP 404): "There isn't a GitHub Pages site here"
    Fix:      Remove the dangling DNS record immediately, or re-create
              the resource on the service under your own account. Audit
              DNS for other records pointing at the same service.

[CLAIMED] www.example.com
    CNAME:    site.netlify.app
    Service:  Netlify
    Evidence: CNAME points to Netlify and the service responds
              (HTTP 200) without an unclaimed-resource signature.

2 checked, 1 vulnerable.
```

## How it works

1. Resolve each subdomain's CNAME record, following CNAME chains (bounded, loop-safe) until a known service or the end of the chain.
2. Match the CNAME target against the fingerprint dataset (label-boundary suffix match, longest suffix wins).
3. If the target no longer resolves and the service is known to be claimable in that state → **vulnerable**.
4. Otherwise fetch the subdomain over HTTP and compare the body against the service's "resource deleted" signature → **vulnerable** only when the signature is served with a plausible status for that service, **claimed** when the service answers normally without it.
5. Anything else is **unknown** and reported with the reason, for manual review — the tool never guesses.

## Development

```bash
pip install -e ".[dev]"
python -m pytest
```

The suite runs fully offline (DNS and HTTP layers are injectable): **88 tests, 88 passing** (verified 15 Dec 2026).

## ⚠️ Authorised use only

takeover-check is a security assessment tool. Run it **only** against domains you own or have explicit, written permission to assess (for example, in-scope bug-bounty assets). The author accepts no liability for misuse.

## Author

Created by **Lavish Gangwar** ([MrVempiree](https://github.com/MrVempiree)) — Cybersecurity Researcher & Web Pentester.

## License

MIT — see [LICENSE](LICENSE).
