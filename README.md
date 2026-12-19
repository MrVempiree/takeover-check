# takeover-check

Subdomain takeover checker — finds dangling CNAMEs pointing at deleted cloud resources, with evidence and remediation for every result. Single binary, zero dependencies.

Rust security tool by Lavish Gangwar (Cybersecurity Researcher).

## Features

- Evidence-based verdicts: `vulnerable`, `claimed`, or `unknown` — always with the evidence (matched fingerprint, NXDOMAIN, HTTP status)
- 25 service fingerprints: GitHub Pages, GitLab Pages, Heroku, S3, Azure, Netlify, Vercel, Shopify, Fastly, Bitbucket, Surge, Pantheon, Ghost, Tumblr, Fly.io, WordPress.com, Zendesk, ReadMe, Webflow, Unbounce, Acquia, Help Scout Docs, Squarespace, Freshdesk, Elastic Beanstalk
- Real DNS CNAME queries (hand-rolled UDP client, no dependencies), CNAME chains followed with loop protection, label-boundary suffix matching (longest suffix wins)
- False-positive guard: a signature only counts on a status the service actually serves its unclaimed page with (WordPress.com/Zendesk allow 200); bare 5xx is `unknown`, never `claimed`
- Text, JSON and Markdown reports; exit `1` when vulnerable found (`--no-fail` to override)

## Usage

```
takeover-check blog.example.com shop.example.com
takeover-check --file subdomains.txt --format json -o results.json
takeover-check --file subdomains.txt --format markdown -o report.md
```

## Demo (illustrative)

```
[VULNERABLE] blog.example.com
    CNAME:    user.github.io
    Service:  GitHub Pages
    Evidence: GitHub Pages returned its unclaimed-resource signature (HTTP 404): "There isn't a GitHub Pages site here"
    Fix:      Remove the dangling DNS record immediately, or re-create the resource...

1 checked, 1 vulnerable.
```

*Illustrative output on example domains.*

## Build & test

```
cargo build --release
cargo test
```

## Authorised use only

Run only against domains you own or have explicit, written permission to assess (for example in-scope bug-bounty assets).

## License

MIT — Copyright (c) 2026 Lavish Gangwar.
