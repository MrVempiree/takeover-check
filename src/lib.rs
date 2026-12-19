//! takeover-check (Rust edition): subdomain takeover fingerprint checker.
//! Zero dependencies; real DNS CNAME queries over UDP, HTTP body signatures.

#[derive(Debug, Clone, Copy)]
pub struct Fingerprint {
    pub service: &'static str,
    pub suffixes: &'static [&'static str],
    pub signature: &'static str,
    pub nxdomain_vulnerable: bool,
    pub allow_200: bool,
}

pub const FINGERPRINTS: &[Fingerprint] = &[
    Fingerprint { service: "GitHub Pages", suffixes: &["github.io"], signature: "There isn't a GitHub Pages site here", nxdomain_vulnerable: false, allow_200: false },
    Fingerprint { service: "GitLab Pages", suffixes: &["gitlab.io"], signature: "The page you're looking for could not be found", nxdomain_vulnerable: false, allow_200: false },
    Fingerprint { service: "Heroku", suffixes: &["herokuapp.com", "herokudns.com"], signature: "No such app", nxdomain_vulnerable: true, allow_200: false },
    Fingerprint { service: "Amazon S3", suffixes: &["s3.amazonaws.com", "s3-website"], signature: "NoSuchBucket", nxdomain_vulnerable: false, allow_200: false },
    Fingerprint { service: "Microsoft Azure", suffixes: &["azurewebsites.net", "cloudapp.net", "azureedge.net", "trafficmanager.net"], signature: "404 Web Site not found", nxdomain_vulnerable: true, allow_200: false },
    Fingerprint { service: "Netlify", suffixes: &["netlify.app", "netlify.com"], signature: "Not Found - Request ID", nxdomain_vulnerable: false, allow_200: false },
    Fingerprint { service: "Vercel", suffixes: &["vercel.app", "now.sh"], signature: "The deployment could not be found", nxdomain_vulnerable: false, allow_200: false },
    Fingerprint { service: "Shopify", suffixes: &["myshopify.com"], signature: "Sorry, this shop is currently unavailable", nxdomain_vulnerable: false, allow_200: false },
    Fingerprint { service: "Fastly", suffixes: &["fastly.net"], signature: "Fastly error: unknown domain", nxdomain_vulnerable: false, allow_200: false },
    Fingerprint { service: "Bitbucket", suffixes: &["bitbucket.io"], signature: "Repository not found", nxdomain_vulnerable: false, allow_200: false },
    Fingerprint { service: "Surge", suffixes: &["surge.sh"], signature: "project not found", nxdomain_vulnerable: false, allow_200: false },
    Fingerprint { service: "Pantheon", suffixes: &["pantheonsite.io"], signature: "The gods are wise, but do not know of the site which you seek", nxdomain_vulnerable: false, allow_200: false },
    Fingerprint { service: "Ghost", suffixes: &["ghost.io"], signature: "The thing you were looking for is no longer here", nxdomain_vulnerable: false, allow_200: false },
    Fingerprint { service: "Tumblr", suffixes: &["domains.tumblr.com"], signature: "Whatever you were looking for doesn't currently exist at this address", nxdomain_vulnerable: false, allow_200: false },
    Fingerprint { service: "Fly.io", suffixes: &["fly.dev"], signature: "404 Not Found", nxdomain_vulnerable: true, allow_200: false },
    Fingerprint { service: "WordPress.com", suffixes: &["wordpress.com"], signature: "Do you want to register", nxdomain_vulnerable: false, allow_200: true },
    Fingerprint { service: "Zendesk", suffixes: &["zendesk.com"], signature: "Help Center Closed", nxdomain_vulnerable: false, allow_200: true },
    Fingerprint { service: "ReadMe", suffixes: &["readme.io"], signature: "Project doesnt exist... yet!", nxdomain_vulnerable: false, allow_200: false },
    Fingerprint { service: "Webflow", suffixes: &["proxy-ssl.webflow.com", "webflow.io"], signature: "The page you are looking for doesn't exist or has been moved", nxdomain_vulnerable: false, allow_200: false },
    Fingerprint { service: "Unbounce", suffixes: &["unbouncepages.com"], signature: "The requested URL was not found on this server", nxdomain_vulnerable: false, allow_200: false },
    Fingerprint { service: "Acquia", suffixes: &["acquia-sites.com"], signature: "Web Site Not Found", nxdomain_vulnerable: false, allow_200: false },
    Fingerprint { service: "Help Scout Docs", suffixes: &["helpscoutdocs.com"], signature: "No settings were found for this company", nxdomain_vulnerable: false, allow_200: false },
    Fingerprint { service: "Squarespace", suffixes: &["squarespace.com"], signature: "No Such Account", nxdomain_vulnerable: false, allow_200: false },
    Fingerprint { service: "Freshdesk", suffixes: &["freshdesk.com"], signature: "There is no helpdesk here", nxdomain_vulnerable: false, allow_200: false },
    Fingerprint { service: "AWS Elastic Beanstalk", suffixes: &["elasticbeanstalk.com"], signature: "NXDOMAIN", nxdomain_vulnerable: true, allow_200: false },
];

/// Label-boundary suffix match; longest suffix wins.
pub fn match_service(cname: &str) -> Option<&'static Fingerprint> {
    let host = cname.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut best: Option<(&Fingerprint, usize)> = None;
    for fp in FINGERPRINTS {
        for suf in fp.suffixes {
            if host == *suf || host.ends_with(&format!(".{}", suf)) {
                if best.map(|(_, l)| suf.len() > l).unwrap_or(true) {
                    best = Some((fp, suf.len()));
                }
            }
        }
    }
    best.map(|(fp, _)| fp)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Result_ {
    pub host: String,
    pub cname: Option<String>,
    pub service: Option<&'static str>,
    pub verdict: &'static str, // vulnerable | claimed | unknown
    pub evidence: String,
}

pub fn remediation() -> &'static str {
    "Remove the dangling DNS record immediately, or re-create the resource on the service under your own account. Audit DNS for other records pointing at the same service."
}

fn normalize(s: &str) -> String {
    s.replace("&rsquo;", "'").replace("&#39;", "'").replace("&apos;", "'")
        .replace('\u{2019}', "'").replace('\u{2018}', "'")
        .split_whitespace().collect::<Vec<_>>().join(" ")
        .to_ascii_lowercase()
}

/// Classify from evidence. `nxdomain`: CNAME target does not resolve.
/// `http`: (status, body) when fetched.
pub fn classify(host: &str, cname: Option<&str>, nxdomain: bool, http: Option<(u16, &str)>) -> Result_ {
    let Some(cname) = cname else {
        return Result_ { host: host.into(), cname: None, service: None, verdict: "unknown",
            evidence: "No CNAME record found".into() };
    };
    let Some(fp) = match_service(cname) else {
        return Result_ { host: host.into(), cname: Some(cname.into()), service: None, verdict: "unknown",
            evidence: format!("CNAME target {} is not a known takeover-prone service", cname) };
    };
    if nxdomain && fp.nxdomain_vulnerable {
        return Result_ { host: host.into(), cname: Some(cname.into()), service: Some(fp.service), verdict: "vulnerable",
            evidence: format!("CNAME target {} does not resolve (NXDOMAIN) and {} resources are claimable in that state", cname, fp.service) };
    }
    match http {
        Some((status, body)) => {
            let sig_hit = normalize(body).contains(&normalize(fp.signature));
            let plausible = (400..500).contains(&status) || (fp.allow_200 && status == 200);
            if sig_hit && plausible {
                Result_ { host: host.into(), cname: Some(cname.into()), service: Some(fp.service), verdict: "vulnerable",
                    evidence: format!("{} returned its unclaimed-resource signature (HTTP {}): \"{}\"", fp.service, status, fp.signature) }
            } else if sig_hit {
                Result_ { host: host.into(), cname: Some(cname.into()), service: Some(fp.service), verdict: "unknown",
                    evidence: format!("Signature text seen but HTTP {} is not a status {} serves it with; manual review", status, fp.service) }
            } else if status >= 500 {
                Result_ { host: host.into(), cname: Some(cname.into()), service: Some(fp.service), verdict: "unknown",
                    evidence: format!("{} returned HTTP {} with no signature; manual review", fp.service, status) }
            } else {
                Result_ { host: host.into(), cname: Some(cname.into()), service: Some(fp.service), verdict: "claimed",
                    evidence: format!("CNAME points to {} and the service responds (HTTP {}) without an unclaimed-resource signature.", fp.service, status) }
            }
        }
        None => Result_ { host: host.into(), cname: Some(cname.into()), service: Some(fp.service), verdict: "unknown",
            evidence: format!("CNAME points to {} but HTTP check failed; manual review", fp.service) },
    }
}

// ---- Minimal DNS client (CNAME / A queries over UDP) ----

pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.trim_end_matches('.').split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x01]); // IN
    pkt
}

fn read_name(pkt: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end = off;
    for _ in 0..32 {
        let len = *pkt.get(off)? as usize;
        if len == 0 {
            if !jumped { end = off + 1; }
            return Some((labels.join("."), end));
        }
        if len & 0xC0 == 0xC0 {
            let ptr = ((len & 0x3F) << 8) | *pkt.get(off + 1)? as usize;
            if !jumped { end = off + 2; }
            jumped = true;
            off = ptr;
            continue;
        }
        let label = pkt.get(off + 1..off + 1 + len)?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        off += 1 + len;
    }
    None
}

/// Parse a DNS response: (rcode, CNAME targets in answer section).
pub fn parse_response(pkt: &[u8]) -> Option<(u16, Vec<String>)> {
    if pkt.len() < 12 { return None; }
    let rcode = (pkt[3] & 0x0F) as u16;
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let an = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut off = 12;
    for _ in 0..qd {
        let (_, next) = read_name(pkt, off)?;
        off = next + 4;
    }
    let mut cnames = Vec::new();
    for _ in 0..an {
        let (_, next) = read_name(pkt, off)?;
        off = next;
        if off + 10 > pkt.len() { break; }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rdlen = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
        let rdata = off + 10;
        if rtype == 5 {
            if let Some((target, _)) = read_name(pkt, rdata) {
                cnames.push(target);
            }
        }
        off = rdata + rdlen;
    }
    Some((rcode, cnames))
}

pub fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

pub fn to_json(results: &[Result_]) -> String {
    let mut s = String::from("[\n");
    for (i, r) in results.iter().enumerate() {
        if i > 0 { s += ",\n"; }
        s += &format!("  {{\"host\": \"{}\", \"cname\": {}, \"service\": {}, \"verdict\": \"{}\", \"evidence\": \"{}\"}}",
            json_escape(&r.host),
            r.cname.as_ref().map(|c| format!("\"{}\"", json_escape(c))).unwrap_or_else(|| "null".into()),
            r.service.map(|v| format!("\"{}\"", v)).unwrap_or_else(|| "null".into()),
            r.verdict, json_escape(&r.evidence));
    }
    s += "\n]\n";
    s
}

pub fn to_markdown(results: &[Result_]) -> String {
    let mut s = String::from("# Subdomain takeover report\n\n| Host | CNAME | Service | Verdict |\n| --- | --- | --- | --- |\n");
    for r in results {
        s += &format!("| {} | {} | {} | {} |\n", r.host, r.cname.as_deref().unwrap_or("-"), r.service.unwrap_or("-"), r.verdict);
    }
    for r in results.iter().filter(|r| r.verdict == "vulnerable") {
        s += &format!("\n## {} — vulnerable\n\nEvidence: {}\n\nFix: {}\n", r.host, r.evidence, remediation());
    }
    s
}
