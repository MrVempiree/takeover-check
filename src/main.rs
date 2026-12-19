use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::process::{exit, Command};
use std::time::Duration;
use takeover_check::*;

fn nameserver() -> String {
    if let Ok(conf) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in conf.lines() {
            let mut it = line.split_whitespace();
            if it.next() == Some("nameserver") {
                if let Some(ns) = it.next() {
                    return if ns.contains(':') && !ns.starts_with('[') { format!("[{}]:53", ns) } else { format!("{}:53", ns) };
                }
            }
        }
    }
    "8.8.8.8:53".to_string()
}

/// DNS query; returns (rcode, cnames). rcode 3 = NXDOMAIN.
fn dns_query(name: &str, qtype: u16) -> Option<(u16, Vec<String>)> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(4))).ok()?;
    let id: u16 = (std::process::id() & 0xFFFF) as u16 ^ (name.len() as u16) << 4;
    sock.send_to(&build_query(id, name, qtype), nameserver()).ok()?;
    let mut buf = [0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    parse_response(&buf[..n])
}

/// Follow CNAME chain (bounded, loop-safe). Returns (final cname, nxdomain).
fn resolve_chain(host: &str) -> (Option<String>, bool) {
    let mut current = host.to_string();
    let mut last_cname: Option<String> = None;
    for _ in 0..8 {
        match dns_query(&current, 5) {
            Some((3, _)) => return (last_cname, true),
            Some((_, cnames)) if !cnames.is_empty() => {
                let next = cnames[0].clone();
                if next == current { break; }
                last_cname = Some(next.clone());
                current = next;
            }
            Some(_) => {
                // No CNAME here; check target existence if we followed a chain.
                if last_cname.is_some() {
                    if let Some((3, _)) = dns_query(&current, 1) {
                        return (last_cname, true);
                    }
                }
                break;
            }
            None => break,
        }
    }
    (last_cname, false)
}

fn http_fetch(host: &str) -> Option<(u16, String)> {
    if let Ok(out) = Command::new("curl")
        .args(["-s", "-m", "8", "-A", "takeover-check/0.1.0", "-w", "\n%{http_code}", &format!("http://{}/", host)])
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        if let Some(pos) = text.rfind('\n') {
            if let Ok(code) = text[pos + 1..].trim().parse::<u16>() {
                if code > 0 { return Some((code, text[..pos].to_string())); }
            }
        }
    }
    let mut stream = TcpStream::connect(format!("{}:80", host)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(8))).ok()?;
    let req = format!("GET / HTTP/1.1\r\nHost: {}\r\nUser-Agent: takeover-check/0.1.0\r\nConnection: close\r\n\r\n", host);
    stream.write_all(req.as_bytes()).ok()?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).ok()?;
    let status: u16 = raw.split_whitespace().nth(1)?.parse().ok()?;
    let body = raw.splitn(2, "\r\n\r\n").nth(1).unwrap_or("").to_string();
    Some((status, body))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut hosts: Vec<String> = Vec::new();
    let mut format = "text".to_string();
    let mut output: Option<String> = None;
    let mut no_fail = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--file" => {
                i += 1;
                if let Some(path) = args.get(i) {
                    match std::fs::read_to_string(path) {
                        Ok(text) => hosts.extend(text.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty() && !l.starts_with('#'))),
                        Err(e) => { eprintln!("error: {}: {}", path, e); exit(2); }
                    }
                }
            }
            "--format" => { i += 1; if let Some(f) = args.get(i) { format = f.clone(); } }
            "-o" => { i += 1; output = args.get(i).cloned(); }
            "--no-fail" => no_fail = true,
            "-h" | "--help" => {
                println!("takeover-check [hosts...] [--file subdomains.txt] [--format text|json|markdown] [-o out] [--no-fail]\nAuthorised domains only.");
                return;
            }
            other => hosts.push(other.to_string()),
        }
        i += 1;
    }
    if hosts.is_empty() {
        eprintln!("usage: takeover-check [hosts...] [--file subdomains.txt] [--format text|json|markdown]");
        exit(2);
    }

    let mut results = Vec::new();
    for host in &hosts {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let (cname, nxdomain) = resolve_chain(&host);
        let http = if cname.is_some() && !nxdomain { http_fetch(&host) } else { None };
        let http_ref = http.as_ref().map(|(s, b)| (*s, b.as_str()));
        results.push(classify(&host, cname.as_deref(), nxdomain, http_ref));
    }

    let vulnerable = results.iter().filter(|r| r.verdict == "vulnerable").count();
    let report = match format.as_str() {
        "json" => to_json(&results),
        "markdown" => to_markdown(&results),
        _ => {
            let mut s = String::new();
            for r in &results {
                s += &format!("[{}] {}\n", r.verdict.to_uppercase(), r.host);
                if let Some(c) = &r.cname { s += &format!("    CNAME:    {}\n", c); }
                if let Some(svc) = r.service { s += &format!("    Service:  {}\n", svc); }
                s += &format!("    Evidence: {}\n", r.evidence);
                if r.verdict == "vulnerable" { s += &format!("    Fix:      {}\n", remediation()); }
                s += "\n";
            }
            s += &format!("{} checked, {} vulnerable.\n", results.len(), vulnerable);
            s
        }
    };
    match &output {
        Some(path) => {
            if let Err(e) = std::fs::write(path, &report) {
                eprintln!("error: {}: {}", path, e);
                exit(2);
            }
        }
        None => print!("{}", report),
    }
    exit(if vulnerable > 0 && !no_fail { 1 } else { 0 });
}
