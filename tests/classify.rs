use takeover_check::*;

#[test]
fn suffix_label_boundary() {
    assert_eq!(match_service("user.github.io").unwrap().service, "GitHub Pages");
    assert!(match_service("notgithub.io").is_none());
    assert!(match_service("example.com").is_none());
}

#[test]
fn longest_suffix_wins() {
    // proxy-ssl.webflow.com is more specific than webflow.io
    assert_eq!(match_service("x.proxy-ssl.webflow.com").unwrap().service, "Webflow");
    assert_eq!(match_service("app.herokuapp.com").unwrap().service, "Heroku");
}

#[test]
fn fingerprint_count_25() {
    assert_eq!(FINGERPRINTS.len(), 25);
}

#[test]
fn vulnerable_signature_404() {
    let r = classify("blog.example.com", Some("user.github.io"), false,
        Some((404, "<h1>There isn’t a GitHub Pages site here</h1>")));
    assert_eq!(r.verdict, "vulnerable");
}

#[test]
fn claimed_live_page() {
    let r = classify("www.example.com", Some("site.netlify.app"), false, Some((200, "Welcome")));
    assert_eq!(r.verdict, "claimed");
}

#[test]
fn false_positive_guard_signature_on_200() {
    let r = classify("a.example.com", Some("app.herokuapp.com"), false,
        Some((200, "Blog post: No such app errors explained")));
    assert_eq!(r.verdict, "unknown");
}

#[test]
fn wordpress_200_allowed() {
    let r = classify("a.example.com", Some("mysite.wordpress.com"), false,
        Some((200, "Do you want to register mysite.wordpress.com?")));
    assert_eq!(r.verdict, "vulnerable");
}

#[test]
fn nxdomain_heroku_vulnerable() {
    let r = classify("old.example.com", Some("gone.herokuapp.com"), true, None);
    assert_eq!(r.verdict, "vulnerable");
}

#[test]
fn nxdomain_github_not_auto_vulnerable() {
    let r = classify("old.example.com", Some("user.github.io"), true, None);
    assert_eq!(r.verdict, "unknown");
}

#[test]
fn no_cname_unknown() {
    assert_eq!(classify("x.example.com", None, false, None).verdict, "unknown");
}

#[test]
fn bare_5xx_unknown() {
    let r = classify("a.example.com", Some("site.netlify.app"), false, Some((503, "oops")));
    assert_eq!(r.verdict, "unknown");
}

#[test]
fn dns_query_build_and_parse() {
    let q = build_query(0x1234, "blog.example.com", 5);
    assert_eq!(&q[0..2], &[0x12, 0x34]);
    assert!(q.windows(4).any(|w| w == b"blog"));
    // Synthetic response: header + question + 1 CNAME answer with compression
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
    for label in ["blog", "example", "com"] { pkt.push(label.len() as u8); pkt.extend_from_slice(label.as_bytes()); }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x05, 0x00, 0x01]); // qtype/qclass
    pkt.extend_from_slice(&[0xC0, 0x0C]); // name pointer
    pkt.extend_from_slice(&[0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x0E, 0x10]); // type/class/ttl
    let target: Vec<u8> = ["user", "github", "io"].iter()
        .flat_map(|l| std::iter::once(l.len() as u8).chain(l.bytes())).chain(std::iter::once(0)).collect();
    pkt.extend_from_slice(&(target.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&target);
    let (rcode, cnames) = parse_response(&pkt).unwrap();
    assert_eq!(rcode, 0);
    assert_eq!(cnames, vec!["user.github.io".to_string()]);
}

#[test]
fn json_and_markdown_formats() {
    let r = classify("blog.example.com", Some("user.github.io"), false,
        Some((404, "There isn't a GitHub Pages site here")));
    let j = to_json(&[r.clone()]);
    assert!(j.contains("\"verdict\": \"vulnerable\""));
    let md = to_markdown(&[r]);
    assert!(md.contains("| blog.example.com |"));
    assert!(md.contains("Fix:"));
}
