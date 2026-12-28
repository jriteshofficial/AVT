//! avt_nx53.py: phishing triage, indicator enrichment (VirusTotal, AbuseIPDB), threat hunt graph and response-time metrics.
//! An e-mail under triage is untrusted data: AVT parses it, never opens its links and never runs or unpacks its attachments.
//! Enrichment is off until an operator turns it on; internal addresses are never sent. The hunt only searches AVT's records.
use crate::analyze::{mail_asset, md5};
use crate::eml::{self, Part, getaddresses, parseaddr};
use crate::fetch::{self, Ask};
use crate::http::{Routed, ok};
use crate::py::*;
use crate::vault::{self, Place};
use crate::{auth, bail, connect, db, geo, ipaddr, net, nextgen, nx52, q, q1, rx, x};
use indexmap::{IndexMap, IndexSet};
use regex::Regex;
use std::collections::{BTreeSet, HashSet};
use std::sync::{LazyLock, Mutex};

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/nx53.json")).unwrap());
macro_rules! table_rx {
    ($($n:ident),*) => { $(static $n: LazyLock<Regex> = LazyLock::new(|| re_of(T.g(stringify!($n))));)* };
}
table_rx!(AUTH, RCV_IP, URL, TAG, USER, PROC, PATH, IPV4, HASH, DOMN);
/// The original needs a back-reference for the closing quote; the two kinds of quote are written out here instead.
static HREF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?is)<a\b[^>]*?href\s*=\s*(?:"(.*?)"|'(.*?)')[^>]*>(.*?)</a>"#).unwrap());

pub fn init() -> R<()> {
    db::script("CREATE TABLE IF NOT EXISTS phish_reports(id INTEGER PRIMARY KEY, ts REAL, subject TEXT, sender TEXT, verdict TEXT, score INTEGER, sha256 TEXT, data TEXT, incident INTEGER, owner TEXT);
CREATE TABLE IF NOT EXISTS ioc_cache(value TEXT, src TEXT, ts REAL, data TEXT, PRIMARY KEY(value, src))")
}
fn listed(table: &str, v: &str) -> bool {
    T.arr(table).iter().any(|t| t == v)
}
fn setting(k: &str) -> R {
    Ok(loads_or(q1!("SELECT v FROM settings WHERE k=?", k)?.as_ref().map_or("{}", |r| r.s("v")), json!({})))
}
fn save(k: &str, v: &Value) -> R<()> {
    x!("INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)", k, dumps(v)).map(|_| ())
}

// ======================================================================== phishing triage
fn domain_of(addr: &str) -> String {
    addr.trim().to_lowercase().trim_end_matches('>').rsplit_once('@').map_or(String::new(), |a| a.1.into())
}
/// Registered-domain approximation (last two labels, three for common second-level suffixes)
fn registered(d: &str) -> String {
    let d = d.to_lowercase();
    let p: Vec<&str> = d.split('.').filter(|l| !l.is_empty()).collect();
    let three = p.len() >= 3 && matches!(p[p.len() - 2], "co" | "com" | "org" | "net" | "ac" | "gov" | "edu") && p[p.len() - 1].chars().count() == 2;
    p[p.len().saturating_sub(if three { 3 } else { 2 })..].join(".")
}
/// How many letters differ between two texts; 9 when their lengths are too far apart
fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    if a.len().abs_diff(b.len()) > 3 {
        return 9;
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            cur.push((prev[j + 1] + 1).min(cur[j] + 1).min(prev[j] + (ca != cb) as usize));
        }
        prev = cur;
    }
    prev[b.len()]
}
fn lookalike(d: &str, other: &str) -> bool {
    let (rd, ro) = (registered(d), registered(other));
    let (a, b) = (rd.split('.').next().unwrap(), ro.split('.').next().unwrap());
    if d.is_empty() || other.is_empty() || rd == ro || b.chars().count() < 4 {
        return false;
    }
    let sub = a.replace("rn", "m").replace('0', "o").replace('1', "l").replace("vv", "w");
    distance(a, b) <= 2 || sub == b || (a.contains(b) && a != b)
}
fn public(ip: &str) -> bool {
    ipaddr::ip(ip).is_ok_and(|a| !(ipaddr::is_private(a) || a.is_loopback() || ipaddr::is_link_local(a) || ipaddr::is_reserved(a) || a.is_multicast()))
}
/// (scheme, network location) as urllib.parse.urlsplit gives them; None for a broken IPv6 address
fn url_parts(u: &str) -> Option<(String, String)> {
    let u: String = u.trim_start_matches(|c: char| c <= ' ').chars().filter(|c| !matches!(c, '\t' | '\r' | '\n')).collect();
    let (scheme, rest) = match u.split_once(':') {
        Some((s, r)) if rx!(r"\A[A-Za-z][A-Za-z0-9+.-]*\z").is_match(s) => (s.to_lowercase(), r),
        _ => (String::new(), u.as_str()),
    };
    let net = rest.strip_prefix("//").map_or("", |r| r.split(['/', '?', '#']).next().unwrap());
    (net.contains('[') == net.contains(']')).then(|| (scheme, net.to_string()))
}
fn host_in(net: &str) -> String {
    let h = net.rsplit('@').next().unwrap();
    match h.split_once('[') {
        Some((_, v6)) => v6.split(']').next().unwrap(),
        None => h.split(':').next().unwrap(),
    }.to_lowercase()
}
/// Warning signs with their weights
#[derive(Default)]
struct Signs {
    flags: Vec<&'static str>,
    score: i64,
    why: Vec<String>,
}
impl Signs {
    fn add(&mut self, flag: &'static str, points: i64, why: impl Into<String>) {
        self.flags.push(flag);
        self.score += points;
        self.why.push(why.into());
    }
}
fn link(href: &str, text: &str, refs: &[String]) -> Value {
    let (h, mut s) = (href.trim().replace("&amp;", "&"), Signs::default());
    let (scheme, net) = url_parts(&h).unwrap_or_default();
    let (host, low) = (host_in(&net), h.to_lowercase());
    if low.starts_with("data:") || low.starts_with("javascript:") {
        s.add("script_uri", 30, "a data: or javascript: link");
    }
    if !host.is_empty() {
        let end = host.rsplit('.').next().unwrap();
        if ipaddr::ip(&host).is_ok() {
            s.add("ip_host", 20, "points to a bare IP address");
        }
        if host.contains("xn--") {
            s.add("punycode", 20, "uses an internationalised (punycode) domain");
        }
        if listed("SHORTENERS", &registered(&host)) {
            s.add("shortener", 10, "hides its target behind a link shortener");
        }
        if listed("BAD_TLD", end) {
            s.add("risky_tld", 10, format!("uses the often-abused .{end} ending"));
        }
        if host.matches('.').count() >= 4 {
            s.add("deep_subdomain", 8, "has an unusually deep sub-domain");
        }
        if net.contains('@') {
            s.add("userinfo", 20, "hides the real host after an @");
        }
        if scheme == "http" {
            s.add("plain_http", 5, "is not encrypted (http)");
        }
        if let Some(r) = refs.iter().find(|r| lookalike(&host, r)) {
            s.add("lookalike", 30, format!("looks like {r} but is not"));
        }
    }
    let t = TAG.replace_all(text, "");
    let t = t.trim();
    if let Some(m) = rx!(i r"(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)").captures(t).filter(|_| !host.is_empty()) {
        if registered(&m[1]) != registered(&host) && !rx!(r"\A[\d.]+\z").is_match(&m[1]) {
            s.add("text_mismatch", 25, format!("shows {} but goes to {host}", &m[1]));
        }
    }
    json!({"url": cut(&h, 600), "text": cut(t, 160), "host": host, "flags": s.flags, "score": s.score, "why": s.why})
}
fn attachment(part: &Part) -> Value {
    let (name, data, mut s, mut inner) = (part.filename(), part.data(), Signs::default(), vec![]);
    let low = name.to_lowercase();
    let exts: Vec<&str> = low.split('.').skip(1).collect();
    let ext = exts.last().copied().unwrap_or("");
    let archive = listed("ARCHIVE", ext);
    if listed("DANGER_EXT", ext) {
        s.add("executable", 40, format!(".{ext} files can run code"));
    }
    if exts.len() >= 2 && (listed("DANGER_EXT", ext) || archive || matches!(ext, "html" | "htm")) && matches!(exts[exts.len() - 2], "pdf" | "doc" | "docx" | "xls" | "xlsx" | "jpg" | "png" | "txt") {
        s.add("double_ext", 30, "double extension, pretending to be a document");
    }
    if listed("MACRO_EXT", ext) {
        s.add("macro", 30, "Office file with macros");
    }
    if listed("OLD_OFFICE", ext) {
        s.add("legacy_office", 15, "old Office format that can carry macros");
    }
    if matches!(ext, "html" | "htm" | "shtml" | "svg") {
        s.add("html", 25, "an HTML file: often a fake sign-in page");
    }
    if archive {
        s.add("archive", 10, "an archive that can hide what is inside");
    }
    if data.starts_with(b"PK") {
        if let Ok(mut z) = zip::ZipArchive::new(std::io::Cursor::new(&data)) {
            let infos: Vec<(String, bool)> = (0..z.len().min(200)).filter_map(|i| z.by_index_raw(i).ok().and_then(|f| Some((f.name().ok()?.into_owned(), f.encrypted())))).collect();
            inner = infos.iter().take(20).map(|f| cut(&f.0, 120).to_string()).collect();
            if infos.iter().any(|f| f.1) {
                s.add("encrypted_zip", 25, "password-protected archive, so scanners cannot look inside");
            }
            if infos.iter().any(|f| f.0.to_lowercase().ends_with("vbaproject.bin")) && !s.flags.contains(&"macro") {
                s.add("macro", 30, "contains a VBA macro project");
            }
            if archive && infos.iter().any(|f| f.0.to_lowercase().rsplit_once('.').is_some_and(|e| listed("DANGER_EXT", e.1))) {
                s.add("archive_exec", 35, "the archive contains a program or script");
            }
        }
    }
    if data.starts_with(b"MZ") && !matches!(ext, "exe" | "dll" | "scr" | "com") {
        s.add("hidden_exe", 40, "is really a Windows program, whatever its name says");
    }
    json!({"name": cut(&name, 200), "type": part.content_type(), "size": data.len(), "sha256": sha256(&data), "md5": md5(&data), "inner": inner, "flags": s.flags, "score": s.score, "why": s.why})
}
fn reasons(l: &[&Value]) -> String {
    l.iter().flat_map(|l| l.arr("why")).filter_map(|w| w.as_str()).collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join("; ")
}
fn analyse(raw: &[u8]) -> R {
    if raw.len() > 15_000_000 {
        bail!("The e-mail is larger than 15 MB.");
    }
    if raw.len() < 20 || !raw[..raw.len().min(2000)].contains(&b':') {
        bail!("This does not look like an e-mail. Save the message as .eml (or copy its full source with headers) and try again.");
    }
    let m = eml::parse(raw);
    let ((fname, faddr), (_, raddr), (_, rp)) = (parseaddr(&m.h("From")), parseaddr(&m.h("Reply-To")), parseaddr(&m.h("Return-Path")));
    let (fd, rd, rpd) = (domain_of(&faddr), domain_of(&raddr), domain_of(&rp));
    let own: Vec<String> = setting("phish")?.str_or("domains", "").split(',').map(|d| d.trim().to_lowercase()).filter(|d| !d.is_empty()).collect();
    let (mut findings, mut score) = (Vec::<Value>::new(), 0);
    let mut add = |sev: &str, text: String, points: i64| {
        score += points;
        findings.push(json!({"sev": sev, "text": text, "points": points}));
    };
    // authentication results as written by the receiving server (AVT does not check signatures again)
    let mut results = json!({});
    for h in m.all("Authentication-Results") {
        for c in AUTH.captures_iter(&h) {
            let k = c[1].to_lowercase();
            if !results.has(&k) {
                results.put(&k, c[2].to_lowercase());
            }
        }
    }
    if let Some(v) = m.h("Received-SPF").split_whitespace().next().filter(|_| !results.has("spf")) {
        results.put("spf", v.to_lowercase());
    }
    for k in ["spf", "dkim", "dmarc"] {
        let (v, big) = (results.s(k), k.to_uppercase());
        if matches!(v, "fail" | "softfail" | "permerror" | "temperror") {
            let who = if fd.is_empty() { "this domain" } else { &fd };
            add(if k == "dmarc" || v == "fail" { "high" } else { "medium" }, format!("{big} {v}: the sending server is not proven to speak for {who}."), if v == "fail" { 25 } else { 12 });
        } else if !results.has(k) {
            add("low", format!("No {big} result in the headers."), 4);
        }
    }
    // sender
    let (of_sender, differs) = (registered(&fd), |d: &str| !d.is_empty() && !fd.is_empty() && registered(d) != registered(&fd));
    if differs(&rd) {
        add("high", format!("Replies go to {raddr}, not to the sender's domain {fd}."), 20);
    }
    if differs(&rpd) {
        add("medium", format!("The bounce address ({rpd}) differs from the sender's domain ({fd})."), 8);
    }
    let shown = domain_of(&fname);
    if !shown.is_empty() && registered(&shown) != of_sender {
        add("high", format!("The display name shows {} but the real address is {faddr}.", fname.trim()), 25);
    }
    let low_name = fname.to_lowercase();
    if listed("FREEMAIL", &fd) && T.arr("BRANDS").iter().any(|b| low_name.contains(b.as_str().unwrap())) {
        add("high", format!("Claims to be {} but writes from a free mailbox ({fd}).", fname.trim()), 25);
    }
    if let Some(o) = own.iter().find(|o| lookalike(&fd, o)) {
        add("high", format!("The sender's domain {fd} imitates your domain {o}."), 35);
    }
    if !fd.is_empty() && own.iter().any(|o| registered(o) == of_sender) && results.s("dmarc") == "fail" {
        add("high", format!("Pretends to come from your own domain {fd} and fails DMARC."), 20);
    }
    // route
    let mut hops = vec![];
    for h in m.all("Received").iter().rev() {
        let s = h.split_whitespace().collect::<Vec<_>>().join(" ");
        let s = cut(&s, 400);
        let word = |re: &Regex| re.captures(s).map_or(String::new(), |c| cut(&c[1], 120).to_string());
        let ip = RCV_IP.captures_iter(s).map(|c| c[1].to_string()).find(|i| public(i)).unwrap_or_default();
        hops.push(json!({"text": s, "from_host": word(rx!(i r"\bfrom\s+(\S+)")), "by": word(rx!(i r"\bby\s+(\S+)")), "ip": ip}));
    }
    let origin = hops.iter().map(|h| h.s("ip")).find(|i| !i.is_empty()).unwrap_or("").to_string();
    let place = if origin.is_empty() { None } else { geo::offline(&origin) };
    // body
    let (mut texts, mut html, mut atts) = (vec![], vec![], vec![]);
    for part in m.walk().into_iter().filter(|p| p.parts.is_none()) {
        let disp = part.disposition();
        if disp == "attachment" || (!part.filename().is_empty() && disp != "inline") {
            atts.push(attachment(part));
        } else if let Some(body) = part.text() {
            let to = if part.content_type() == "text/html" { &mut html } else { &mut texts };
            to.push(cut(&body, 400_000).to_string());
        }
    }
    let (texts, html) = (texts.join("\n"), html.join("\n"));
    let plain = if texts.is_empty() { TAG.replace_all(&rx!(r"(?is)<script.*?</script>|<style.*?</style>").replace_all(&html, " "), " ").into_owned() } else { texts.clone() };
    let plain = rx!(r"\n\s*\n+").replace_all(&plain, "\n\n").into_owned();
    let plain = rx!(r"[ \t]+").replace_all(&plain, " ");
    let plain = plain.trim();
    let mut refs = own.clone();
    if !fd.is_empty() {
        refs.push(fd.clone());
    }
    let (mut links, mut seen) = (vec![], HashSet::new());
    for c in HREF.captures_iter(&html) {
        let href = c.get(1).or(c.get(2)).map_or("", |m| m.as_str());
        if !["mailto:", "#", "cid:", "tel:"].iter().any(|p| href.starts_with(p)) && seen.insert(href) {
            links.push(link(href, &c[3], &refs));
        }
    }
    for u in URL.find_iter(&texts) {
        if seen.insert(u.as_str()) {
            links.push(link(u.as_str(), "", &refs));
        }
    }
    links.truncate(80);
    let bad: Vec<&Value> = links.iter().filter(|l| l.i("score") >= 20).collect();
    if !bad.is_empty() {
        add("high", format!("{} link(s) look deceptive: {}.", bad.len(), cut(&reasons(&bad), 300)), (15 + 10 * bad.len() as i64).min(45));
    } else if links.iter().any(|l| l.t("score")) {
        add("medium", format!("Some links have warning signs: {}.", cut(&reasons(&links.iter().collect::<Vec<_>>()), 240)), 8);
    }
    let bad: Vec<&Value> = atts.iter().filter(|a| a.i("score") >= 25).collect();
    if !bad.is_empty() {
        let runs = bad.iter().any(|a| a.arr("flags").iter().any(|f| f == "executable" || f == "hidden_exe"));
        let list: Vec<String> = bad.iter().map(|a| format!("{} ({})", a.s("name"), a.arr("why").iter().map(pystr).collect::<Vec<_>>().join(", "))).collect();
        add(if runs { "critical" } else { "high" }, format!("Risky attachment(s): {}.", cut(&list.join("; "), 400)), (30 + 15 * bad.len() as i64).min(60));
    }
    let lowered = format!("{} {}", m.h("Subject"), cut(plain, 20000)).to_lowercase();
    let urgent: Vec<&str> = T.arr("URGENT").iter().map(|w| w.as_str().unwrap()).filter(|w| lowered.contains(w)).collect();
    if urgent.len() >= 3 {
        add("medium", format!("Pressure language: {}.", urgent[..urgent.len().min(8)].join(", ")), 10 + (2 * urgent.len() as i64).min(10));
    }
    if !links.is_empty() && rx!(r"(password|passcode|one-time code|bank details|social security)").is_match(&lowered) {
        add("medium", "Asks for credentials or payment details and links to a site.".into(), 10);
    }
    let score = score.min(100);
    let verdict = if score >= 70 { "malicious" } else if score >= 35 { "suspicious" } else { "no clear signs" };
    let hosts: BTreeSet<&str> = links.iter().map(|l| l.s("host")).filter(|h| !h.is_empty()).collect();
    let iocs = json!({"urls": links.iter().take(40).map(|l| l.g("url")).collect::<Vec<_>>(), "domains": hosts.iter().take(40).collect::<Vec<_>>(), "hashes": atts.iter().map(|a| a.g("sha256")).collect::<Vec<_>>(), "sender": faddr, "origin_ip": origin});
    let steps = next_steps(verdict, &links, !atts.is_empty(), &fd);
    findings.sort_by_key(|f| -f.i("points"));
    hops.truncate(25);
    let r = json!({"subject": m.h("Subject"), "sender": {"name": fname, "address": faddr, "domain": fd}, "reply_to": raddr, "return_path": rp, "to": getaddresses(&m.h("To")).into_iter().take(20).collect::<Vec<_>>(), "date": m.h("Date"), "message_id": m.h("Message-ID"),
        "auth": results, "hops": hops, "origin": {"ip": origin, "geo": place}, "links": links, "attachments": atts, "findings": findings, "score": score, "verdict": verdict, "iocs": iocs, "steps": steps, "preview": cut(plain, 3000), "sha256": sha256(raw), "size": raw.len(),
        "note": "AVT read this e-mail as data only: no link was opened, no attachment was run, the HTML was not shown. A clean verdict cannot prove an e-mail is safe."});
    let _ = nextgen::scan(&raw.iter().map(|b| *b as char).collect::<String>(), "an e-mail under phishing triage", ""); // planted honeytokens
    Ok(r)
}
fn next_steps(verdict: &str, links: &[Value], atts: bool, fd: &str) -> Vec<String> {
    if verdict == "no clear signs" {
        return ["Nothing clear was found. If the request is unusual (payment, password, gift cards), confirm it with the sender by phone.", "Keep the report; if more copies arrive, analyse them together."].map(String::from).into();
    }
    let mut s: Vec<String> = ["Do not click links or open attachments in this e-mail.", "Find every mailbox that received it (same sender and subject) and remove it.", "Ask the recipients whether anyone clicked a link, typed a password or opened an attachment."].map(String::from).into();
    if !links.is_empty() {
        let hosts: BTreeSet<&str> = links.iter().filter(|l| l.t("score") && l.t("host")).map(|l| l.s("host")).collect();
        let hosts: Vec<&str> = hosts.into_iter().take(5).collect();
        s.push(format!("Block the linked domain(s) in the web filter: {}.", if hosts.is_empty() { "see the list".into() } else { hosts.join(", ") }));
    }
    if !fd.is_empty() {
        s.push(format!("Block or quarantine mail from {fd} at the mail gateway if it is not a partner."));
    }
    if atts {
        s.push("Search endpoints for the attachment hashes (Hunt) and isolate any device that ran it.".into());
    }
    s.extend(["If someone entered a password: reset it, end their sessions and check sign-ins (MFA prompts, new devices).", "Report the e-mail to your mail provider's phishing address."].map(String::from));
    s
}
fn phish_submit(d: &Value) -> R {
    let raw = if d.t("b64") { unb64(&pystr(d.g("b64"))).map_err(|_| Ex::value("The file could not be read."))? } else { d.s("eml").as_bytes().to_vec() };
    if raw.is_empty() {
        bail!("Add an .eml file or paste the full message source.");
    }
    let mut r = analyse(&raw)?;
    let from = r.g("sender").s("address").to_string();
    let id = x!("INSERT INTO phish_reports(ts,subject,sender,verdict,score,sha256,data,owner) VALUES(?,?,?,?,?,?,?,?)", now(), cut(r.s("subject"), 300), cut(&from, 200), r.g("verdict"), r.g("score"), r.g("sha256"), dumps(&r), nx52::owner())?;
    let _ = auth::audit("phish.analyse", cut(&from, 80), "ok", json!({"verdict": r.g("verdict"), "score": r.g("score"), "report": id}));
    r.put("id", id);
    Ok(r)
}
fn phish_get(id: &str) -> R {
    let r = q1!("SELECT * FROM phish_reports WHERE id=?", int_str(id)?)?.ok_or_else(|| Ex::value("That report does not exist."))?;
    let mut d = loads(r.s("data"))?;
    d.merge(&json!({"id": r.g("id"), "ts": r.g("ts"), "incident": r.g("incident")}));
    Ok(d)
}
fn phish_incident(id: &str) -> R {
    let r = phish_get(id)?;
    if r.t("incident") {
        return Ok(json!({"incident": r.g("incident"), "existing": true}));
    }
    let (score, from, subject, ip) = (r.i("score"), r.g("sender").s("address"), r.s("subject"), r.g("origin").s("ip"));
    let sev = if score >= 85 { "critical" } else if r.s("verdict") == "malicious" { "high" } else { "medium" };
    let mut ev = vec![format!("Phishing triage report #{}: {} (score {score}/100).", r.i("id"), r.s("verdict")), format!("From {from} subject: {}", cut(subject, 140))];
    ev.extend(r.arr("findings").iter().take(6).map(|f| f.s("text").to_string()));
    if !ip.is_empty() {
        ev.push(format!("Sent from {ip}"));
    }
    let title = format!("Phishing: {}", if subject.is_empty() { from } else { cut(subject, 80) });
    let iid = connect::open("phish", &format!("phish:{}", cut(r.s("sha256"), 16)), &title, sev, &mail_asset()?, ev, "T1566 Phishing", "Initial Access")?;
    x!("UPDATE phish_reports SET incident=? WHERE id=?", iid, int_str(id)?)?;
    Ok(json!({"incident": iid, "existing": false}))
}
fn phish_settings(d: &Value) -> R {
    let mut c = setting("phish")?;
    if d.has("domains") {
        let all = pystr(d.g("domains")).to_lowercase();
        let l: Vec<&str> = all.split(',').map(str::trim).filter(|s| !s.is_empty()).take(10).collect();
        if let Some(s) = l.iter().find(|s| !rx!(r"\A[a-z0-9-]+(\.[a-z0-9-]+)+\z").is_match(s)) {
            bail!("'{s}' is not a domain.");
        }
        c.put("domains", l.join(", "));
    }
    save("phish", &c)?;
    Ok(c)
}

// ======================================================================== enrichment
fn base_url(env: &str, k: &str) -> String {
    std::env::var(env).unwrap_or_else(|_| T.s(k).into()) // test stand-ins only (set by the operator)
}
fn key(name: &str) -> String {
    setting("enrich").ok().filter(|c| c.t(name)).and_then(|c| vault::unseal(&format!("enrich.{name}"), c.s(name)).ok()).unwrap_or_default()
}
fn en_public() -> R {
    let c = setting("enrich")?;
    Ok(json!({"on": c.t("on"), "vt_key": c.t("vt"), "abuse_key": c.t("abuse"), "note": "When on, an indicator you look up is sent to the services that have a key. Internal addresses are never sent. Results are kept for 24 hours."}))
}
fn en_save(d: &Value) -> R {
    let mut c = setting("enrich")?;
    if d.has("on") {
        c.put("on", d.t("on"));
    }
    for k in ["vt", "abuse"] {
        let new = d.g(&format!("{k}_key"));
        if truthy(new) {
            c.put(k, vault::seal(&format!("enrich.{k}"), cut(pystr(new).trim(), 200))?);
        }
        if d.t(&format!("forget_{k}")) {
            c.put(k, "");
        }
    }
    save("enrich", &c)?;
    let _ = auth::audit("settings.enrichment", "IOC enrichment", "ok", json!({"on": c.t("on"), "vt": c.t("vt"), "abuse": c.t("abuse")}));
    x!("DELETE FROM ioc_cache")?;
    en_public()
}
fn kind_of(v: &str) -> &'static str {
    let v = v.trim();
    if ipaddr::ip(v).is_ok() {
        "ip"
    } else if rx!(r"\A([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\z").is_match(v) {
        "hash"
    } else if rx!(i r"\Ahttps?://").is_match(v) {
        "url"
    } else if (4..=253).contains(&v.chars().count()) && rx!(r"\A([a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}\z").is_match(v) {
        "domain"
    } else {
        "text"
    }
}
fn ask(url: String, head: &str, key: &str) -> R {
    let mut a = Ask::get(&url, 15.0).head("User-Agent", "AVT").head("Accept", "application/json").head(head, key);
    a.max = 2_000_000;
    fetch::open(a)?.json()
}
/// What a failed lookup says: the service's own refusals by status code, or that it was not reached
fn failed(e: &Ex, name: &str, known: &[(u16, &str)]) -> Value {
    let text = match &e.http {
        Some(h) => known.iter().find(|k| k.0 == h.0).map_or_else(|| format!("{name} answered HTTP {}.", h.0), |k| k.1.into()),
        None => format!("{name} could not be reached."),
    };
    json!({"error": text})
}
fn vt(v: &str, kind: &str) -> R {
    static CALLS: Mutex<Vec<f64>> = Mutex::new(vec![]);
    let key = key("vt");
    if key.is_empty() {
        return Ok(Value::Null);
    }
    {
        let (t, mut calls) = (now(), CALLS.lock().unwrap());
        calls.retain(|c| t - c < 60.0);
        if calls.len() >= 4 {
            return Ok(json!({"error": format!("VirusTotal's free limit is 4 lookups a minute; try again in {} s.", (60.0 - (t - calls[0])) as i64 + 1)}));
        }
        calls.push(t);
    }
    let path = match kind {
        "url" => format!("urls/{}", b64url(v)),
        "ip" => format!("ip_addresses/{}", quote(v, "")),
        "domain" => format!("domains/{}", quote(v, "")),
        _ => format!("files/{}", quote(v, "")),
    };
    let j = match ask(format!("{}/{path}", base_url("AVT_VT_URL", "VT")), "x-apikey", &key) {
        Ok(j) => j,
        Err(e) if e.http.as_ref().is_some_and(|h| h.0 == 404) => return Ok(json!({"found": false, "note": "VirusTotal has never seen it."})),
        Err(e) => return Ok(failed(&e, "VirusTotal", &[(401, "VirusTotal refused the key."), (429, "VirusTotal's rate limit was reached.")])),
    };
    let a = j.g("data").g("attributes");
    let st = a.g("last_analysis_stats");
    let kinds = ["malicious", "suspicious", "harmless", "undetected"];
    let mut out = json!({"found": true});
    kinds.iter().for_each(|k| out.put(k, st.i(k)));
    out.merge(&json!({"reputation": a.g("reputation"), "tags": a.arr("tags").iter().take(10).collect::<Vec<_>>(), "last": a.g("last_analysis_date"), "engines": kinds.iter().map(|k| st.i(k)).sum::<i64>()}));
    for f in ["country", "as_owner", "network", "meaningful_name", "type_description", "registrar"] {
        if a.t(f) {
            out.put(f, cut(&pystr(a.g(f)), 120));
        }
    }
    let names: Vec<&String> = a.g("last_analysis_results").as_object().into_iter().flatten().filter(|(_, r)| r.s("category") == "malicious").map(|r| r.0).take(8).collect();
    if !names.is_empty() {
        out.put("flagged_by", json!(names));
    }
    Ok(out)
}
fn abuse(v: &str) -> R {
    let key = key("abuse");
    if key.is_empty() {
        return Ok(Value::Null);
    }
    let url = format!("{}/check?{}", base_url("AVT_ABUSE_URL", "ABUSE"), urlencode(&[("ipAddress", v), ("maxAgeInDays", "90")]));
    let j = match ask(url, "Key", &key) {
        Ok(j) => j,
        Err(e) => return Ok(failed(&e, "AbuseIPDB", &[(401, "AbuseIPDB refused the key."), (429, "AbuseIPDB's daily limit was reached."), (422, "AbuseIPDB did not accept that address.")])),
    };
    let d = j.g("data");
    Ok(json!({"score": d.i("abuseConfidenceScore"), "reports": d.i("totalReports"), "country": d.g("countryCode"), "isp": d.g("isp"), "usage": d.g("usageType"), "domain": d.g("domain"), "tor": d.t("isTor"), "last": d.g("lastReportedAt")}))
}
fn cached(v: &str, src: &str, f: impl Fn() -> R) -> R {
    if let Some(r) = q1!("SELECT ts, data FROM ioc_cache WHERE value=? AND src=?", v, src)?.filter(|r| now() - r.f("ts") < 86400.0) {
        let mut d = loads(r.s("data"))?;
        d.put("cached", true);
        return Ok(d);
    }
    let d = f()?;
    if !d.is_null() && !d.t("error") {
        x!("INSERT OR REPLACE INTO ioc_cache(value,src,ts,data) VALUES(?,?,?,?)", v, src, now(), dumps(&d))?;
    }
    Ok(d)
}
fn enrich(v: &Value) -> R {
    let v = or_s(v);
    let v = cut(v.trim(), 2000);
    if v.is_empty() {
        bail!("Enter an address, domain, URL or file hash.");
    }
    let k = kind_of(v);
    if k == "text" {
        bail!("That is not an address, domain, URL or MD5/SHA-1/SHA-256 hash.");
    }
    let v = if k == "hash" { v.to_lowercase() } else { v.to_string() };
    let mut local = json!({"kind": k, "value": v});
    if k == "ip" {
        let blocked = q1!("SELECT 1 FROM blocklist WHERE ip=?", v)?.is_some();
        local.merge(&json!({"internal": !public(&v), "geo": geo::offline(&v), "blocked": blocked}));
    }
    local.put("misp", connect::ioc_info(&v).unwrap_or_default());
    let h = hunt(&v.as_str().into(), &json!(720), false)?;
    local.merge(&json!({"seen": h.g("counts"), "first": h.g("first"), "last": h.g("last")}));
    let mut ext = json!({});
    if setting("enrich")?.t("on") && !local.t("internal") {
        let mut keep = |name: &str, r: Value| if !r.is_null() { ext.put(name, r) };
        keep("virustotal", cached(&v, "vt", || vt(&v, k))?);
        if k == "ip" {
            keep("abuseipdb", cached(&v, "abuse", || abuse(&v))?);
        }
    }
    let (verdict, lines) = summary(&local, &ext);
    Ok(json!({"value": v, "kind": k, "local": local, "services": ext, "verdict": verdict, "summary": lines, "enrichment": en_public()?}))
}
fn summary(l: &Value, e: &Value) -> (&'static str, Vec<String>) {
    let (mut lines, mut bad, mut sus) = (vec![], false, false);
    let vt = e.g("virustotal");
    if vt.t("error") {
        lines.push(vt.s("error").into());
    } else if vt.t("found") {
        let (m, s) = (vt.i("malicious"), vt.i("suspicious"));
        lines.push(format!("VirusTotal: {m} of {} engines call it malicious{}.", vt.i("engines"), if s > 0 { format!(", {s} suspicious") } else { String::new() }));
        bad |= m >= 5;
        sus |= (1..5).contains(&m) || s >= 2;
    } else if truthy(vt) {
        lines.push(vt.str_or("note", ""));
    }
    let ab = e.g("abuseipdb");
    if ab.t("error") {
        lines.push(ab.s("error").into());
    } else if truthy(ab) {
        let score = ab.i("score");
        lines.push(format!("AbuseIPDB: confidence {score}% from {} report(s) in 90 days{}{}.", ab.i("reports"), if ab.t("isp") { format!(", {}", pystr(ab.g("isp"))) } else { String::new() }, if ab.t("tor") { ", a Tor exit" } else { "" }));
        bad |= score >= 75;
        sus |= (25..75).contains(&score);
    }
    if let Some(first) = l.arr("misp").first() {
        lines.push(format!("In your MISP: {} indicator(s), for example '{}'.", l.arr("misp").len(), first.str_or("event", "")));
        bad = true;
    }
    let seen: Vec<(&String, i64)> = l.g("seen").as_object().into_iter().flatten().map(|(w, n)| (w, n.as_i64().unwrap_or(0))).collect();
    let total: i64 = seen.iter().map(|s| s.1).sum();
    let list = seen.iter().filter(|s| s.1 > 0).map(|(w, n)| format!("{n} {w}")).collect::<Vec<_>>().join(", ");
    lines.push(format!("Seen in AVT in 30 days: {total} time(s){}.", if total > 0 { format!(" ({list})") } else { String::new() }));
    if l.t("geo") {
        let g = l.g("geo");
        lines.push(format!("Location (offline database): {}.", ["city", "regionName", "country"].iter().filter(|k| g.t(k)).map(|k| g.s(k)).collect::<Vec<_>>().join(", ")));
    }
    if l.t("internal") {
        lines.push("Internal address: it was not sent to any outside service.".into());
    }
    if l.t("blocked") {
        lines.push("Already on AVT's block list.".into());
    }
    if !truthy(e) && !l.t("internal") {
        lines.push("Outside services are off or have no key, so this is AVT's own data only.".into());
    }
    let verdict = if bad { "malicious" } else if sus || l.g("seen").t("incidents") { "suspicious" } else if truthy(e) { "no known bad reputation" } else { "unknown" };
    (verdict, lines)
}
/// The two service keys, for the vault's key rotation
pub fn secret_places() -> R<Vec<Place>> {
    let c = setting("enrich")?;
    Ok(["vt", "abuse"].into_iter().filter(|k| c.t(k)).map(|k| Place {
        name: format!("enrich.{k}"),
        get: Box::new(move || Ok(setting("enrich")?.s(k).into())),
        put: Box::new(move |v| {
            let mut c = setting("enrich")?;
            c.put(k, v);
            save("enrich", &c)
        }),
    }).collect())
}

// ======================================================================== hunt
fn hunt(value: &Value, hours: &Value, graph: bool) -> R {
    let v = or_s(value);
    let v = cut(v.trim(), 300);
    if v.chars().count() < 3 {
        bail!("Enter at least 3 characters: an address, domain, user, host, process or hash.");
    }
    let since = now() - float(hours)?.clamp(1.0, 24.0 * 90.0) * 3600.0;
    let (like, low, mut hits) = (format!("%{v}%"), v.to_lowercase(), Vec::<Value>::new());
    let assets: IndexMap<i64, Value> = q!("SELECT id, name, ip, type, dept FROM assets")?.into_iter().map(|a| (a.i("id"), a)).collect();
    let of = |r: &Value| assets.get(&r.i("asset_id")).unwrap_or(&Value::Null);
    let or = |r: &Value, k: &str, other: &str| r.or_str(k, other);
    for r in q!("SELECT e.*, c.name cname FROM conn_events e LEFT JOIN connectors c ON c.id=e.cid WHERE e.ts>=? AND (e.src_ip=? OR e.dst_ip=? OR e.sig LIKE ? OR e.msg LIKE ? OR e.host LIKE ?) ORDER BY e.ts DESC LIMIT 400", since, v, v, like, like, like).unwrap_or_default() {
        let (port, host) = (if r.t("dst_port") { format!(":{}", pystr(r.g("dst_port"))) } else { String::new() }, if r.t("host") { format!(" ({})", r.s("host")) } else { String::new() });
        let text = format!("{}: {} -> {}{port}{host}", pystr(if r.t("sig") { r.g("sig") } else { r.g("kind") }), or(&r, "src_ip", "?"), or(&r, "dst_ip", "?"));
        hits.push(json!({"ts": r.g("ts"), "where": "sensor", "source": or(&r, "cname", "sensor"), "text": text, "sev": r.g("sev"), "src": r.g("src_ip"), "dst": r.g("dst_ip"), "host": r.g("host"), "raw": cut(r.s("msg"), 300), "incident": r.g("incident")}));
    }
    for r in q!("SELECT id, ts, title, sev, evidence, asset_id, status, rule FROM incidents WHERE ts>=? AND (title LIKE ? OR evidence LIKE ?) ORDER BY ts DESC LIMIT 200", since, like, like)? {
        let (a, ev) = (of(&r), loads(&r.or_str("evidence", "[]"))?);
        let raw = ev.as_array().into_iter().flatten().map(pystr).collect::<Vec<_>>().join(" | ");
        hits.push(json!({"ts": r.g("ts"), "where": "incident", "source": format!("incident #{}", r.i("id")), "text": r.g("title"), "sev": r.g("sev"), "host": a.g("name"), "dst": a.g("ip"), "raw": cut(&raw, 600), "incident": r.g("id"), "status": r.g("status")}));
    }
    for r in q!("SELECT ts, asset_id, src, sev, msg FROM logs WHERE ts>=? AND msg LIKE ? ORDER BY id DESC LIMIT 300", since, like)? {
        let (a, msg) = (of(&r), r.s("msg"));
        hits.push(json!({"ts": r.g("ts"), "where": "log", "source": r.g("src"), "text": cut(msg, 200), "sev": r.g("sev"), "host": a.g("name"), "dst": a.g("ip"), "raw": cut(msg, 600)}));
    }
    let dns = net::dnslog();
    for d in dns[dns.len().saturating_sub(2000)..].iter().filter(|d| d.f("ts") >= since && (d.s("name").to_lowercase().contains(&low) || d.s("ip") == v || d.s("user") == v)) {
        let text = format!("{} looked up {} ({})", pystr(d.g("ip")), pystr(d.g("name")), pystr(d.g("verdict")));
        hits.push(json!({"ts": d.g("ts"), "where": "dns", "source": "DNS", "text": text, "sev": "low", "src": d.g("ip"), "raw": d.g("name")}));
    }
    for a in assets.values().filter(|a| a.s("ip") == v || a.s("name").to_lowercase().contains(&low)) {
        let text = format!("{} ({}, {}, {})", pystr(a.g("name")), or(a, "ip", "no address"), pystr(a.g("type")), or(a, "dept", "no zone"));
        hits.push(json!({"ts": now(), "where": "device", "source": "inventory", "text": text, "sev": "info", "host": a.g("name"), "dst": a.g("ip")}));
    }
    for r in q!("SELECT value, info, last FROM conn_ioc WHERE value=? OR value LIKE ?", v, like).unwrap_or_default() {
        let ts = if r.t("last") { r.g("last").clone() } else { now().into() };
        hits.push(json!({"ts": ts, "where": "intel", "source": "MISP", "text": format!("MISP indicator {}: {}", r.s("value"), cut(r.s("info"), 120)), "sev": "high"}));
    }
    for r in q!("SELECT id, ts, subject, sender, verdict, data FROM phish_reports WHERE ts>=? AND (sender LIKE ? OR subject LIKE ? OR data LIKE ?) ORDER BY id DESC LIMIT 50", since, like, like, like)? {
        let text = format!("{}: {} from {}", r.s("verdict"), cut(r.s("subject"), 100), pystr(r.g("sender")));
        hits.push(json!({"ts": r.g("ts"), "where": "phishing", "source": format!("phishing report #{}", r.i("id")), "text": text, "sev": if r.s("verdict") == "malicious" { "high" } else { "medium" }, "report": r.g("id")}));
    }
    for r in q!("SELECT ts, src_ip, service, detail FROM honey_hits WHERE ts>=? AND (src_ip=? OR detail LIKE ?) ORDER BY id DESC LIMIT 200", since, v, like).unwrap_or_default() {
        let text = format!("{} touched the {} honeypot: {}", pystr(r.g("src_ip")), pystr(r.g("service")), cut(r.s("detail"), 120));
        hits.push(json!({"ts": r.g("ts"), "where": "honeypot", "source": "honeypot", "text": text, "sev": "high", "src": r.g("src_ip")}));
    }
    hits.sort_by(|a, b| b.f("ts").total_cmp(&a.f("ts")));
    let mut counts = IndexMap::<&str, i64>::new();
    for h in &hits {
        *counts.entry(match h.s("where") {
            "sensor" => "sensor events",
            "incident" => "incidents",
            "log" => "log lines",
            "dns" => "DNS lookups",
            "device" => "devices",
            "intel" => "intel matches",
            "phishing" => "phishing reports",
            _ => "honeypot touches",
        }).or_default() += 1;
    }
    let real: Vec<&Value> = hits.iter().filter(|h| h.s("where") != "device").map(|h| h.g("ts")).collect(); // newest first
    let (first, last) = (real.last().copied(), real.first().copied());
    let mut out = json!({"value": v, "kind": kind_of(v), "hours": hours, "hits": &hits[..hits.len().min(300)], "total": hits.len(), "counts": counts, "first": first, "last": last});
    if graph {
        out.put("graph", hunt_graph(v, &hits));
    }
    Ok(out)
}
fn weight(sev: &str) -> i64 {
    ["low", "medium", "high", "critical"].iter().position(|s| *s == sev).map_or(0, |i| i as i64 + 1)
}
#[derive(Default)]
struct Graph {
    nodes: IndexMap<String, Value>,
    links: IndexMap<(String, String), Value>,
}
impl Graph {
    fn node(&mut self, id: String, kind: &str, label: &str, sev: &str) -> String {
        let shown = |s: &str| if s.is_empty() { Value::Null } else { s.into() };
        let n = self.nodes.entry(id.clone()).or_insert_with(|| json!({"id": id, "type": kind, "label": cut(label, 60), "n": 0, "sev": shown(sev)}));
        n.put("n", n.i("n") + 1);
        if !sev.is_empty() && (!n.t("sev") || weight(sev) > weight(n.s("sev"))) {
            n.put("sev", sev);
        }
        id
    }
    fn link(&mut self, a: &str, b: &str, why: &str) {
        if a != b {
            let k = if a < b { (a.to_string(), b.to_string()) } else { (b.to_string(), a.to_string()) };
            let l = self.links.entry(k).or_insert_with_key(|k| json!({"a": k.0, "b": k.1, "n": 0, "why": why}));
            l.put("n", l.i("n") + 1);
        }
    }
    /// A node linked to the anchor, unless the graph is full
    fn tie(&mut self, anchor: &str, id: String, kind: &str, label: &str, sev: &str, why: &str) {
        if self.nodes.len() < 90 {
            let n = self.node(id, kind, label, sev);
            self.link(anchor, &n, why);
        }
    }
}
fn hunt_graph(v: &str, hits: &[Value]) -> Value {
    let (mut g, low) = (Graph::default(), v.to_lowercase());
    let root = g.node(format!("q:{v}"), "query", v, "");
    g.nodes[&root].put("n", 0);
    fn once<'t>(re: &Regex, text: &'t str) -> IndexSet<&'t str> {
        re.find_iter(text).map(|m| m.as_str()).collect()
    }
    for h in hits.iter().take(250) {
        let (text, sev, place) = (format!("{} {}", or_s(h.g("text")), or_s(h.g("raw"))), h.s("sev"), h.s("where"));
        let mut anchor = root.clone();
        if h.t("incident") {
            let id = h.i("incident");
            anchor = g.node(format!("inc:{id}"), "incident", &format!("#{id} {}", if place == "incident" { h.s("text") } else { "" }), sev);
            g.link(&root, &anchor, "mentioned");
        } else if matches!(place, "phishing" | "honeypot" | "intel" | "dns") {
            anchor = g.node(format!("src:{place}"), place, h.s("source"), "");
            g.link(&root, &anchor, "seen in");
        }
        if h.t("host") {
            let n = g.node(format!("host:{}", h.s("host").to_lowercase()), "host", h.s("host"), sev);
            g.link(&anchor, &n, "on");
        }
        let mut ips = IndexSet::from([h.s("src"), h.s("dst")]);
        ips.extend(once(&IPV4, &text));
        for ip in ips.into_iter().filter(|ip| !ip.is_empty() && *ip != v) {
            g.tie(&anchor, format!("ip:{ip}"), if public(ip) { "ip" } else { "internal" }, ip, sev, "address");
        }
        for m in USER.captures_iter(&text) {
            let u = m.get(1).or(m.get(2)).map_or("", |u| u.as_str()).trim_matches('.');
            if !u.is_empty() && u != v && !rx!(r"\A(?:\d{1,3}\.){3}\d{1,3}\z").is_match(u) {
                g.tie(&anchor, format!("user:{}", u.to_lowercase()), "user", u, "", "user");
            }
        }
        for p in once(&PROC, &text).into_iter().filter(|p| p.to_lowercase() != low) {
            g.tie(&anchor, format!("proc:{}", p.to_lowercase()), "process", p, "", "process");
        }
        for p in once(&PATH, &text) {
            g.tie(&anchor, format!("file:{}", p.to_lowercase()), "file", p, "", "file");
        }
        for p in once(&HASH, &text).into_iter().filter(|p| p.to_lowercase() != low) {
            g.tie(&anchor, format!("hash:{}", p.to_lowercase()), "hash", &format!("{}…", cut(p, 16)), "", "hash");
        }
        for d in once(&DOMN, &text).into_iter().filter(|d| d.to_lowercase() != low && PROC.find(d).is_none_or(|m| m.as_str() != *d)) {
            g.tie(&anchor, format!("dom:{}", d.to_lowercase()), "domain", d, "", "domain");
        }
    }
    json!({"nodes": g.nodes.into_values().collect::<Vec<_>>(), "links": g.links.into_values().collect::<Vec<_>>()})
}

// ======================================================================== response-time metrics
fn mttr(days: &Value) -> R {
    let since = now() - int(days)?.clamp(1, 365) as f64 * 86400.0;
    let demo: HashSet<i64> = q!("SELECT id FROM assets WHERE source='demo'")?.iter().map(|r| r.i("id")).collect();
    let rows = q!("SELECT id, ts, sev, status, actions, notes, asset_id FROM incidents WHERE ts>=?", since)?;
    let mean = |v: &Vec<f64>| if v.is_empty() { Value::Null } else { json!(round0(v.iter().sum::<f64>() / v.len() as f64)) };
    let mut out = json!({"days": days, "target_min": int(setting("mttr")?.map().and_then(|m| m.get("target_min")).unwrap_or(&json!(60)))?});
    for (label, sample) in [("real", false), ("sample", true)] {
        let (mut ack, mut con, mut res, mut by, mut n) = (vec![], vec![], vec![], IndexMap::<String, Vec<f64>>::new(), 0);
        for r in rows.iter().filter(|r| demo.contains(&r.i("asset_id")) == sample) {
            n += 1;
            let (acts, notes) = (loads(&r.or_str("actions", "[]"))?, loads(&r.or_str("notes", "[]"))?);
            let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
            let (acts, notes) = (list(&acts), list(&notes));
            // seconds from the incident's start to the earliest of these
            let after = |l: Vec<&Value>| l.iter().map(|a| a.f("ts")).min_by(f64::total_cmp).map(|t| (t - r.f("ts")).max(0.0));
            ack.extend(after(acts.iter().chain(&notes).collect()));
            con.extend(after(acts.iter().filter(|a| listed("CONTAIN", a.s("action"))).collect()));
            if let Some(t) = after(acts.iter().filter(|a| a.s("action") == "resolve").collect()) {
                res.push(t);
                by.entry(r.s("sev").into()).or_default().push(t);
            }
        }
        let by: Map<String, Value> = by.iter().map(|(k, v)| (k.clone(), mean(v))).collect();
        out.put(label, json!({"incidents": n, "acknowledged": ack.len(), "contained": con.len(), "resolved": res.len(), "mtta": mean(&ack), "mttc": mean(&con), "mttr": mean(&res), "by_sev": by}));
    }
    out.put("note", "Measured from actions recorded on incidents: first action or note (acknowledged), first isolate, block or disable (contained), and Resolve. Incidents closed outside AVT are not counted.");
    Ok(out)
}

// ======================================================================== routes
pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x"]) || s.len() < 3 {
        return Ok(None);
    }
    let arg = s.get(3).copied().unwrap_or("");
    let given = |k: &str, other: Value| if d.t(k) { d.g(k).clone() } else { other };
    ok(match (s[2], m, arg) {
        ("phish", "GET", "") => json!({"items": q!("SELECT id,ts,subject,sender,verdict,score,incident FROM phish_reports ORDER BY id DESC LIMIT 200")?}),
        ("phish", "GET", "settings") => setting("phish")?,
        ("phish", "GET", a) if is_digits(a) => phish_get(a)?,
        ("phish", "POST", "") => phish_submit(d)?,
        ("phish", "POST", "settings") => phish_settings(d)?,
        ("phish", "POST", a) if is_digits(a) && s.get(4) == Some(&"incident") => phish_incident(a)?,
        ("enrichcfg", "GET", _) => en_public()?,
        ("enrichcfg", ..) => en_save(d)?,
        ("enrich", "GET", _) => enrich(d.g("value"))?,
        ("hunt", "GET", _) => hunt(d.g("value"), &given("hours", json!(168)), true)?,
        ("mttr", "GET", _) => mttr(&given("days", json!(30)))?,
        ("mttr", ..) => {
            let t = if d.has("target_min") { int(d.g("target_min"))? } else { 60 };
            save("mttr", &json!({"target_min": t.clamp(5, 10080)}))?;
            mttr(&json!(30))?
        }
        _ => return Ok(None),
    })
}
