//! avt_analyze.py: packet capture analysis (like a first pass in Wireshark) and static file analysis. An upload is untrusted
//! data: AVT only reads its bytes, never runs a file, never opens a URL found in it and never unpacks an archive.
use crate::http::{Routed, ok, push};
use crate::py::*;
use crate::{auth, bail, core, db, honey, ipaddr, nx52, q, q1, rx, x};
use indexmap::{IndexMap, IndexSet};
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/analyze.json")).unwrap());
static BAD_UA: LazyLock<regex::Regex> = LazyLock::new(|| re_of(T.g("BAD_UA")));
static BAD_DL: LazyLock<regex::Regex> = LazyLock::new(|| re_of(T.g("BAD_DL")));
static HTTP_REQ: LazyLock<Bytes> = LazyLock::new(|| bytes_re(T.g("HTTP_REQ")));
static URL_RE: LazyLock<Bytes> = LazyLock::new(|| bytes_re(T.g("URL_RE")));
static IP_RE: LazyLock<Bytes> = LazyLock::new(|| bytes_re(T.g("IP_RE")));
static DOM_RE: LazyLock<Bytes> = LazyLock::new(|| bytes_re(T.g("DOM_RE")));
static SUS_STR: LazyLock<Vec<(Bytes, &str, &str)>> = LazyLock::new(|| T.arr("SUS_STR").iter().map(|r| (bytes_re(&r[0]), r[1].as_str().unwrap(), r[2].as_str().unwrap())).collect());
type Bytes = regex::bytes::Regex;

/// A pattern over bytes, where classes such as \s and \b know ASCII only
fn bytes_re(v: &Value) -> Bytes {
    regex::bytes::RegexBuilder::new(v.s("$re")).case_insensitive(v.t("i")).multi_line(v.t("m")).dot_matches_new_line(v.t("s")).unicode(false).build().unwrap()
}
macro_rules! brx {
    ($p:expr) => {{
        static RX: LazyLock<Bytes> = LazyLock::new(|| regex::bytes::RegexBuilder::new($p).unicode(false).build().unwrap());
        &*RX
    }};
}
pub fn init() -> R<()> {
    db::script("CREATE TABLE IF NOT EXISTS analyses(id INTEGER PRIMARY KEY, ts REAL, kind TEXT, name TEXT, sha256 TEXT, verdict TEXT, data TEXT, incident INTEGER, owner TEXT)")
}
fn latin(b: &[u8]) -> String {
    b.iter().map(|b| *b as char).collect()
}
/// b[from:to], as tolerant as a Python slice
fn part(b: &[u8], from: usize, to: usize) -> &[u8] {
    let to = to.min(b.len());
    &b[from.min(to)..to]
}
fn short() -> Ex {
    Ex::other("error", "unpack requires a buffer of more bytes")
}

// ======================================================================== capture reading
/// Reads numbers in the byte order of the file
#[derive(Clone, Copy)]
struct Order(bool);
impl Order {
    fn u16(self, b: &[u8], o: usize) -> R<u16> {
        let v: [u8; 2] = b.get(o..o + 2).ok_or_else(short)?.try_into().unwrap();
        Ok(if self.0 { u16::from_le_bytes(v) } else { u16::from_be_bytes(v) })
    }
    fn u32(self, b: &[u8], o: usize) -> R<u32> {
        let v: [u8; 4] = b.get(o..o + 4).ok_or_else(short)?.try_into().unwrap();
        Ok(if self.0 { u32::from_le_bytes(v) } else { u32::from_be_bytes(v) })
    }
}
const NET: Order = Order(false);
const LE: [u8; 4] = [0x4d, 0x3c, 0x2b, 0x1a];

/// Calls f with (time, link type, frame) of each packet in a pcap or pcapng file.
fn packets<'a>(b: &'a [u8], mut f: impl FnMut(f64, u32, &'a [u8])) -> R<()> {
    if b.len() < 24 {
        bail!("The file is too short to be a packet capture.");
    }
    let (most, mut n) = (T.i("MAX_PKTS"), 0);
    let kind = match b[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] => Some((true, 1e6)),
        [0xa1, 0xb2, 0xc3, 0xd4] => Some((false, 1e6)),
        [0x4d, 0x3c, 0xb2, 0xa1] => Some((true, 1e9)),
        [0xa1, 0xb2, 0x3c, 0x4d] => Some((false, 1e9)),
        _ => None,
    };
    if let Some((little, unit)) = kind {
        let e = Order(little);
        let (lt, mut o) = (e.u32(b, 20)? & 0x0fff_ffff, 24);
        while o + 16 <= b.len() && n < most {
            let (s, us, len) = (e.u32(b, o)?, e.u32(b, o + 4)?, e.u32(b, o + 8)? as usize);
            o += 16;
            if len > 262_144 || o + len > b.len() {
                break;
            }
            f(s as f64 + us as f64 / unit, lt, &b[o..o + len]);
            o += len;
            n += 1;
        }
        return Ok(());
    }
    if b[..4] != [0x0a, 0x0d, 0x0d, 0x0a] {
        bail!("This is not a pcap or pcapng file. In Wireshark use File, Save As, and choose pcap or pcapng.");
    }
    if b[8..12] != LE && b[8..12] != [0x1a, 0x2b, 0x3c, 0x4d] {
        bail!("This pcapng file has an unknown byte order.");
    }
    let (mut e, mut o, mut ifs) = (Order(b[8..12] == LE), 0, Vec::<(u32, i32)>::new());
    while o + 12 <= b.len() && n < most {
        let (bt, bl) = (e.u32(b, o)?, e.u32(b, o + 4)? as usize);
        if bl < 12 || o + bl > b.len() {
            break;
        }
        let body = &b[o + 8..o + bl - 4];
        match bt {
            0x0a0d_0d0a => {
                e = Order(part(body, 0, 4) == LE);
                ifs.clear();
            }
            1 => {
                let (lt, mut res, mut p) = (e.u16(body, 0)? as u32, 6, 8);
                while p + 4 <= body.len() {
                    let (code, len) = (e.u16(body, p)?, e.u16(body, p + 2)? as usize);
                    if code == 0 {
                        break;
                    }
                    if code == 9 && len >= 1 {
                        let v = *body.get(p + 4).ok_or_else(Ex::index)?; // if_tsresol: the unit of the time stamps
                        res = if v & 0x80 == 0 { (v & 0x7f) as i32 } else { -((v & 0x7f) as i32) };
                    }
                    p += 4 + len.div_ceil(4) * 4;
                }
                ifs.push((lt, res));
            }
            6 if body.len() >= 20 => {
                let t = ((e.u32(body, 4)? as u64) << 32) | e.u32(body, 8)? as u64;
                let (lt, res) = ifs.get(e.u32(body, 0)? as usize).copied().unwrap_or((1, 6));
                let unit = if res >= 0 { 10f64.powi(res) } else { 2f64.powi(-res) };
                f(t as f64 / unit, lt, part(body, 20, 20 + e.u32(body, 12)? as usize));
                n += 1;
            }
            3 if body.len() >= 4 => {
                f(0.0, ifs.first().map_or(1, |i| i.0), &body[4..]);
                n += 1;
            }
            _ => {}
        }
        o += bl;
    }
    Ok(())
}
/// The IP packet inside a frame of a supported link type, and whether it is version 4
fn l3(lt: u32, fr: &[u8]) -> Option<(bool, &[u8])> {
    let ether = |t: u16, o: usize| match t {
        0x0800 => Some((true, part(fr, o, fr.len()))),
        0x86dd => Some((false, part(fr, o, fr.len()))),
        _ => None,
    };
    let at = |o: usize| NET.u16(fr, o).ok();
    match lt {
        1 => {
            let (mut t, mut o) = (at(12)?, 14);
            if fr.len() < 14 {
                return None;
            }
            while matches!(t, 0x8100 | 0x88a8) && fr.len() >= o + 4 {
                (t, o) = (at(o + 2)?, o + 4);
            }
            ether(t, o)
        }
        101 | 12 | 228 | 229 => match fr.first()? >> 4 {
            4 => Some((true, fr)),
            6 => Some((false, fr)),
            _ => None,
        },
        113 => ether(at(14)?, 16),
        276 if fr.len() >= 20 => ether(at(0)?, 20),
        0 => match Order(true).u32(fr, 0).ok()? {
            2 => Some((true, &fr[4..])),
            24 | 28 | 30 => Some((false, &fr[4..])),
            _ => None,
        },
        _ => None,
    }
}
/// (source, destination, protocol number, transport bytes)
fn l4(v4: bool, ip: &[u8]) -> Option<(IpAddr, IpAddr, u8, &[u8])> {
    if v4 {
        if ip.len() < 20 || NET.u16(ip, 6).ok()? & 0x1fff != 0 {
            return None; // later fragments carry no header
        }
        let (ihl, tot) = ((ip[0] & 15) as usize * 4, NET.u16(ip, 2).ok()? as usize);
        let addr = |o: usize| IpAddr::V4(Ipv4Addr::new(ip[o], ip[o + 1], ip[o + 2], ip[o + 3]));
        return Some((addr(12), addr(16), ip[9], part(ip, ihl, if tot >= ihl { tot } else { ip.len() })));
    }
    if ip.len() < 40 {
        return None;
    }
    let (mut next, mut o) = (ip[6], 40);
    while matches!(next, 0 | 43 | 60) && ip.len() >= o + 8 {
        (next, o) = (ip[o], o + (ip[o + 1] as usize + 1) * 8);
    }
    let addr = |o: usize| IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&ip[o..o + 16]).unwrap()));
    Some((addr(8), addr(24), next, part(ip, o, ip.len())))
}
fn dns_name(b: &[u8], mut o: usize) -> (String, usize) {
    let (mut labels, mut end, mut depth) = (vec![], None, 0);
    while o < b.len() && depth < 20 {
        let n = b[o] as usize;
        if n == 0 {
            o += 1;
            break;
        }
        if n & 0xc0 == 0xc0 {
            let Some(low) = b.get(o + 1) else { return (String::new(), b.len()) };
            end.get_or_insert(o + 2);
            o = ((n & 0x3f) << 8) | *low as usize;
            depth += 1;
            continue;
        }
        labels.push(latin(part(b, o + 1, o + 1 + n)));
        o += 1 + n;
    }
    (labels.join(".").to_lowercase(), end.unwrap_or(o))
}
/// The name and record type a DNS question asks for; None for an answer
fn dns_query(p: &[u8]) -> Option<(String, Option<u16>)> {
    if p.len() < 12 || NET.u16(p, 4).ok()? == 0 || p[2] & 0x80 != 0 {
        return None;
    }
    let (name, o) = dns_name(p, 12);
    let kind = if o + 4 > p.len() { None } else { NET.u16(p, o).ok() };
    Some((name, kind)).filter(|q| !q.0.is_empty())
}
/// Server name from a TLS ClientHello
fn sni(p: &[u8]) -> Option<String> {
    let two = |o: usize| NET.u16(p, o).ok().map(|v| v as usize);
    if p.len() < 43 || p[0] != 0x16 || p[5] != 1 {
        return None;
    }
    let mut o = 43;
    o += 1 + *p.get(o)? as usize;
    o += 2 + two(o)?;
    o += 1 + *p.get(o)? as usize;
    let end = (o + 2 + two(o)?).min(p.len());
    o += 2;
    while o + 4 <= end {
        let (t, len) = (two(o)?, two(o + 2)?);
        o += 4;
        if t == 0 && len > 5 {
            return Some(latin(part(p, o + 5, o + 5 + two(o + 3)?)).to_lowercase()).filter(|s| !s.is_empty());
        }
        o += len;
    }
    None
}
fn http_req(p: &[u8]) -> Option<Value> {
    let m = HTTP_REQ.captures(part(p, 0, 4096))?;
    let mut h = BTreeMap::new();
    let text = part(p, 0, 8192);
    let mut rest = text;
    for i in 0..40 {
        let at = rest.windows(2).position(|w| w == b"\r\n");
        let line = &rest[..at.unwrap_or(rest.len())];
        if i > 0 {
            if line.is_empty() {
                break;
            }
            if let Some(c) = line.iter().position(|c| *c == b':') {
                h.insert(latin(line[..c].trim_ascii()).to_ascii_lowercase(), cut(&latin(line[c + 1..].trim_ascii()), 300).to_string());
            }
        }
        let Some(at) = at else { break };
        rest = &rest[at + 2..];
    }
    let of = |k: &str| h.get(k).cloned().unwrap_or_default();
    // only the kind of login is kept, never the password or token
    let auth = of("authorization");
    let auth = match auth.split_once(' ') {
        Some((kind, _)) => format!("{kind} ***"),
        None if auth.is_empty() => auth,
        None => "***".into(),
    };
    Some(json!({"method": latin(&m[1]), "uri": cut(&latin(&m[2]), 400), "host": of("host"), "ua": of("user-agent"), "auth": auth}))
}
fn inside(a: IpAddr) -> bool {
    ipaddr::is_private(a) || a.is_loopback() || ipaddr::is_link_local(a) || a.is_multicast()
}
fn entropy<K: std::hash::Hash + Eq>(s: impl Iterator<Item = K>) -> f64 {
    let (mut c, mut n) = (IndexMap::<K, u64>::new(), 0u64);
    for k in s {
        *c.entry(k).or_default() += 1;
        n += 1;
    }
    let sum: f64 = c.values().map(|v| *v as f64 / n as f64).map(|p| p * p.log2()).sum();
    if n == 0 { 0.0 } else { -sum }
}
fn byte_entropy(b: &[u8]) -> f64 {
    let mut c = [0u64; 256];
    b.iter().for_each(|b| c[*b as usize] += 1);
    let sum: f64 = c.iter().filter(|c| **c > 0).map(|v| *v as f64 / b.len() as f64).map(|p| p * p.log2()).sum();
    if b.is_empty() { 0.0 } else { -sum }
}
fn port_name(p: u16) -> Option<&'static str> {
    T.g("PORT_NAME").g(&p.to_string()).as_str()
}
struct Flow {
    pkts: i64,
    bytes: i64,
    first: f64,
    last: f64,
}
/// Findings of one analysis, worst first at the end
#[derive(Default)]
struct Findings(Vec<Value>);
fn weight(sev: &str) -> i64 {
    ["low", "medium", "high", "critical"].iter().position(|s| *s == sev).map_or(0, |i| i as i64 + 1)
}
impl Findings {
    fn sorted(mut self) -> Vec<Value> {
        self.0.sort_by_key(|f| -weight(f.s("sev")));
        self.0
    }
    fn any(&self, sev: &str) -> bool {
        self.0.iter().any(|f| f.s("sev") == sev)
    }
}
fn most_common<K: Clone>(c: &IndexMap<K, i64>, n: usize) -> Vec<(K, i64)> {
    let mut l: Vec<(K, i64)> = c.iter().map(|(k, v)| (k.clone(), *v)).collect();
    l.sort_by_key(|e| std::cmp::Reverse(e.1));
    l.truncate(n);
    l
}
fn analyse_pcap(b: &[u8], name: &str) -> R {
    if b.len() as i64 > T.i("MAX_PCAP") {
        bail!("The capture is larger than 40 MB. Cut it in Wireshark (File, Export Specified Packets) and try again.");
    }
    type Key = (IpAddr, IpAddr, u16, u16, u8);
    let (t0, mut n, mut skipped, mut span) = (now(), 0, 0, None::<(f64, f64)>);
    let (mut lts, mut flows) = (IndexMap::<u32, i64>::new(), IndexMap::<Key, Flow>::new());
    let (mut dns, mut http, mut tls, mut creds) = (Vec::<(f64, IpAddr, IpAddr, String, Option<u16>)>::new(), vec![], vec![], vec![]);
    let mut syn = IndexMap::<IpAddr, (BTreeSet<u16>, HashSet<IpAddr>)>::new();
    let mut starts = IndexMap::<(IpAddr, IpAddr, u16), Vec<f64>>::new();
    let (mut protos, mut talkers) = (IndexMap::<String, i64>::new(), IndexMap::<IpAddr, i64>::new());
    packets(b, |ts, lt, fr| {
        n += 1;
        *lts.entry(lt).or_default() += 1;
        let Some((src, dst, pr, tp)) = l3(lt, fr).and_then(|(v, ip)| l4(v, ip)) else {
            skipped += 1;
            return;
        };
        if ts != 0.0 {
            span = Some(span.map_or((ts, ts), |(a, z)| (a.min(ts), z.max(ts))));
        }
        let (mut sp, mut dp, mut payload) = (0, 0, &tp[..0]);
        let two = |o: usize| u16::from_be_bytes([tp[o], tp[o + 1]]);
        if pr == 6 && tp.len() >= 20 {
            (sp, dp, payload) = (two(0), two(2), part(tp, (tp[12] >> 4) as usize * 4, tp.len()));
            if tp[13] & 0x12 == 0x02 {
                let s = syn.entry(src).or_default();
                s.0.insert(dp);
                s.1.insert(dst);
                starts.entry((src, dst, dp)).or_default().push(ts);
            }
        } else if pr == 17 && tp.len() >= 8 {
            (sp, dp, payload) = (two(0), two(2), &tp[8..]);
        }
        let f = flows.entry((src, dst, sp, dp, pr)).or_insert(Flow { pkts: 0, bytes: 0, first: ts, last: ts });
        (f.pkts, f.bytes, f.last) = (f.pkts + 1, f.bytes + fr.len() as i64, ts);
        *protos.entry(port_name(dp).or(port_name(sp)).map_or_else(|| proto_name(pr), String::from)).or_default() += fr.len() as i64;
        *talkers.entry(src).or_default() += fr.len() as i64;
        if payload.is_empty() {
            return;
        }
        if pr == 17 && (sp == 53 || dp == 53) {
            dns.extend(dns_query(payload).map(|(name, kind)| (ts, src, dst, name, kind)));
        }
        if pr != 6 {
            return;
        }
        if matches!(dp, 80 | 8080 | 8000 | 8888) || [b"GET ", b"POST", b"PUT ", b"HEAD"].iter().any(|m| payload.starts_with(*m)) {
            if let Some(mut h) = http_req(payload) {
                h.merge(&json!({"ts": ts, "src": src, "dst": dst, "dport": dp}));
                http.push(h);
            }
        }
        if payload[0] == 0x16 {
            tls.extend(sni(payload).map(|s| json!({"ts": ts, "src": src, "dst": dst, "sni": s})));
        }
        if matches!(dp, 21 | 110 | 143 | 23) && payload.len() < 200 {
            if let Some(m) = brx!(r"(?i)\A(USER|PASS|LOGIN|AUTH)\s+(\S+)").captures(payload) {
                creds.push((src, dst, dp, latin(&m[1]).to_uppercase(), latin(part(&m[2], 0, 2))));
            }
        }
    })?;
    if n == 0 {
        bail!("The capture holds no packets.");
    }
    let mut out = Findings::default();
    let mut add = |sev: &str, title: String, why: String, mitre: &str, evidence: Vec<String>, who: Option<&Value>| {
        out.0.push(json!({"sev": sev, "title": title, "why": why, "mitre": mitre, "evidence": evidence.iter().take(8).collect::<Vec<_>>(), "src": who}));
    };
    for (s, (ports, hosts)) in &syn {
        if ports.len() >= 20 || hosts.len() >= 15 {
            let list: Vec<String> = ports.iter().take(20).map(|p| p.to_string()).collect();
            add("high", format!("Port scan from {s}"), format!("{s} tried {} ports on {} host(s) with connection requests only.", ports.len(), hosts.len()), "T1046 Network Service Discovery",
                vec![format!("ports: {}{}", list.join(", "), if ports.len() > 20 { "..." } else { "" })], Some(&json!(s)));
        }
    }
    // beaconing: regular connection starts to the same place
    for ((s, d, p), times) in &starts {
        let mut t: Vec<f64> = times.iter().copied().filter(|t| *t != 0.0).collect();
        t.sort_by(f64::total_cmp);
        let gaps: Vec<f64> = t.windows(2).map(|w| w[1] - w[0]).filter(|g| *g > 0.0).collect();
        if t.len() < 6 || gaps.len() < 5 {
            continue;
        }
        let mu = gaps.iter().sum::<f64>() / gaps.len() as f64;
        let sd = (gaps.iter().map(|g| (g - mu).powi(2)).sum::<f64>() / gaps.len() as f64).sqrt();
        if mu >= 2.0 && sd / mu < 0.15 && !inside(*d) {
            let at = |t: f64| strftime_utc("%H:%M:%S", t);
            add("high", format!("Regular beacon from {s} to {d}:{p}"), format!("{} connections every {mu:.1} s (variation {:.0}%). Malware that checks in with its controller often looks like this; so do some update agents.", t.len(), sd / mu * 100.0),
                "T1071 Application Layer Protocol", vec![format!("first {} UTC, last {} UTC", at(t[0]), at(t[t.len() - 1]))], Some(&json!(s)));
        }
    }
    // DNS tunnelling and odd names
    let mut by_base = IndexMap::<(IpAddr, &str), IndexSet<&str>>::new();
    for (_, src, _, name, _) in &dns {
        let base = name.rmatch_indices('.').nth(1).map_or(name.as_str(), |(i, _)| &name[i + 1..]);
        by_base.entry((*src, base)).or_default().insert(name);
    }
    for ((s, base), names) in &by_base {
        let long = names.iter().filter(|n| n.chars().count() > 52 || n.split('.').any(|l| l.chars().count() > 40)).count();
        let odd = names.iter().map(|n| n.split('.').next().unwrap_or("")).filter(|l| rx!("[0-9a-f]{20,}").is_match(l) || l.chars().count() > 24 && entropy(l.chars()) > 4.0).count();
        if names.len() >= 25 && (long > 0 || odd > 0) || long >= 5 || odd >= 8 {
            let mut l: Vec<String> = names.iter().map(|n| n.to_string()).collect();
            l.sort_by_key(|n| std::cmp::Reverse(n.chars().count()));
            l.truncate(5);
            add("high", format!("Possible DNS tunnelling to {base}"), format!("{s} asked for {} different names under {base}; {long} are very long and {odd} look encoded.", names.len()), "T1071.004 DNS", l, Some(&json!(s)));
        }
    }
    let txt: Vec<&String> = dns.iter().filter(|d| d.4 == Some(16)).map(|d| &d.3).collect();
    if txt.len() >= 20 {
        add("medium", "Many DNS TXT lookups".into(), format!("{} TXT lookups; TXT records can carry commands or data.", txt.len()), "T1071.004 DNS", txt.iter().take(5).map(|s| s.to_string()).collect(), None);
    }
    for h in &http {
        let (src, uri, ua) = (h.s("src"), h.s("uri"), h.s("ua"));
        let host = if h.t("host") { h.s("host") } else { h.s("dst") };
        if BAD_DL.is_match(uri.split('#').next().unwrap()) {
            add("high", format!("Program downloaded over HTTP by {src}"), format!("{} http://{host}{}", h.s("method"), cut(uri, 120)), "T1105 Ingress Tool Transfer", vec![format!("user agent: {}", if ua.is_empty() { "(none)" } else { cut(ua, 120) })], Some(h.g("src")));
        }
        if BAD_UA.is_match(ua) {
            add("medium", format!("Script or tool user agent from {src}"), format!("'{}' to {host}", cut(ua, 80)), "T1059 Command and Scripting Interpreter", vec![cut(uri, 150).into()], Some(h.g("src")));
        }
        if h.s("auth").to_lowercase().starts_with("basic ") {
            add("high", "Password sent in clear text (HTTP Basic)".into(), format!("{src} to {host}: anyone on the path can read it."), "T1040 Network Sniffing", vec!["Authorization: Basic ***".into()], Some(h.g("src")));
        }
    }
    for (src, dst, port, field, start) in &creds {
        add("high", format!("Clear-text {} credentials", port_name(*port).unwrap_or("").to_uppercase()), format!("{src} sent {field} to {dst}:{port} without encryption."), "T1040 Network Sniffing", vec![format!("{field} {start}***")], Some(&json!(src)));
    }
    let outbound = |k: &Key| k.4 == 6 && inside(k.0) && !inside(k.1);
    for (k, f) in flows.iter().filter(|(k, f)| f.bytes > 20_000_000 && outbound(k)) {
        add("medium", format!("Large upload from {}", k.0), format!("{:.1} MB to {}:{}.", f.bytes as f64 / 1e6, k.1, k.3), "T1048 Exfiltration Over Alternative Protocol", vec![format!("{} packets", f.pkts)], Some(&json!(k.0)));
    }
    for (k, f) in flows.iter().filter(|(k, _)| matches!(k.3, 4444 | 1337 | 31337 | 6667 | 6697 | 5555 | 9001 | 9050 | 1080) && outbound(k)).take(5) {
        add("medium", format!("Connection to a port tools often use ({})", k.3), format!("{} to {}:{}", k.0, k.1, k.3), "T1571 Non-Standard Port", vec![format!("{} packets", f.pkts)], Some(&json!(k.0)));
    }
    // known-bad addresses or names (MISP indicators and the AVT block list)
    let ips: IndexSet<IpAddr> = flows.keys().flat_map(|k| [k.0, k.1]).collect();
    let ip_text: HashSet<String> = ips.iter().map(|i| i.to_string()).collect();
    let hosts = http.iter().map(|h| h.s("host")).filter(|h| !h.is_empty()).map(|h| h.split(':').next().unwrap().to_string());
    let names: BTreeSet<String> = dns.iter().map(|d| d.3.clone()).chain(tls.iter().map(|t| t.s("sni").to_string())).chain(hosts).collect();
    let mut hits = vec![];
    for r in q!("SELECT type, value, info FROM conn_ioc").unwrap_or_default() {
        if ip_text.contains(r.s("value")) || names.contains(r.s("value")) {
            hits.push(format!("{} ({}): {}", r.s("value"), r.s("type"), cut(r.s("info"), 80)));
        }
    }
    for r in q!("SELECT ip FROM blocklist")?.iter().filter(|r| ip_text.contains(r.s("ip"))) {
        hits.push(format!("{} is on AVT's block list", r.s("ip")));
    }
    if !hits.is_empty() {
        add("critical", "Known-bad indicator in the capture".into(), "These addresses or names are in your threat intelligence.".into(), "T1071 Application Layer Protocol", hits, None);
    }
    let verdict = if out.any("critical") { "malicious" } else if out.any("high") { "suspicious" } else if out.0.is_empty() { "nothing found" } else { "review" };
    let mut top: Vec<(&Key, &Flow)> = flows.iter().collect();
    top.sort_by_key(|f| std::cmp::Reverse(f.1.bytes));
    let top: Vec<Value> = top.iter().take(25).map(|(k, f)| json!({"src": k.0, "dst": k.1, "sport": k.2, "dport": k.3, "proto": proto_name(k.4), "pkts": f.pkts, "bytes": f.bytes, "first": f.first, "last": f.last})).collect();
    let mut outside: Vec<String> = ips.iter().filter(|i| !inside(**i)).map(|i| i.to_string()).collect();
    outside.sort();
    outside.truncate(200);
    let (first, last) = (span.map(|s| s.0), span.map(|s| s.1));
    let list: Vec<Value> = dns.iter().take(200).map(|d| json!({"ts": d.0, "src": d.1, "server": d.2, "name": d.3, "type": d.4})).collect();
    Ok(json!({"kind": "pcap", "name": cut(name, 120), "sha256": sha256(b), "size": b.len(), "verdict": verdict, "packets": n, "skipped": skipped, "first": first, "last": last,
        "duration": span.map_or(json!(0), |(a, z)| json!(round(z - a, 2))), "link_types": lts.iter().map(|(k, v)| (k.to_string(), json!(v))).collect::<Map<_, _>>(), "hosts": ips.len(), "flows": flows.len(), "top_flows": top,
        "protocols": most_common(&protos, 10).iter().map(|p| json!({"name": p.0, "bytes": p.1})).collect::<Vec<_>>(), "talkers": most_common(&talkers, 8).iter().map(|p| json!({"ip": p.0, "bytes": p.1})).collect::<Vec<_>>(),
        "dns": list, "dns_total": dns.len(), "http": &http[..http.len().min(100)], "tls": &tls[..tls.len().min(150)], "findings": out.sorted().into_iter().take(60).collect::<Vec<_>>(),
        "iocs": {"ips": outside, "domains": names.iter().take(200).collect::<Vec<_>>()}, "took": round(now() - t0, 2),
        "note": "A first pass, like opening the capture in Wireshark with a checklist. Findings are leads to check, not proof."}))
}
fn proto_name(p: u8) -> String {
    match p {
        6 => "tcp".into(),
        17 => "udp".into(),
        1 => "icmp".into(),
        58 => "icmpv6".into(),
        n => n.to_string(),
    }
}

// ======================================================================== static file analysis
fn file_type(b: &[u8]) -> &'static str {
    let known: [(&[u8], &str); 14] = [
        (b"MZ", "Windows program (PE)"),
        (b"\x7fELF", "Linux program (ELF)"),
        (b"%PDF", "PDF document"),
        (b"PK\x03\x04", "ZIP archive (or Office 2007+ file)"),
        (b"\xd0\xcf\x11\xe0", "Old Office document (OLE)"),
        (b"Rar!", "RAR archive"),
        (b"7z\xbc\xaf", "7-Zip archive"),
        (b"\x1f\x8b", "GZIP archive"),
        (b"{\\rtf", "RTF document"),
        (b"#!", "Script"),
        (b"\xca\xfe\xba\xbe", "Java class or macOS program"),
        (b"\xcf\xfa\xed\xfe", "macOS program (Mach-O)"),
        (b"L\x00\x00\x00\x01\x14\x02\x00", "Windows shortcut (LNK)"),
        (b"CD001", "ISO image"),
    ];
    if let Some(k) = known.iter().find(|k| b.starts_with(k.0)) {
        return k.1;
    }
    if part(b, 32769, 32774) == b"CD001" {
        "ISO image"
    } else if std::str::from_utf8(part(b, 0, 4096)).is_ok() {
        "Text or script"
    } else {
        "Unknown binary"
    }
}
/// Headers of a Windows program
fn pe(b: &[u8]) -> Option<Value> {
    let e = Order(true);
    let (d, w) = (|o: usize| e.u32(b, o).ok(), |o: usize| e.u16(b, o).ok());
    let o = d(0x3c)? as usize;
    if part(b, o, o + 4) != b"PE\x00\x00" {
        return None;
    }
    let (machine, nsec, made, opt, chars) = (w(o + 4)?, w(o + 6)?, d(o + 8)? as i64, w(o + 20)? as usize, w(o + 22)?);
    let mut secs = vec![];
    for i in 0..nsec.min(40) as usize {
        let s = o + 24 + opt + i * 40;
        let name = part(b, s, s + 8);
        let name = &name[..name.iter().rposition(|c| *c != 0).map_or(0, |i| i + 1)];
        let (size, at, ch) = (d(s + 16)? as usize, d(s + 20)? as usize, d(s + 36)?);
        secs.push(json!({"name": latin(name), "size": size, "entropy": round(byte_entropy(part(b, at, at + size)), 2), "exec": ch & 0x2000_0000 != 0, "write": ch & 0x8000_0000 != 0}));
    }
    let imports: BTreeSet<String> = brx!(r"([A-Za-z0-9_-]{2,40}\.(?:dll|DLL))\x00").captures_iter(b).map(|m| latin(&m[1]).to_lowercase()).collect();
    let machine = match machine {
        0x14c => "x86".into(),
        0x8664 => "x64".into(),
        0xaa64 => "ARM64".into(),
        m => format!("{m:#x}"),
    };
    let made = if 0 < made && made < 4_102_444_800 { strftime_utc("%Y-%m-%d", made as f64) } else { "unknown".into() };
    Some(json!({"machine": machine, "compiled": made, "dll": chars & 0x2000 != 0, "sections": secs, "imports": imports.iter().take(40).collect::<Vec<_>>()}))
}
pub fn md5(b: &[u8]) -> String {
    hex(&md5::Md5::digest(b))
}
fn analyse_file(b: &[u8], name: &str) -> R {
    if b.len() as i64 > T.i("MAX_FILE") {
        bail!("The file is larger than 25 MB.");
    }
    if b.is_empty() {
        bail!("The file is empty.");
    }
    let (kind, mut out) = (file_type(b), Findings::default());
    let mut add = |sev: &str, title: &str, why: &str, mitre: &str, evidence: &[String]| out.0.push(json!({"sev": sev, "title": title, "why": why, "mitre": mitre, "evidence": &evidence[..evidence.len().min(6)]}));
    let ext = name.rsplit_once('.').map_or(String::new(), |n| n.1.to_lowercase());
    let program = kind.starts_with("Windows program");
    if program && !matches!(&*ext, "exe" | "dll" | "sys" | "scr" | "com" | "cpl" | "ocx") {
        add("high", "A program pretending to be another file type", &format!("The name ends in .{} but the content is a Windows program.", if ext.is_empty() { "(none)" } else { &ext }), "T1036 Masquerading", &[]);
    }
    if rx!(i r"\.(pdf|docx?|xlsx?|jpg|png|txt)\.(exe|scr|js|vbs|hta|bat|cmd|lnk)$").is_match(name) {
        add("high", "Double file extension", &format!("'{name}' hides its real type behind a familiar one."), "T1036.007 Double File Extension", &[]);
    }
    if matches!(&*ext, "hta" | "js" | "jse" | "vbs" | "vbe" | "wsf" | "lnk" | "iso" | "img" | "one" | "xll" | "chm") {
        add("medium", &format!(".{ext} files are a common way in"), "Attackers send this type because it runs code when opened.", "T1204.002 Malicious File", &[]);
    }
    let pe = if program { pe(b) } else { None };
    if let Some(p) = &pe {
        let list = |f: &dyn Fn(&Value) -> Option<String>| p.arr("sections").iter().filter_map(f).collect::<Vec<_>>();
        let packed = list(&|s| (s.f("entropy") > 7.2 && s.i("size") > 4096).then(|| format!("{} entropy {}", s.s("name"), pystr(s.g("entropy")))));
        if !packed.is_empty() {
            add("medium", "Packed or encrypted program sections", "High-entropy sections often hide code from scanners.", "T1027.002 Software Packing", &packed);
        }
        let both = list(&|s| (s.t("exec") && s.t("write")).then(|| s.s("name").into()));
        if !both.is_empty() {
            add("medium", "Section that is both writable and executable", "Self-modifying or unpacking code needs this; normal programs rarely do.", "T1027 Obfuscated Files or Information", &both);
        }
        if p.arr("sections").iter().any(|s| s.s("name").to_lowercase().starts_with("upx")) {
            add("low", "UPX packer", "The program is packed with UPX.", "T1027.002 Software Packing", &[]);
        }
    }
    let mut names: Vec<String> = vec![];
    if kind.starts_with("ZIP") {
        names = zip::ZipArchive::new(std::io::Cursor::new(b)).map(|mut z| (0..z.len().min(300)).filter_map(|i| Some(z.by_index_raw(i).ok()?.name().ok()?.into_owned())).collect()).unwrap_or_default();
        let low = |n: &String| n.to_lowercase();
        if names.iter().any(|n| ["word/vbaproject", "xl/vbaproject", "ppt/vbaproject"].iter().any(|p| low(n).starts_with(p))) {
            add("high", "Office file with macros", "The document carries VBA macros.", "T1204.002 Malicious File", &names.iter().filter(|n| low(n).contains("vba")).take(3).cloned().collect::<Vec<_>>());
        }
        let bad: Vec<String> = names.iter().filter(|n| rx!(i r"\.(exe|scr|js|vbs|hta|lnk|bat|cmd|ps1|iso|dll)$").is_match(n)).cloned().collect();
        if !bad.is_empty() {
            add("high", "Archive holds programs or scripts", "Opening these would run code.", "T1204.002 Malicious File", &bad);
        }
    }
    if kind.starts_with("Old Office") && brx!(r"(?i)(VBA|Macros|_VBA_PROJECT)").is_match(b) {
        add("high", "Old Office file with macros", "The document carries VBA macros.", "T1204.002 Malicious File", &[]);
    }
    if kind == "PDF document" {
        for (k, why) in [("/JavaScript", "runs JavaScript"), ("/OpenAction", "does something when opened"), ("/Launch", "can start a program"), ("/EmbeddedFile", "carries a hidden file")] {
            if regex::bytes::Regex::new(k).unwrap().is_match(b) {
                add(if k == "/Launch" { "high" } else { "medium" }, &format!("PDF {why}"), &format!("The PDF contains {k}."), "T1204.002 Malicious File", &[]);
            }
        }
    }
    let hay = part(b, 0, 8_000_000);
    for (re, what, mitre) in SUS_STR.iter() {
        if let Some(m) = re.find(hay) {
            let sev = if ["T1003", "T1490", "T1486", "T1055"].iter().any(|t| mitre.starts_with(t)) { "high" } else { "medium" };
            add(sev, &format!("Contains code that {what}"), &format!("Found '{}'.", latin(part(m.as_bytes(), 0, 60))), mitre, &[]);
        }
    }
    let found = |re: &Bytes| re.find_iter(hay).map(|m| latin(m.as_bytes())).collect::<BTreeSet<String>>();
    let first = |s: BTreeSet<String>| s.into_iter().take(60).collect::<Vec<_>>();
    let urls = first(found(&URL_RE));
    let mut ips = found(&IP_RE);
    ips.retain(|i| !i.parse().is_ok_and(inside) && !["0.", "255.", "1.0.", "2."].iter().any(|p| i.starts_with(p)));
    let of_urls: HashSet<&str> = urls.iter().filter_map(|u| u.split('/').nth(2)?.split(':').next()).collect();
    let mut doms: BTreeSet<String> = found(&DOM_RE).iter().map(|d| d.to_lowercase()).collect();
    doms.retain(|d| !of_urls.contains(d.as_str()));
    let strings: Vec<String> = brx!(r"[\x20-\x7e]{6,}").find_iter(part(hay, 0, 600_000)).map(|m| latin(m.as_bytes()))
        .filter(|s| rx!(r"(?i)(http|cmd|powershell|\\\\|\.exe|\.dll|password|token|key|admin|registry|hklm|hkcu|socket|connect|encrypt)").is_match(s)).take(60).collect();
    let (sha, sha1, md5) = (sha256(b), hex(&sha1::Sha1::digest(b)), md5(b));
    let known: Vec<String> = q!("SELECT type, value, info FROM conn_ioc WHERE value IN (?,?,?)", sha, md5, sha1).unwrap_or_default().iter().map(|r| format!("{} in your threat intelligence: {}", r.s("type"), cut(r.s("info"), 80))).collect();
    if !known.is_empty() {
        add("critical", "This file's hash is a known-bad indicator", "Your MISP or threat intelligence lists it.", "T1204.002 Malicious File", &known);
    }
    let points = |f: &Value| [3, 10, 25, 60][(weight(f.s("sev")) - 1).max(0) as usize];
    let score = out.0.iter().map(points).sum::<i64>().min(100);
    let verdict = if score >= 60 { "malicious" } else if score >= 25 { "suspicious" } else if out.0.is_empty() { "nothing found" } else { "review" };
    names.truncate(60);
    Ok(json!({"kind": "file", "name": cut(name, 160), "size": b.len(), "type": kind, "sha256": sha, "sha1": sha1, "md5": md5, "entropy": round(byte_entropy(part(b, 0, 2_000_000)), 2), "pe": pe, "archive": names, "verdict": verdict, "score": score,
        "findings": out.sorted(), "iocs": {"urls": urls, "ips": first(ips), "domains": first(doms), "hashes": [sha]}, "strings": strings,
        "note": "Static analysis only: AVT read the bytes and never ran or opened the file. A clean result does not prove a file is safe."}))
}

// ======================================================================== storage and routes
fn submit(d: &Value) -> R {
    let kind = d.s("kind");
    if !matches!(kind, "pcap" | "file") {
        bail!("Choose a capture or a file.");
    }
    let b = unb64(&or_s(d.g("b64"))).map_err(|_| Ex::value("The file could not be read."))?;
    let mut r = if kind == "pcap" { analyse_pcap(&b, &d.or_str("name", "capture.pcap"))? } else { analyse_file(&b, &d.or_str("name", "file"))? };
    let id = x!("INSERT INTO analyses(ts,kind,name,sha256,verdict,data,owner) VALUES(?,?,?,?,?,?,?)", now(), kind, r.g("name"), r.g("sha256"), r.g("verdict"), dumps(&r), nx52::owner())?;
    r.put("id", id);
    let _ = auth::audit(&format!("analyse.{kind}"), cut(r.s("name"), 80), "ok", json!({"verdict": r.g("verdict"), "sha256": r.g("sha256"), "findings": r.arr("findings").len()}));
    Ok(r)
}
fn get(id: &str) -> R {
    let r = q1!("SELECT * FROM analyses WHERE id=? AND owner=?", int_str(id)?, nx52::owner())?.ok_or_else(|| Ex::value("That analysis does not exist."))?;
    let mut d = loads(r.s("data"))?;
    d.merge(&json!({"id": r.g("id"), "incident": r.g("incident"), "ts": r.g("ts")}));
    Ok(d)
}
fn incident(id: &str) -> R {
    let d = get(id)?;
    if d.t("incident") {
        return Ok(json!({"incident": d.g("incident"), "existed": true}));
    }
    if d.s("verdict") == "nothing found" {
        bail!("Nothing was found, so there is nothing to open an incident for.");
    }
    let a = mail_asset()?;
    let (kind, found) = (d.s("kind"), d.arr("findings"));
    let mut ev = vec![format!("{} analysis of {} (SHA-256 {}...): {}", kind.to_uppercase(), d.s("name"), cut(d.s("sha256"), 16), d.s("verdict"))];
    ev.extend(found.iter().take(10).map(|f| format!("[{}] {}: {} ({})", f.s("sev"), f.s("title"), f.s("why"), f.s("mitre"))));
    let (title, mitre) = found.first().map_or(("", ""), |f| (f.s("title"), f.s("mitre")));
    let (t, sev) = (now(), if d.s("verdict") == "malicious" { "critical" } else { "high" });
    let iid = x!("INSERT INTO incidents(ts,updated,key,title,sev,status,asset_id,rule,mitre,tactic,phase,evidence,actions,notes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        t, t, format!("analysis:{}", d.i("id")), format!("{} analysis: {}", if kind == "pcap" { "Capture" } else { "File" }, cut(title, 90)), sev, "open", a.g("id"), "analysis", mitre, "", core::phase(0), dumps(&json!(ev)), "[]", "[]")?;
    x!("UPDATE analyses SET incident=? WHERE id=?", iid, d.g("id"))?;
    push("incident", &core::inc(iid)?);
    crate::app::on_incident(iid);
    Ok(json!({"incident": iid, "existed": false}))
}
/// The inventory entry that phishing and analysis incidents belong to
pub fn mail_asset() -> R {
    honey::named_asset("E-mail (phishing triage)", "Mail", "high", "phish")
}
pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x", "analyse"]) {
        return Ok(None);
    }
    let a = s.get(3).copied().unwrap_or("");
    ok(match (m, a) {
        ("GET", "") => json!({"items": q!("SELECT id, ts, kind, name, verdict, sha256, incident FROM analyses WHERE owner=? ORDER BY id DESC LIMIT 100", nx52::owner())?}),
        ("GET", a) if is_digits(a) => get(a)?,
        ("POST", "") => submit(d)?,
        ("POST", a) if is_digits(a) && s.get(4) == Some(&"incident") => incident(a)?,
        _ => return Ok(None),
    })
}
