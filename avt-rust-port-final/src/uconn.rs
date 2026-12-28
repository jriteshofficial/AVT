//! avt_uconn.py: universal connectors. rest: any JSON API; syslog: a UDP receiver with CEF, LEEF, key=value, pfSense and plain
//! syslog parsers; logfile: any log file as JSON lines or text matched by a regular expression with named groups.
use crate::connect::{self as c, Send, clean_ip, emit, http, last_lines, tail_file, when};
use crate::core;
use crate::ipaddr::{self, Net};
use crate::py::*;
use crate::{bail, db, q, rx};
use std::collections::{HashMap, HashSet};
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex};

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/uconn.json")).unwrap());
const MAPS: [&str; 8] = ["f_time", "f_sev", "f_title", "f_src", "f_dst", "f_host", "f_msg", "f_id"];
pub fn presets() -> &'static Value {
    T.g("PRESETS")
}
type Synced = R<(i64, Value)>;

// ------------------------------------------------------------------ helpers
/// Value at a dot path ('a.b.0.c'). Keys may contain dots if no shorter key matches, e.g. '_source.@timestamp'.
fn dot<'a>(obj: &'a Value, path: &str) -> &'a Value {
    if path.is_empty() {
        return obj;
    }
    let (mut cur, parts, mut i) = (obj, path.split('.').collect::<Vec<_>>(), 0);
    while i < parts.len() {
        if let Some(l) = cur.as_array() {
            let Some(v) = parts[i].parse::<usize>().ok().and_then(|n| l.get(n)) else { return &Value::Null };
            (cur, i) = (v, i + 1);
            continue;
        }
        // longest key first, so 'kibana.alert.severity' as one key also works
        let Some((j, v)) = (i + 1..=parts.len()).rev().find_map(|j| cur.as_object()?.get(&parts[i..j].join(".")).map(|v| (j, v))) else { return &Value::Null };
        (cur, i) = (v, j);
    }
    cur
}
fn sev_of(v: &str) -> &'static str {
    let s = v.trim().to_lowercase();
    if let Some(i) = T.g("WORD").g(&s).as_u64() {
        return c::SEV[i as usize];
    }
    match s.parse::<f64>() {
        Ok(n) if n >= 9.0 => "critical",
        Ok(n) if n >= 7.0 => "high",
        Ok(n) if n >= 4.0 => "medium",
        _ => "low",
    }
}
/// Should an event of this severity open an incident?
pub fn alert(sev: &str, cfg: &Value) -> bool {
    let m = cfg.str_or("min_sev", "high");
    let rank = |s: &str| c::SEV.iter().position(|v| *v == s);
    m != "never" && rank(sev) >= rank(&m).or(Some(2))
}
fn field(rec: &Value, cfg: &Value, k: &str) -> String {
    if !cfg.t(k) {
        return String::new();
    }
    match dot(rec, cfg.s(k)) {
        Value::Null => String::new(),
        v if v.is_array() || v.is_object() => dumps(v),
        v => pystr(v),
    }
}
fn mapped(rec: &Value, cfg: &Value) -> Value {
    let f = |k: &str| field(rec, cfg, k);
    let t = f("f_time");
    let ts = if t.is_empty() { now() } else if rx!(r"\A\d{9,11}(\.\d+)?\z").is_match(&t) { t.parse().unwrap() } else { when(&json!(t)) };
    let (mut sig, mut msg, sev) = (cut(&f("f_title"), 200).to_string(), cut(&f("f_msg"), 600).to_string(), sev_of(&f("f_sev")));
    if msg.is_empty() {
        msg = if sig.is_empty() { cut(&dumps(rec), 400).into() } else { sig.clone() };
    }
    if sig.is_empty() {
        sig = cut(&msg, 120).into();
    }
    json!({"ts": ts, "kind": "event", "sev": sev, "sig": sig, "msg": msg, "src_ip": clean_ip(&f("f_src").into()), "dst_ip": clean_ip(&f("f_dst").into()), "host": cut(&f("f_host"), 120), "alert": alert(sev, cfg)})
}
/// The records AVT does not have yet; the cursor remembers the last 3000 ids.
fn unseen(recs: Vec<Value>, cfg: &Value, cur: &mut Value) -> Vec<Value> {
    let mut seen = cur.arr("seen").to_vec();
    let mut set: HashSet<String> = seen.iter().map(pystr).collect();
    let rid = |r: &Value| {
        let v = if cfg.t("f_id") { dot(r, cfg.s("f_id")) } else { &Value::Null };
        if v.is_null() || v == "" { cut(&sha256(dumps_sorted(r)), 24).into() } else { pystr(v) }
    };
    let out = recs.into_iter().filter(|r| {
        let i = rid(r);
        let new = set.insert(i.clone());
        if new {
            seen.push(i.into());
        }
        new
    }).collect();
    cur.put("seen", seen[seen.len().saturating_sub(3000)..].to_vec());
    out
}

// ------------------------------------------------------------------ rest
/// OAuth tokens in memory only: id -> (token, expiry)
static OAT: LazyLock<Mutex<HashMap<i64, (String, f64)>>> = LazyLock::new(Default::default);

fn rest_auth(con: &Value, cfg: &Value, again: bool) -> R<Option<(String, String)>> {
    let (a, sec) = (cfg.str_or("auth", "bearer"), or_s(cfg.g("secret")));
    let bearer = |t: &str| Ok(Some(("Authorization".to_string(), format!("Bearer {t}"))));
    if a == "none" {
        return Ok(None);
    }
    if sec.is_empty() {
        return Err(Ex::runtime("enter the token, key, password or client secret first"));
    }
    match a.as_str() {
        "bearer" => return bearer(&sec),
        "header" => {
            let h = or_s(cfg.g("header_name")).trim().to_string();
            if !rx!(r"\A[A-Za-z0-9-]{1,60}\z").is_match(&h) {
                return Err(Ex::runtime("enter a valid header name"));
            }
            return Ok(Some((h, sec)));
        }
        "basic" => return Ok(Some(("Authorization".into(), c::basic(&or_s(cfg.g("user")), &sec)))),
        _ => {}
    }
    let id = con.i("id");
    if let Some((t, _)) = OAT.lock().unwrap().get(&id).filter(|t| t.1 > now() + 60.0 && !again) {
        return bearer(t);
    }
    if !cfg.t("token_url") || !cfg.t("user") {
        return Err(Ex::runtime("enter the token address and the client ID"));
    }
    if cfg.s("token_url").contains('<') {
        return Err(Ex::runtime("replace the placeholder in the token address (for example <tenant id>)"));
    }
    let mut q = vec![("grant_type", "client_credentials"), ("client_id", cfg.s("user")), ("client_secret", &sec)];
    if cfg.t("scope") {
        q.push(("scope", cfg.s("scope")));
    }
    let j = http(cfg, "POST", cfg.s("token_url"), &[("Content-Type", "application/x-www-form-urlencoded")], Send::Raw(urlencode(&q).into_bytes()), 12.0)?;
    let t = or_s(j.g("access_token"));
    if t.is_empty() {
        return Err(Ex::runtime("the token address did not return an access token"));
    }
    let exp = now() + if j.t("expires_in") { int(j.g("expires_in"))? } else { 3000 } as f64;
    OAT.lock().unwrap().insert(id, (t.clone(), exp));
    bearer(&t)
}
fn rest_fetch(con: &Value, cfg: &Value, cur: &Value) -> R<Vec<Value>> {
    let url = or_s(cfg.g("url"));
    if url.contains('<') {
        return Err(Ex::runtime("replace the placeholder in the records address (for example <your org>)"));
    }
    if url.is_empty() {
        return Err(Ex::runtime("enter the records address"));
    }
    let since = iso_z(if cur.t("max_ts") { cur.f("max_ts") } else { now() - 3600.0 });
    let url = url.replace("{since}", &since);
    let (mut body, form) = (None, cfg.s("body_type") == "form");
    if cfg.s("method") == "POST" {
        let raw = or_s(cfg.g("body")).replace("{since}", &since);
        body = Some(if form { raw } else { dumps(&loads(if raw.is_empty() { "{}" } else { &raw }).map_err(|_| Ex::runtime("the request body is not valid JSON"))?) });
    }
    let go = |again| {
        let auth = rest_auth(con, cfg, again)?;
        let mut h: Vec<(&str, &str)> = auth.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        if form && body.is_some() {
            h.push(("Content-Type", "application/x-www-form-urlencoded"));
        }
        http(cfg, &cfg.or_str("method", "GET"), &url, &h, body.clone().map_or(Send::Nothing, |b| Send::Raw(b.into_bytes())), 12.0)
    };
    let j = go(false).or_else(|e| if e.msg.contains("(401)") && cfg.s("auth") == "oauth2" { go(true) } else { Err(e) })?;
    let recs = dot(&j, &or_s(cfg.g("records"))).clone();
    match recs {
        Value::Object(_) => Ok(vec![recs]),
        Value::Array(l) => Ok(l.into_iter().filter(|r| r.is_object()).take(2000).collect()),
        _ => Err(Ex::runtime(format!("no list of records at '{}'", cfg.or_str("records", "(the answer itself)")))),
    }
}
fn sample(ev: &Value, keys: &[&str]) -> Value {
    Value::Object(keys.iter().filter(|k| ev.t(k)).map(|k| (k.to_string(), ev.g(k).clone())).collect())
}
fn unless_never(cfg: &Value, s: &'static str) -> &'static str {
    if cfg.s("min_sev") != "never" { s } else { "" }
}
pub fn test_rest(con: &Value, cfg: &Value) -> R {
    let recs = rest_fetch(con, cfg, &json!({}))?;
    let mut caps = json!({"records": recs.len(), "can": ["events from the records", unless_never(cfg, "incidents from serious records")]});
    if let Some(r) = recs.first() {
        caps.put("sample", sample(&mapped(r, cfg), &["sig", "sev", "src_ip", "dst_ip", "host"]));
        let mut set: Vec<&str> = MAPS.into_iter().filter(|k| cfg.t(k)).collect();
        set.sort();
        let (no, yes): (Vec<&str>, Vec<&str>) = set.into_iter().partition(|k| matches!(dot(r, cfg.s(k)), v if v.is_null() || v == ""));
        caps.put("mapped", yes);
        caps.put("unmapped", no);
    }
    Ok(caps)
}
pub fn sync_rest(con: &Value, cfg: &Value, mut cur: Value) -> Synced {
    let recs = rest_fetch(con, cfg, &cur)?;
    let evs: Vec<Value> = unseen(recs, cfg, &mut cur).iter().map(|r| mapped(r, cfg)).collect();
    if !evs.is_empty() {
        let max = evs.iter().map(|e| e.f("ts")).filter(|t| *t <= now() + 300.0).fold(cur.f("max_ts"), f64::max);
        cur.put("max_ts", max);
    }
    Ok((emit(con, evs)?, cur))
}

// ------------------------------------------------------------------ logfile
/// A pattern typed by a person, in Python's syntax
fn user_rx(cfg: &Value) -> Result<Option<fancy_regex::Regex>, String> {
    let r = fancy_regex::Regex::new(&or_s(cfg.g("regex"))).map_err(|e| e.to_string())?;
    let named = r.capture_names().flatten().next().is_some();
    Ok(named.then_some(r))
}
fn line_events(lines: &[String], cfg: &Value) -> R<Vec<Value>> {
    if cfg.s("format") != "regex" {
        return Ok(lines.iter().filter_map(|l| loads(l).ok()).filter(|r| r.is_object()).map(|r| mapped(&r, cfg)).collect());
    }
    let r = user_rx(cfg).map_err(|e| Ex::runtime(format!("the regular expression is not valid ({e})")))?.ok_or_else(|| Ex::runtime("the regular expression needs named groups such as (?P<msg>...)"))?;
    let mut evs = vec![];
    for l in lines {
        let Ok(Some(m)) = r.captures(l) else { continue };
        let g: Value = Value::Object(r.capture_names().flatten().filter_map(|n| m.name(n).map(|v| (n.to_string(), v.as_str().into()))).collect());
        let mut c2 = cfg.clone();
        let has = |k: &str, no: &'static str| if g.has(k) { k.to_string() } else { no.into() };
        c2.merge(&json!({"f_time": has("time", ""), "f_sev": has("sev", ""), "f_title": has("title", "msg"), "f_src": "src", "f_dst": "dst", "f_host": "host", "f_msg": "msg"}));
        evs.push(mapped(&g, &c2));
    }
    Ok(evs)
}
pub fn test_logfile(cfg: &Value) -> R {
    let tail = last_lines(&or_s(cfg.g("path")))?;
    let evs = line_events(&tail, cfg)?;
    let last = evs.last().ok_or_else(|| Ex::runtime("no line at the end of the file matched the chosen format"))?;
    Ok(json!({"matched": evs.len(), "of": tail.len(), "sample": sample(last, &["sig", "sev", "src_ip"]), "can": ["events from matching lines", unless_never(cfg, "incidents from serious lines")]}))
}
pub fn sync_logfile(con: &Value, cfg: &Value, cur: Value) -> Synced {
    let (lines, pos) = tail_file(cfg.s("path"), &cur)?;
    Ok((emit(con, line_events(&lines, cfg)?)?, pos))
}

// ------------------------------------------------------------------ syslog parsers
fn pri_sev(line: &str) -> Option<&'static str> {
    let n: i64 = rx!(r"^<(\d{1,3})>").captures(line)?[1].parse().ok()?;
    Some(match n % 8 {
        0..=2 => "critical",
        3 => "high",
        4 => "medium",
        _ => "low",
    })
}
fn cef_ext(s: &str) -> HashMap<&str, String> {
    let keys: Vec<_> = rx!(r"(?:^|\s)([A-Za-z0-9_.\[\]-]+)=").captures_iter(s).map(|m| (m.get(0).unwrap().range(), m.get(1).unwrap().as_str())).collect();
    keys.iter().enumerate().map(|(i, (r, k))| (*k, s[r.end..keys.get(i + 1).map_or(s.len(), |n| n.0.start).max(r.end)].trim().replace("\\=", "=").replace("\\\\", "\\"))).collect()
}
fn addr(s: &str) -> String {
    clean_ip(&s.into())
}
fn parse_cef(line: &str) -> Option<Value> {
    let body = &line[line.find("CEF:")? + 4..];
    let (mut parts, mut cur, mut esc): (Vec<String>, String, bool) = Default::default();
    for ch in body.chars() {
        match ch {
            _ if esc => {
                cur.push(ch);
                esc = false;
            }
            '\\' => esc = true,
            '|' if parts.len() < 7 => parts.push(std::mem::take(&mut cur)),
            _ => cur.push(ch),
        }
    }
    parts.push(cur);
    let [_, vendor, product, _, _, name, sev, ext] = parts.get(..8)? else { return None };
    let e = cef_ext(ext);
    let g = |k: &str| e.get(k).map_or("", |v| v.as_str());
    let or = |a: &'static str, b: &str| if g(a).is_empty() { b.to_string() } else { g(a).to_string() };
    let ts = if is_digits(g("rt")) { g("rt").parse::<f64>().unwrap_or(0.0) / 1000.0 } else { now() };
    Some(json!({"ts": ts, "kind": "cef", "sev": sev_of(sev), "sig": cut(&format!("{vendor} {product}: {name}"), 200), "msg": cut(&or("msg", name), 600), "src_ip": addr(g("src")), "dst_ip": addr(g("dst")), "src_port": e.get("spt"), "dst_port": e.get("dpt"), "proto": g("proto"), "host": or("shost", g("dhost")), "action": g("act").to_lowercase()}))
}
fn parse_leef(line: &str) -> Option<Value> {
    let p: Vec<&str> = line[line.find("LEEF:")? + 5..].split('|').collect();
    if p.len() < 6 {
        return None;
    }
    let (vendor, product, eid) = (p[1], p[2], p[4]);
    let (mut rest, mut delim) = (p[5..].join("|"), "\t".to_string());
    if p[0].starts_with('2') && p.len() >= 7 {
        rest = p[6..].join("|");
        if rx!(i r"\A0?x[0-9a-f]{1,4}\z").is_match(p[5]) {
            let low = p[5].to_lowercase();
            delim = u32::from_str_radix(low.split_once('x')?.1, 16).ok().and_then(char::from_u32)?.to_string();
        } else if !p[5].is_empty() {
            delim = p[5].into();
        }
    }
    let kv: HashMap<&str, &str> = rest.split(delim.as_str()).filter_map(|i| i.split_once('=')).map(|(k, v)| (k.trim(), v.trim())).collect();
    let g = |ks: &[&str]| ks.iter().filter_map(|k| kv.get(k)).find(|v| !v.is_empty()).copied().unwrap_or("");
    let (name, msg) = (g(&["name"]), g(&["msg", "name"]));
    Some(json!({"ts": now(), "kind": "leef", "sev": sev_of(g(&["sev", "severity"])), "sig": cut(&format!("{vendor} {product}: {}", if name.is_empty() { eid } else { name }), 200), "msg": cut(if msg.is_empty() { eid } else { msg }, 600), "src_ip": addr(g(&["src"])), "dst_ip": addr(g(&["dst"])), "src_port": kv.get("srcPort"), "dst_port": kv.get("dstPort"), "proto": g(&["proto"]), "host": g(&["identHostName"]), "action": g(&["action"]).to_lowercase()}))
}
fn parse_kv(line: &str) -> Option<Value> {
    let kv: HashMap<&str, &str> = rx!(r#"([A-Za-z_][A-Za-z0-9_.-]*)=("(?:[^"\\]|\\.)*"|\S*)"#).captures_iter(line).map(|m| (m.get(1).unwrap().as_str(), m.get(2).unwrap().as_str().trim_matches('"'))).collect();
    if kv.len() < 3 {
        return None;
    }
    let g = |ks: &[&str], none: &'static str| ks.iter().filter_map(|k| kv.get(k)).find(|v| !v.is_empty()).map_or(none.to_string(), |v| v.to_string());
    let title = g(&["attack", "msg", "message", "log_subtype", "subtype", "type"], "event");
    let vendor = g(&["devname", "device_name", "device"], "");
    let msg = g(&["msg", "message"], "");
    let kind = if !g(&["attack"], "").is_empty() || kv.get("subtype") == Some(&"ips") { "ips".into() } else { g(&["type"], "kv") };
    Some(json!({"ts": now(), "kind": cut(&kind, 20), "sev": sev_of(&g(&["crlevel", "level", "severity", "log_type"], "")), "sig": cut(&if vendor.is_empty() { title.clone() } else { format!("{vendor}: {title}") }, 200), "msg": cut(if msg.is_empty() { &title } else { &msg }, 600),
        "src_ip": addr(&g(&["srcip", "src_ip", "src"], "")), "dst_ip": addr(&g(&["dstip", "dst_ip", "dst"], "")), "src_port": g(&["srcport", "src_port"], ""), "dst_port": g(&["dstport", "dst_port"], ""), "proto": g(&["service", "proto"], ""), "host": vendor, "action": g(&["action", "fw_rule_action"], "").to_lowercase()}))
}
fn parse_pfsense(line: &str) -> Option<Value> {
    let f: Vec<&str> = line[line.find("filterlog")?..].split_once(':')?.1.trim().split(',').collect();
    if f.len() < 9 {
        return None;
    }
    let at = |i: usize| f.get(i).copied().unwrap_or("");
    let (act, d) = (f[6], f[7]);
    let (proto, src, dst, sp, dp) = match f[8] {
        "4" if f.len() >= 20 => (f[16], f[18], f[19], at(20), at(21)),
        "6" if f.len() >= 17 => (f[12], f[15], f[16], at(17), at(18)),
        _ => return None,
    };
    Some(json!({"ts": now(), "kind": "firewall", "sev": "low", "sig": format!("Firewall {act} {d} on {}", f[4]), "msg": format!("{act} {proto} {src}:{sp} -> {dst}:{dp} (rule {}, {})", f[0], f[4]), "src_ip": addr(src), "dst_ip": addr(dst), "src_port": sp, "dst_port": dp, "proto": proto, "host": f[4], "action": act}))
}
fn parse_syslog(line: &str) -> Value {
    let ips: Vec<&str> = rx!(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b").find_iter(line).map(|m| m.as_str()).collect();
    let m = rx!(r"^(?:<\d+>)?(?:\d\s)?(?:\S+\s+\S+\s+\S+\s+)?(\S+)\s+(.*)$").captures(line);
    let (host, msg) = m.as_ref().map_or(("", line), |m| (m.get(1).unwrap().as_str(), m.get(2).unwrap().as_str()));
    json!({"ts": now(), "kind": "syslog", "sev": pri_sev(line).unwrap_or("low"), "sig": cut(msg, 120), "msg": cut(msg, 600), "src_ip": addr(ips.first().unwrap_or(&"")), "dst_ip": addr(ips.get(1).unwrap_or(&"")), "host": cut(host, 120)})
}
fn parse_line(line: &str, fmt: &str) -> Option<Value> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let or_plain = |v: Option<Value>| v.or_else(|| Some(parse_syslog(line)));
    match fmt {
        "cef" => or_plain(parse_cef(line)),
        "leef" => or_plain(parse_leef(line)),
        "kv" => or_plain(parse_kv(line)),
        "pfsense" => or_plain(parse_pfsense(line)),
        "syslog" => Some(parse_syslog(line)),
        _ if line.contains("CEF:") => parse_cef(line),
        _ if line.contains("LEEF:") => parse_leef(line),
        _ if line.contains("filterlog") => parse_pfsense(line),
        _ => or_plain(parse_kv(line)),
    }
}
fn event(line: &str, cfg: &Value) -> Option<Value> {
    let mut e = parse_line(line, &cfg.str_or("format", "auto"))?;
    let a = alert(e.s("sev"), cfg);
    e.put("alert", a);
    Some(e)
}

// ------------------------------------------------------------------ syslog listeners (one UDP socket per connector)
#[derive(Default)]
struct Listener {
    port: u16,
    senders: String,
    err: String,
    stop: AtomicBool,
    got: AtomicI64,
    dropped: AtomicI64,
    last: Mutex<String>,
    buf: Mutex<Vec<String>>,
}
static LIS: LazyLock<Mutex<HashMap<i64, Arc<Listener>>>> = LazyLock::new(Default::default);

fn listen(port: u16, senders: &str) -> R<Arc<Listener>> {
    let nets = networks(senders)?;
    let s = UdpSocket::bind((db::env("AVT_CONN_SYSLOG_BIND").unwrap_or("0.0.0.0".into()).as_str(), port))?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(1)))?;
    let l = Arc::new(Listener { port, senders: senders.into(), ..Default::default() });
    let me = l.clone();
    std::thread::spawn(move || {
        let mut b = vec![0u8; 65535];
        while !me.stop.load(Relaxed) {
            let (n, from) = match s.recv_from(&mut b) {
                Ok(r) => r,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
                Err(_) => return,
            };
            if !nets.iter().any(|n| n.contains(from.ip())) {
                me.dropped.fetch_add(1, Relaxed);
                continue;
            }
            let mut buf = me.buf.lock().unwrap();
            if buf.len() < 20000 {
                buf.push(String::from_utf8_lossy(&b[..n.min(8192)]).into_owned());
            }
            drop(buf);
            me.got.fetch_add(1, Relaxed);
            *me.last.lock().unwrap() = from.ip().to_string();
            c::wake();
        }
    });
    Ok(l)
}
fn networks(s: &str) -> R<Vec<Net>> {
    s.split([',', ' ', '\t', '\n', '\r']).filter(|p| !p.is_empty()).map(|p| ipaddr::network(p, false).map_err(|_| Ex::value(format!("'{p}' is not an address or network.")))).collect()
}
/// Open a receiver for every enabled syslog connector and close the others.
pub fn ensure_listeners() -> R<()> {
    let mut want: indexmap::IndexMap<i64, (u16, String)> = Default::default();
    for r in q!("SELECT id, cfg, enabled FROM connectors WHERE kind='syslog'")? {
        let cfg = loads(if r.t("cfg") { r.s("cfg") } else { "{}" })?;
        if r.t("enabled") && cfg.t("port") && cfg.t("senders") {
            want.insert(r.i("id"), (int(cfg.g("port"))? as u16, cfg.s("senders").into()));
        }
    }
    let mut l = LIS.lock().unwrap();
    l.retain(|id, l| {
        let keep = want.get(id).is_some_and(|w| w.0 == l.port && w.1 == l.senders);
        if !keep {
            l.stop.store(true, Relaxed);
        }
        keep
    });
    for (id, (port, senders)) in want {
        l.entry(id).or_insert_with(|| listen(port, &senders).unwrap_or_else(|e| Arc::new(Listener { port, senders, err: cut(&e.msg, 160).into(), ..Default::default() })));
    }
    Ok(())
}
fn listener(con: &Value) -> R<Arc<Listener>> {
    ensure_listeners()?;
    LIS.lock().unwrap().get(&con.i("id")).cloned().ok_or_else(|| Ex::runtime("the receiver is not running"))
}
fn take(l: &Listener, cfg: &Value) -> Vec<Value> {
    std::mem::take(&mut *l.buf.lock().unwrap()).iter().filter_map(|m| event(m, cfg)).collect()
}
pub fn test_syslog(con: &Value, cfg: &Value) -> R {
    let l = listener(con);
    if !cfg.t("senders") {
        return Err(Ex::runtime("list the devices that may send (accepted senders) first"));
    }
    let l = l?;
    if !l.err.is_empty() {
        return Err(Ex::runtime(format!("UDP port {} could not be opened ({}). Choose another port", pystr(cfg.g("port")), l.err)));
    }
    emit(con, take(&l, cfg))?;
    let st = loads(c::fresh(con.i("id"))?.s("stats"))?;
    let (got, dropped) = (l.got.load(Relaxed), l.dropped.load(Relaxed));
    if got == 0 && !st.t("events") {
        return Err(Ex::runtime(format!("listening on UDP port {}, but nothing arrived from an accepted sender yet{}. Send a test message from the device, then test again", l.port, if dropped > 0 { format!(" ({dropped} message(s) from other addresses were dropped)") } else { String::new() })));
    }
    let last = l.last.lock().unwrap().clone();
    Ok(json!({"port": l.port, "received": if got > 0 { got } else { st.i("events") }, "dropped": dropped, "last_sender": last, "can": ["events from every accepted message", unless_never(cfg, "incidents from serious messages")]}))
}
pub fn sync_syslog(con: &Value, cfg: &Value, cur: Value) -> Synced {
    let l = listener(con)?;
    if !l.err.is_empty() {
        return Err(Ex::runtime(l.err.clone()));
    }
    Ok((emit(con, take(&l, cfg))?, cur))
}

// ------------------------------------------------------------------ checks when a connector is saved
pub fn clean(kind: &str, out: &mut Value, old: &Value) -> R<()> {
    match kind {
        "syslog" => {
            for r in q!("SELECT id, cfg FROM connectors WHERE kind='syslog'")? {
                let rc = loads(if r.t("cfg") { r.s("cfg") } else { "{}" })?;
                if rc.g("port") == out.g("port") && rc != *old {
                    bail!("Another syslog receiver already uses UDP port {}. Choose another.", pystr(out.g("port")));
                }
            }
            let p = out.i("port");
            if !(1024..=65535).contains(&p) {
                bail!("Choose a UDP port between 1024 and 65535.");
            }
            if p == core::cfg().syslog as i64 {
                bail!("AVT's main syslog receiver already uses that port. Choose another.");
            }
            if !out.t("senders") {
                bail!("List the devices that may send, for example 192.168.1.1.");
            }
            networks(out.s("senders"))?;
        }
        "logfile" if out.s("format") == "regex" => {
            if user_rx(out).map_err(|e| Ex::value(format!("The regular expression is not valid ({e}).")))?.is_none() {
                bail!("The regular expression needs named groups, for example (?P<msg>.*).");
            }
        }
        "rest" if out.s("method") == "POST" && out.t("body") && out.s("body_type") != "form" => {
            loads(&out.s("body").replace("{since}", "2026-01-01T00:00:00Z")).map_err(|_| Ex::value("The request body is not valid JSON."))?;
        }
        _ => {}
    }
    Ok(())
}
