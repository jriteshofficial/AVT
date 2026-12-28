//! avt_nextgen.py: hypothesis hunt, blast radius, analyst load, honeytokens, kill-chain progress, rule drift, Maya's mood,
//! renaming. All of it is built on data AVT really recorded.
use crate::core::{self, find_asset};
use crate::fetch::Got;
use crate::http::{Routed, ok, push};
use crate::py::*;
use crate::{auth, bail, connect, db, ipaddr, net, nx52, plus, q, q1, qn, rx, sec, team, winpack, x};
use indexmap::IndexMap;
use regex::Regex;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/nextgen.json")).unwrap());

pub fn init() -> R<()> {
    db::script("CREATE TABLE IF NOT EXISTS inc_assign(iid INTEGER PRIMARY KEY, uid TEXT, name TEXT, ts REAL, by TEXT, auto INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS honeytokens(id INTEGER PRIMARY KEY, kind TEXT, label TEXT, value TEXT UNIQUE, created REAL, placed TEXT, hits INTEGER DEFAULT 0, last REAL);")
}

// ------------------------------------------------------------------ mood: Maya's tone from the real situation
/// The ATT&CK tactics in the order an attack goes through them
pub fn tactics() -> Vec<&'static str> {
    T.arr("TACTICS").iter().filter_map(|t| t.as_str()).collect()
}
pub fn mood() -> R {
    let rows = q!("SELECT rule, sev FROM incidents WHERE status!='resolved'")?;
    let n = |s: &str| rows.iter().filter(|r| r.s("sev") == s).count();
    let (crit, high) = (n("critical"), n("high"));
    let crisis: BTreeSet<&str> = rows.iter().filter(|r| T.arr("CRISIS_RULES").contains(r.g("rule")) && r.s("sev") == "critical").map(|r| r.s("rule")).collect();
    let quiet = nx52::silence().map_or(0, |s| s.arr("quiet").len());
    let m = if !crisis.is_empty() { "crisis" } else if crit > 0 { "urgent" } else if high > 0 || quiet > 0 { "concerned" } else if !rows.is_empty() { "attentive" } else { "calm" };
    let mut d = T.g("MOODS").g(m).clone();
    d.merge(&json!({"mood": m, "open": rows.len(), "critical": crit, "high": high, "quiet_sources": quiet, "crisis_rules": crisis}));
    Ok(d)
}
/// N.llm as every feature calls it: adds how Maya should sound, then the sector, the conversation and the permission check.
pub fn llm(system: &str, user: &str) -> R<String> {
    let mut s = system.to_string();
    if ["AVT Assistant", "assistant of the AVT", "You are Maya"].iter().any(|k| system.contains(k)) {
        s += &format!("\nHow to speak: talk like a real, kind colleague, not a robot. Use plain everyday words and short sentences; explain any technical term in a few words. React to the situation naturally (for example 'Good news:' or 'Heads up:' or 'This one is serious:') but never invent facts or feelings. {}", mood()?.s("tone"));
    }
    team::llm(&nx52::with_sector(&s), user)
}
/// N._post: speech requests get a tone of voice that fits the situation.
pub fn post(url: &str, body: &Value, headers: &[(&str, &str)], t: f64) -> R<Got> {
    let mut b = body.clone();
    if url.contains("/audio/speech") && b.s("model").starts_with("gpt-4o") && !b.has("instructions") {
        if let Ok(m) = mood() {
            b.put("instructions", m.g("tts").clone());
        }
    } else if url.contains("/text-to-speech/") && !b.has("voice_settings") {
        if let Ok(m) = mood() {
            b.put("voice_settings", json!({"stability": m.g("stability"), "similarity_boost": 0.8, "style": m.g("style"), "use_speaker_boost": true}));
        }
    }
    net::post0(url, &b, headers, t)
}
/// N.assistant as every feature calls it
pub fn assistant(question: &str) -> R {
    let mut r = sec::assistant(question)?;
    if r.s("engine") == "built-in" && r.t("answer") {
        if let Ok(m) = mood() {
            let lead = lead_for(m.s("mood"), r.s("answer"));
            r.merge(&json!({"mood": m.g("mood"), "lead": lead}));
        }
    }
    Ok(r)
}
/// The line about the present mood that is added to Maya's spoken instructions
pub fn mood_line() -> String {
    mood().map_or(String::new(), |m| format!("\nRIGHT NOW the network is {} ({}). {} Let that set your tone of voice; keep every fact from the snapshot and tools.", m.s("label").to_lowercase(), m.s("mood"), m.s("tone")))
}
/// A short, natural opener for a built-in (offline) answer, matched to the real situation.
fn lead_for(mood: &str, text: &str) -> &'static str {
    let o = T.g("OPEN").arr(mood);
    o[(text.chars().count() + (now() / 3600.0) as usize) % o.len()].as_str().unwrap()
}

// ------------------------------------------------------------------ hypothesis hunt
struct Concept {
    key: &'static str,
    asks: Regex,
    rules: Vec<&'static str>,
    words: &'static str,
}
static CONCEPTS: LazyLock<Vec<Concept>> = LazyLock::new(|| T.arr("CONCEPTS").iter().map(|c| Concept { key: c[0].as_str().unwrap(), asks: re_of(&c[1]), rules: c[2].as_array().unwrap().iter().filter_map(|r| r.as_str()).collect(), words: c[3].as_str().unwrap() }).collect());
fn ipv4() -> &'static Regex {
    rx!(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
}
const TARGETS: [&str; 5] = ["server", "pc", "camera", "printer", "iot"];

fn parse(text: &str) -> R {
    let t = text.trim();
    if t.chars().count() < 4 {
        bail!("Describe what you want to find, for example: failed logins from outside in the last 4 hours.");
    }
    let mut hours = json!(24);
    if let Some(m) = rx!(i r"(?:last|past|previous)\s+(\d+)?\s*(minute|min|hour|hr|day|week)s?").captures(t) {
        let n = m.get(1).map_or(Ok(1), |g| int_str(g.as_str()))?;
        let u = m[2].to_lowercase();
        hours = if u.starts_with("min") { json!(round(n as f64 / 60.0, 3)) } else if u.starts_with('h') { json!(n) } else if u.starts_with("day") { json!(n * 24) } else { json!(n * 168) };
    }
    let mut concepts: Vec<&str> = CONCEPTS.iter().filter(|c| c.asks.is_match(t)).map(|c| c.key).collect();
    if concepts.contains(&"failed_login") {
        concepts.retain(|c| *c != "login");
    }
    let scope = if rx!(i r"\b(outside|external|internet|foreign|public)\b").is_match(t) { "outside" } else if rx!(i r"\b(inside|internal|lan|our network)\b").is_match(t) { "inside" } else { "any" };
    let low = t.to_lowercase();
    let targets: BTreeSet<&str> = [("server", "server"), ("workstation", "pc"), ("laptop", "pc"), (" pc", "pc"), ("camera", "camera"), ("printer", "printer"), ("iot", "iot"), ("domain controller", "server")].iter().filter(|(w, _)| low.contains(w)).map(|(_, k)| *k).collect();
    let mut zones = vec![];
    for r in q!("SELECT DISTINCT dept FROM assets WHERE dept!=''")? {
        if regex::RegexBuilder::new(&format!(r"\b{}\b", regex::escape(r.s("dept")))).case_insensitive(true).build().is_ok_and(|x| x.is_match(t)) {
            zones.push(r.g("dept").clone());
        }
    }
    let ips: Vec<&str> = ipv4().find_iter(t).map(|m| m.as_str()).collect();
    let users: Vec<&str> = rx!(i r"\b(?:user|account)\s+([A-Za-z0-9_.\\$@-]{2,64})").captures_iter(t).map(|m| m.get(1).unwrap().as_str()).collect();
    let sev = if rx!(i r"\bcritical\b").is_match(t) { json!("critical") } else if rx!(i r"\b(high|serious)\b").is_match(t) { json!("high") } else { Value::Null };
    Ok(json!({"text": t, "hours": hours, "concepts": concepts, "scope": scope, "targets": targets, "zones": zones, "ips": ips, "users": users, "min_sev": sev, "parser": "built-in"}))
}
/// Ask the AI for the same filter shape. Only known keys and values survive validation.
fn ai_parse(t: &str) -> R {
    let names: Vec<&str> = CONCEPTS.iter().map(|c| c.key).collect();
    let sys = format!("Convert a security hunting question into JSON with keys: hours (number), concepts (list from: {}), scope (outside|inside|any), targets (list from: server, pc, camera, printer, iot), ips (list), users (list), min_sev (critical|high|null). Reply with JSON only.", names.join(", "));
    let raw = llm(&sys, t)?;
    let j = loads(rx!(r"(?s)\{.*\}").find(&raw).ok_or_else(|| Ex::typ("no JSON in the answer"))?.as_str())?;
    let mut out = parse(t)?;
    out.put("parser", "AI");
    if let Ok(h) = float(if j.t("hours") { j.g("hours") } else { out.g("hours") }) {
        out.put("hours", h.clamp(0.05, 24.0 * 90.0));
    }
    let mut list = |k: &str, good: &dyn Fn(&str) -> bool| {
        let l: Vec<Value> = j.arr(k).iter().filter(|v| v.as_str().is_some_and(good)).cloned().collect();
        if !l.is_empty() {
            out.put(k, l);
        }
    };
    list("concepts", &|c| names.contains(&c));
    list("targets", &|c| TARGETS.contains(&c));
    list("ips", &|i| rx!(r"\A(?:\d{1,3}\.){3}\d{1,3}\z").is_match(i));
    list("users", &|u| rx!(r"\A[A-Za-z0-9_.\\$@-]{2,64}\z").is_match(u));
    if matches!(j.s("scope"), "outside" | "inside" | "any") {
        out.put("scope", j.s("scope"));
    }
    if matches!(j.s("min_sev"), "critical" | "high") {
        out.put("min_sev", j.s("min_sev"));
    }
    Ok(out)
}
fn private(ip: &str) -> bool {
    ipaddr::ip(ip).map_or(true, |a| ipaddr::is_private(a) || a.is_loopback())
}
fn strs(v: &Value, k: &str) -> Vec<String> {
    v.arr(k).iter().map(pystr).collect()
}
/// The same hunt as Splunk SPL and Sentinel KQL, for running in those tools. Shown, never executed by AVT.
fn translate(f: &Value) -> Value {
    let mut words = vec![];
    for c in CONCEPTS.iter().filter(|c| f.arr("concepts").contains(&json!(c.key))) {
        words.extend(c.words.split('|').filter(|w| rx!(r"\A[a-z0-9 .\\$-]+\z").is_match(w)).take(4));
    }
    let h = round0(f.f("hours")).max(1);
    let all = |sep: &str, l: Vec<String>, none: &str| if l.is_empty() { none.to_string() } else { l.join(sep) };
    let (ips, users) = (strs(f, "ips"), strs(f, "users"));
    let mut spl = format!("search earliest=-{h}h ({})", all(" OR ", words.iter().map(|w| format!("\"*{w}*\"")).collect(), "*"));
    let mut kql = format!("union SecurityEvent, CommonSecurityLog, SigninLogs\n| where TimeGenerated > ago({h}h)\n| where {}", all(" or ", words.iter().map(|w| format!("tostring(pack_all()) contains \"{w}\"")).collect(), "true"));
    if !ips.is_empty() {
        spl += &format!(" ({})", ips.iter().map(|i| format!("src_ip=\"{i}\" OR dest_ip=\"{i}\"")).collect::<Vec<_>>().join(" OR "));
        kql += &format!("\n| where {}", ips.iter().map(|i| format!("SourceIP == \"{i}\" or DestinationIP == \"{i}\" or IPAddress == \"{i}\"")).collect::<Vec<_>>().join(" or "));
    }
    if !users.is_empty() {
        spl += &format!(" ({})", users.iter().map(|u| format!("user=\"{u}\"")).collect::<Vec<_>>().join(" OR "));
        kql += &format!("\n| where {}", users.iter().map(|u| format!("Account has \"{u}\" or UserPrincipalName has \"{u}\"")).collect::<Vec<_>>().join(" or "));
    }
    if f.s("scope") == "outside" {
        spl += " NOT (src_ip=\"10.*\" OR src_ip=\"192.168.*\" OR src_ip=\"172.16.*\")";
        kql += "\n| where not(ipv4_is_private(SourceIP))";
    }
    spl += " | stats count min(_time) as first max(_time) as last by src_ip, dest_ip, user, host | sort - count";
    kql += "\n| summarize count(), min(TimeGenerated), max(TimeGenerated) by SourceIP, DestinationIP, Account, Computer | order by count_ desc";
    json!({"spl": spl, "kql": kql})
}
fn sevr(s: &str) -> i64 {
    match s {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}
fn hypothesis(text: &str, use_ai: bool) -> R {
    let f = match use_ai.then(|| ai_parse(text)) {
        Some(Ok(f)) => f,
        _ => parse(text)?,
    };
    let since = now() - f.f("hours") * 3600.0;
    let assets: IndexMap<i64, Value> = q!("SELECT id, name, ip, type, dept, criticality FROM assets")?.into_iter().map(|a| (a.i("id"), a)).collect();
    let (targets, zones, ips, users) = (strs(&f, "targets"), f.arr("zones"), strs(&f, "ips"), strs(&f, "users"));
    let lows: Vec<String> = users.iter().map(|u| u.to_lowercase()).collect();
    let target_ok = |a: Option<&Value>| -> bool {
        let Some(a) = a else { return targets.is_empty() && zones.is_empty() };
        let ty = a.s("type").to_lowercase();
        (targets.is_empty() || targets.iter().any(|t| ty.contains(t.as_str()) || (t == "pc" && ["pc", "laptop", "workstation"].iter().any(|w| ty.contains(w))))) && (zones.is_empty() || zones.contains(a.g("dept")))
    };
    let has_user = |t: &str| users.is_empty() || { let t = t.to_lowercase(); lows.iter().any(|u| t.contains(u)) };
    let mine: Vec<&Concept> = CONCEPTS.iter().filter(|c| f.arr("concepts").contains(&json!(c.key))).collect();
    let rules: HashSet<&str> = mine.iter().flat_map(|c| c.rules.iter().copied()).collect();
    let words = mine.iter().map(|c| c.words).collect::<Vec<_>>().join("|");
    let re = regex::RegexBuilder::new(if words.is_empty() { "." } else { &words }).case_insensitive(true).build().map_err(|e| Ex::value(e.to_string()))?;
    let (scope, all, min) = (f.s("scope"), mine.is_empty(), if f.t("min_sev") { sevr(f.s("min_sev")) } else { -1 });
    let public = |t: &str| ipv4().find_iter(t).any(|m| !private(m.as_str()));
    let mut rows: Vec<Value> = vec![];
    for r in q!("SELECT id, ts, title, sev, rule, asset_id, evidence, status FROM incidents WHERE ts>=? ORDER BY ts DESC LIMIT 2000", since)? {
        let a = assets.get(&r.i("asset_id"));
        let t = format!("{} {}", r.s("title"), r.s("evidence"));
        if !target_ok(a) || (!all && !rules.contains(r.s("rule")) && !re.is_match(&t)) || (!ips.is_empty() && !ips.iter().any(|i| t.contains(i.as_str()) || a.is_some_and(|a| a.s("ip") == i))) || !has_user(&t) || sevr(r.s("sev")) < min || (scope == "outside" && !public(&t)) {
            continue;
        }
        rows.push(json!({"ts": r.g("ts"), "where": "incident", "text": r.g("title"), "sev": r.g("sev"), "host": a.map_or("", |a| a.s("name")), "incident": r.g("id"), "status": r.g("status")}));
    }
    for r in q!("SELECT ts, sev, src_ip, dst_ip, dst_port, sig, msg, host, incident FROM conn_events WHERE ts>=? ORDER BY ts DESC LIMIT 5000", since).unwrap_or_default() {
        let t = format!("{} {}", pystr(r.g("sig")), pystr(r.g("msg")));
        let (src, dst) = (r.s("src_ip"), r.s("dst_ip"));
        if (!all && !re.is_match(&t)) || (!ips.is_empty() && !ips.iter().any(|i| i == src || i == dst)) || !has_user(&t) || (scope == "outside" && (src.is_empty() || private(src))) || (scope == "inside" && !src.is_empty() && !private(src)) || sevr(r.s("sev")) < min {
            continue;
        }
        let a = assets.values().find(|a| a.t("ip") && a.s("ip") == dst);
        if (!targets.is_empty() || !zones.is_empty()) && !target_ok(a) {
            continue;
        }
        let text = if r.t("sig") { r.s("sig") } else { r.s("msg") };
        rows.push(json!({"ts": r.g("ts"), "where": "sensor", "text": cut(text, 160), "sev": r.g("sev"), "src": r.g("src_ip"), "dst": r.g("dst_ip"), "port": r.g("dst_port"), "host": if r.t("host") { r.s("host") } else { a.map_or("", |a| a.s("name")) }, "incident": r.g("incident")}));
    }
    if ips.is_empty() && !all {
        for r in q!("SELECT ts, asset_id, src, sev, msg FROM logs WHERE ts>=? ORDER BY id DESC LIMIT 4000", since)? {
            let (a, m) = (assets.get(&r.i("asset_id")), r.s("msg"));
            if re.is_match(m) && target_ok(a) && has_user(m) && (scope != "outside" || public(m)) {
                rows.push(json!({"ts": r.g("ts"), "where": "log", "text": cut(m, 200), "sev": r.g("sev"), "host": a.map_or("", |a| a.s("name")), "src": r.g("src")}));
            }
        }
    }
    rows.sort_by(|a, b| b.f("ts").total_cmp(&a.f("ts")));
    let mut hosts: IndexMap<&str, i64> = IndexMap::new();
    for r in rows.iter().filter(|r| r.t("host")) {
        *hosts.entry(r.s("host")).or_default() += 1;
    }
    let mut hosts: Vec<_> = hosts.into_iter().collect();
    hosts.sort_by_key(|h| -h.1);
    hosts.truncate(12);
    let mut ex = format!("Looking at the last {} hour(s) for {}", fmt_g(f.f("hours")), if all { "everything".into() } else { strs(&f, "concepts").join(", ").replace('_', " ") });
    ex += match scope {
        "outside" => ", coming from outside your network",
        "inside" => ", inside your network",
        _ => "",
    };
    if !targets.is_empty() {
        ex += &format!(", on {} devices", targets.join(", "));
    }
    if !zones.is_empty() {
        ex += &format!(" in {}", strs(&f, "zones").join(", "));
    }
    let who = [ips.clone(), users.clone()].concat();
    if !who.is_empty() {
        ex += &format!(", involving {}", who.join(", "));
    }
    if min > 0 {
        ex += &format!(", {} and above", f.s("min_sev"));
    }
    let span = (now() - since).max(1.0);
    let mut line = vec![0; 24];
    for r in &rows {
        let i = ((r.f("ts") - since) / span * 24.0) as i64;
        if (0..24).contains(&i) {
            line[i as usize] += 1;
        }
    }
    Ok(json!({"filter": f, "explain": ex + ".", "results": rows[..rows.len().min(400)], "total": rows.len(), "hosts": hosts, "queries": translate(&f), "timeline": line,
        "note": "AVT searched only what it recorded (incidents, sensor events and logs). The SPL and KQL are for running the same hunt in Splunk or Sentinel; AVT does not run them."}))
}

// ------------------------------------------------------------------ blast radius and containment dry-run
fn service(p: i64) -> String {
    match p {
        22 => "SSH",
        25 => "mail",
        53 => "DNS",
        80 | 8080 => "web",
        443 => "HTTPS",
        445 => "file shares (SMB)",
        1433 => "SQL Server",
        3306 => "MySQL",
        3389 => "remote desktop",
        5432 => "PostgreSQL",
        _ => return format!("port {p}"),
    }.into()
}
fn names(v: &[Value], k: &str, n: usize) -> String {
    v.iter().take(n).map(|c| pystr(c.g(k))).collect::<Vec<_>>().join(", ")
}
pub fn blast(aid: &Value, minutes: &Value) -> R {
    let a = q1!("SELECT * FROM assets WHERE id=?", int(aid)?)?.ok_or_else(|| Ex::value("That device does not exist."))?;
    let since = now() - int(minutes)?.clamp(5, 1440) as f64 * 60.0;
    let (ip, m) = (a.s("ip"), pystr(minutes));
    let known: HashMap<String, Value> = q!("SELECT id, name, ip, type, dept, criticality, status FROM assets WHERE ip!=''")?.into_iter().map(|r| (r.s("ip").to_string(), r)).collect();
    let mut talks: IndexMap<String, (Value, BTreeSet<String>)> = IndexMap::new();
    let mut ports: IndexMap<i64, i64> = IndexMap::new();
    for r in q!("SELECT src_ip, dst_ip, dst_port, proto, COUNT(*) n, MAX(ts) last FROM conn_events WHERE ts>=? AND (src_ip=? OR dst_ip=?) GROUP BY src_ip, dst_ip, dst_port, proto", since, ip, ip).unwrap_or_default() {
        let other = if r.s("src_ip") == ip { r.s("dst_ip") } else { r.s("src_ip") };
        let (inbound, n, port) = (r.s("dst_ip") == ip, r.i("n"), r.i("dst_port"));
        let o = known.get(other).unwrap_or(&Value::Null);
        let (t, p) = talks.entry(other.into()).or_insert_with(|| (json!({"ip": other, "name": if o.t("name") { o.s("name") } else { other }, "crit": o.g("criticality"), "zone": o.g("dept"), "events": 0, "inbound": 0, "outbound": 0, "ports": [], "last": 0}), BTreeSet::new()));
        t.put("events", t.i("events") + n);
        if r.f("last") > t.f("last") {
            t.put("last", r.g("last").clone());
        }
        let k = if inbound { "inbound" } else { "outbound" };
        t.put(k, t.i(k) + n);
        if port != 0 {
            p.insert(format!("{}/{port}", r.or_str("proto", "tcp")));
            if inbound {
                *ports.entry(port).or_default() += n;
            }
        }
    }
    let mut talks: Vec<Value> = talks.into_values().map(|(mut t, p)| {
        t.put("ports", p.into_iter().take(8).collect::<Vec<_>>());
        t
    }).collect();
    let wifi = q!("SELECT user, ap FROM wifi WHERE online=1 AND ip=?", ip).unwrap_or_default();
    let zone: Vec<Value> = q!("SELECT name, ip, criticality FROM assets WHERE dept=? AND id!=? AND status!='quarantined'", a.s("dept"), a.g("id"))?.iter().map(|r| json!({"name": r.g("name"), "ip": r.g("ip"), "crit": r.g("criticality")})).collect();
    let vital = |v: &&Value| matches!(v.s("crit"), "high" | "critical");
    let crown: Vec<Value> = talks.iter().filter(vital).chain(zone.iter().filter(vital).filter(|z| !talks.iter().any(|t| t.g("ip") == z.g("ip")))).cloned().collect();
    let mut served: Vec<Value> = ports.iter().map(|(p, n)| json!({"port": p, "events": n, "service": service(*p)})).collect();
    served.sort_by_key(|s| -s.i("events"));
    let clients = talks.iter().filter(|t| t.t("outbound") && t.s("ip") != ip).count();
    let (mut impact, mut risk) = (vec![], vec![]);
    let name = a.s("name");
    if !served.is_empty() {
        impact.push(format!("{} device(s) that used {} on {name} in the last {m} minutes will lose it.", if clients > 0 { clients.to_string() } else { "Some".into() }, names(&served, "service", 4)));
    }
    if !wifi.is_empty() {
        impact.push(format!("{} Wi-Fi session(s) on this address will drop: {}.", wifi.len(), names(&wifi, "user", 5)));
    }
    if matches!(a.s("criticality"), "high" | "critical") {
        impact.push(format!("{name} itself is marked {}; plan for its own downtime.", a.s("criticality")));
    }
    if impact.is_empty() {
        impact.push("No recorded connection or Wi-Fi session depends on this device in this window. Isolating it should not break anything AVT can see.".into());
    }
    if !crown.is_empty() {
        risk.push(format!("{} important device(s) are one hop away: {}.", crown.len(), names(&crown, "name", 5)));
    }
    if !zone.is_empty() {
        risk.push(format!("{} other device(s) share the {} zone and could be next.", zone.len(), a.or_str("dept", "same")));
    }
    if risk.is_empty() {
        risk.push("AVT sees no important device near this one.".into());
    }
    talks.sort_by_key(|t| -t.i("events"));
    let top = |v: &[Value], n: usize| v[..v.len().min(n)].to_vec();
    Ok(json!({"device": {"id": a.g("id"), "name": a.g("name"), "ip": a.g("ip"), "zone": a.g("dept"), "crit": a.g("criticality"), "status": a.g("status")}, "minutes": minutes,
        "talks": top(&talks, 40), "served": top(&served, 10), "wifi": wifi, "same_zone": top(&zone, 30), "crown": top(&crown, 20), "impact": impact, "if_ignored": risk,
        "note": "Built from connections a sensor recorded and from the inventory. Traffic AVT never saw (no sensor on that path) is not counted, so treat this as a lower bound."}))
}

// ------------------------------------------------------------------ analyst load, routing and crisis focus
fn analysts() -> Vec<Value> {
    let mut out = vec![];
    if auth::enabled() {
        for u in q!("SELECT uid, name, role, status FROM users WHERE UPPER(status)='ACTIVE'").unwrap_or_default() {
            if auth::has_perm("incidents.investigate", &u) {
                out.push(json!({"uid": u.g("uid"), "name": u.g("name"), "role": u.g("role")}));
            }
        }
    }
    if out.is_empty() { vec![json!({"uid": "local", "name": "You", "role": "admin"})] } else { out }
}
fn load() -> R {
    let t = now();
    let assigned = q!("SELECT a.uid, i.sev, i.id FROM inc_assign a JOIN incidents i ON i.id=a.iid WHERE i.status!='resolved'")?;
    let mut out = vec![];
    for u in analysts() {
        let uid = u.s("uid");
        let mine: Vec<&Value> = assigned.iter().filter(|r| r.s("uid") == uid).collect();
        let local = uid == "local";
        let acts = qn!("SELECT COUNT(*) n FROM audit_log WHERE (? OR actor_uid=?) AND ts>=? AND action LIKE 'incident%'", local, uid, t - 8.0 * 3600.0)?;
        let on = q1!("SELECT MIN(created) s, MAX(last) l FROM sessions WHERE uid=? AND last>=?", uid, t - 12.0 * 3600.0)?.filter(|s| s.t("s")).map(|s| round0((if s.t("l") { s.f("l") } else { t } - s.f("s")) / 60.0));
        let weight: i64 = mine.iter().map(|r| T.g("W").g(r.s("sev")).as_i64().unwrap_or(1)).sum();
        let score = weight as f64 + acts as f64 * 0.2 + (on.unwrap_or(0) as f64 / 60.0) * 0.8;
        out.push(json!({"uid": u.g("uid"), "name": u.g("name"), "role": u.g("role"), "open": mine.len(), "critical": mine.iter().filter(|r| r.s("sev") == "critical").count(), "actions_8h": acts, "minutes_on": on,
            "load": round(score, 1), "state": if score >= 15.0 { "overloaded" } else if score >= 8.0 { "busy" } else { "fresh" }}));
    }
    out.sort_by(|a, b| a.f("load").total_cmp(&b.f("load")));
    let un = qn!("SELECT COUNT(*) n FROM incidents WHERE status!='resolved' AND id NOT IN (SELECT iid FROM inc_assign)")?;
    let first = out.first().map(|u| u.g("name").clone());
    Ok(json!({"analysts": out, "unassigned": un, "cfg": rcfg()?, "suggest": first,
        "note": "Load = open incidents weighted by severity, plus incident actions in the last 8 hours and time signed in today. Screen time is the session length AVT saw, not eye tracking."}))
}
fn rcfg() -> R {
    let mut c = json!({"auto": false, "limit": 15});
    if let Some(r) = q1!("SELECT v FROM settings WHERE k='routing'")? {
        c.merge(&loads_or(r.s("v"), json!({})));
    }
    Ok(c)
}
fn routing_save(d: &Value) -> R {
    let mut c = rcfg()?;
    if d.has("auto") {
        c.put("auto", d.t("auto"));
    }
    if d.has("limit") {
        c.put("limit", int(d.g("limit"))?.clamp(3, 60));
    }
    x!("INSERT OR REPLACE INTO settings(k,v) VALUES('routing',?)", dumps(&c))?;
    aud("settings.routing", "routing", c);
    load()
}
pub fn assign(iid: &Value, uid: &Value) -> R {
    let iid = int(iid)?;
    if q1!("SELECT 1 FROM incidents WHERE id=?", iid)?.is_none() {
        bail!("That incident does not exist.");
    }
    let l = load()?;
    let l = l.arr("analysts");
    let pick = if truthy(uid) { l.iter().find(|u| u.g("uid") == uid) } else { l.first() }.ok_or_else(|| Ex::value("Choose an analyst who may investigate incidents."))?;
    let by = auth::cur().map_or("you".into(), |u| u.or_str("name", "you"));
    x!("INSERT OR REPLACE INTO inc_assign(iid,uid,name,ts,by,auto) VALUES(?,?,?,?,?,0)", iid, pick.g("uid"), pick.g("name"), now(), by)?;
    aud("incident.assign", &format!("#{iid}"), json!({"to": pick.g("name")}));
    push("incident", &core::inc(iid)?);
    Ok(json!({"iid": iid, "assigned": pick.g("name")}))
}
/// Hand a new critical or high incident to the least loaded analyst, when routing is on.
pub fn auto_route(iid: i64) -> R<()> {
    static LK: Mutex<()> = Mutex::new(()); // one at a time, or a burst of incidents all goes to the same person
    let _l = LK.lock().unwrap_or_else(|e| e.into_inner());
    let (c, i) = (rcfg()?, core::inc(iid)?);
    if !c.t("auto") || !matches!(i.s("sev"), "critical" | "high") {
        return Ok(());
    }
    if let Some(u) = load()?.arr("analysts").iter().find(|u| u.f("load") < c.f("limit")) {
        x!("INSERT OR IGNORE INTO inc_assign(iid,uid,name,ts,by,auto) VALUES(?,?,?,?,?,1)", iid, u.g("uid"), u.g("name"), now(), "AVT routing")?;
    }
    Ok(())
}
fn assignments() -> R {
    Ok(Value::Object(q!("SELECT * FROM inc_assign")?.iter().map(|r| (r.i("iid").to_string(), json!({"name": r.g("name"), "uid": r.g("uid"), "auto": r.t("auto"), "ts": r.g("ts")}))).collect()))
}
/// Crisis focus: suggested when a major incident is open. The screen only hides, never deletes or silences anything.
fn focus() -> R {
    let m = mood()?;
    let top = q!("SELECT i.id, i.title, i.sev, a.name asset FROM incidents i LEFT JOIN assets a ON a.id=i.asset_id WHERE i.status!='resolved' AND i.sev IN ('critical','high') ORDER BY CASE i.sev WHEN 'critical' THEN 0 ELSE 1 END, i.ts DESC LIMIT 6")?;
    Ok(json!({"suggest": matches!(m.s("mood"), "crisis" | "urgent"), "mood": m.g("mood"), "label": m.g("label"), "crisis_rules": m.g("crisis_rules"), "top": top}))
}

// ------------------------------------------------------------------ honeytokens
static TOK: Mutex<(f64, Vec<Value>)> = Mutex::new((0.0, vec![]));
fn make(kind: &str) -> String {
    let r = token_hex(6);
    match kind {
        "aws" => format!("AKIA{}", (0..16).map(|_| *choice(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") as char).collect::<String>()),
        "user" => format!("svc_backup_{}", &r[..6]),
        "password" => format!("Spring{}!", &r[..6]),
        "file" => format!("AVT-CANARY-{}", r.to_uppercase()),
        "host" => format!("fs-archive-{}.corp.local", &r[..4]),
        _ => format!("/internal/hr-salaries-{}.xlsx", &r[..6]),
    }
}
fn tokens() -> R {
    let mut rows = q!("SELECT * FROM honeytokens ORDER BY id DESC")?;
    for r in &mut rows {
        let l = T.g("TOKKINDS").str_or(r.s("kind"), r.s("kind"));
        r.put("kind_label", l);
    }
    Ok(json!({"items": rows, "kinds": T.g("TOKKINDS"), "how": {"aws": "Put it in a file such as credentials.txt on a share or in an old script. Nobody should ever use it.",
        "user": "Create this account (disabled or with no rights) in your directory, or mention it in an old document. Any login attempt is a red flag.",
        "password": "Leave it in a 'passwords' note on a share. Any login that uses it is an attacker.",
        "file": "Write the marker into a decoy document (for example 'Salaries 2026.docx'). If it shows up in a log, mail or capture, the file was taken.",
        "host": "Add the name to DNS pointing at nothing, or to an old hosts file. Any lookup or connection is suspicious.",
        "url": "Put the link in an internal wiki page. Nobody legitimate visits it."},
        "note": "AVT watches its logs, sensor events, honeypot attempts and e-mail reports for these values. It never places them anywhere itself."}))
}
fn token_new(d: &Value) -> R {
    let kind = d.s("kind");
    if !T.g("TOKKINDS").has(kind) {
        bail!("Choose a honeytoken type.");
    }
    if qn!("SELECT COUNT(*) n FROM honeytokens")? >= 200 {
        bail!("You can keep up to 200 honeytokens.");
    }
    let (label, placed) = (d.or_str("label", T.g("TOKKINDS").s(kind)), d.or_str("placed", ""));
    x!("INSERT INTO honeytokens(kind,label,value,created,placed) VALUES(?,?,?,?,?)", kind, cut(&label, 80), make(kind), now(), cut(&placed, 200))?;
    TOK.lock().unwrap().0 = 0.0;
    aud("honeytoken.create", kind, json!({"label": d.g("label")}));
    tokens()
}
fn token_delete(i: &Value) -> R {
    x!("DELETE FROM honeytokens WHERE id=?", int(i)?)?;
    TOK.lock().unwrap().0 = 0.0;
    aud("honeytoken.delete", &pystr(i), json!({}));
    tokens()
}
/// Look for a honeytoken in a text. A hit opens a critical incident, at most every five minutes per token.
pub fn scan(text: &str, place: &str, src_ip: &str) -> R<()> {
    static SEEN: LazyLock<Mutex<HashMap<i64, f64>>> = LazyLock::new(Default::default);
    if text.is_empty() {
        return Ok(());
    }
    let hits: Vec<Value> = {
        let stale = now() - TOK.lock().unwrap().0 > 30.0;
        if stale {
            let v = q!("SELECT id, value, kind, label FROM honeytokens").unwrap_or_default(); // not under the TOK lock: the database lock comes first
            *TOK.lock().unwrap() = (now(), v);
        }
        TOK.lock().unwrap().1.iter().filter(|t| t.t("value") && text.contains(t.s("value"))).cloned().collect()
    };
    for t in hits {
        let (id, at) = (t.i("id"), now());
        x!("UPDATE honeytokens SET hits=hits+1, last=? WHERE id=?", at, id)?;
        let mut seen = SEEN.lock().unwrap();
        if at - seen.get(&id).copied().unwrap_or(0.0) < 300.0 {
            continue;
        }
        seen.insert(id, at);
        let (place, snip, ip) = (place.to_string(), cut(text, 300).to_string(), src_ip.to_string());
        std::thread::spawn(move || token_incident(&t, &place, &snip, &ip));
    }
    Ok(())
}
fn token_incident(t: &Value, place: &str, snip: &str, ip: &str) -> R<()> {
    let a = match q1!("SELECT * FROM assets WHERE name='AVT honeytokens'")? {
        Some(a) => a,
        None => core::add_asset(&json!({"name": "AVT honeytokens", "type": "Other", "building": "", "room": "", "dept": "Security", "ip": "", "owner": "", "criticality": "high"}))?,
    };
    let label = pystr(t.g("label"));
    let mut ev = vec![format!("Honeytoken '{label}' ({}) appeared in {place}.", T.g("TOKKINDS").str_or(t.s("kind"), t.s("kind"))), format!("Matched value: {}... (nobody legitimate uses it)", cut(t.s("value"), 6)), format!("Context: {snip}")];
    if !ip.is_empty() {
        ev.push(format!("Source address: {ip}"));
    }
    connect::open("honeytoken", &format!("honeytoken:{}", t.i("id")), &format!("Honeytoken used: {label}"), "critical", &a, ev, "T1078 Valid Accounts", "Credential Access").map(drop)
}
/// core.add_log as most modules call it: writes the line, then looks for honeytokens in it.
pub fn add_log(aid: impl Into<Option<i64>>, src: &str, sev: &str, msg: &str) -> R<()> {
    core::add_log0(aid, src, sev, msg)?;
    let _ = scan(msg, &format!("a {src} log line"), "");
    Ok(())
}

// ------------------------------------------------------------------ kill chain progress and attacker dwell time
pub fn killchain(aid: &Value, hours: &Value) -> R {
    let since = now() - int(hours)?.clamp(1, 720) as f64 * 3600.0;
    let aid = if truthy(aid) { Some(int(aid)?) } else { None };
    let rows = q!("SELECT i.id, i.ts, i.title, i.tactic, i.mitre, i.sev, i.status, i.asset_id, a.name asset FROM incidents i LEFT JOIN assets a ON a.id=i.asset_id WHERE i.ts>=? AND (? IS NULL OR i.asset_id=?) ORDER BY i.ts", since, aid, aid)?;
    let tactics = tactics();
    let mut hits: Vec<Vec<Value>> = vec![vec![]; tactics.len()];
    for r in &rows {
        let low = r.s("tactic").to_lowercase();
        if let Some(i) = tactics.iter().position(|t| low.contains(&t.to_lowercase())) {
            hits[i].push(json!({"id": r.g("id"), "title": r.g("title"), "ts": r.g("ts"), "sev": r.g("sev"), "asset": r.g("asset"), "status": r.g("status")}));
        }
    }
    let reached = hits.iter().filter(|h| !h.is_empty()).count();
    let furthest = hits.iter().rposition(|h| !h.is_empty()).map(|i| tactics[i]);
    let first = rows.iter().map(|r| r.f("ts")).reduce(f64::min);
    let last = rows.iter().map(|r| r.f("ts")).reduce(f64::max);
    let honey = qn!("SELECT COUNT(*) n FROM honey_hits WHERE ts>=?", since).unwrap_or(0) + qn!("SELECT COALESCE(SUM(hits),0) n FROM honeytokens WHERE last>=?", since)?;
    let contained = rows.iter().all(|r| r.s("status") == "resolved");
    let dwell = first.map_or(0, |f| round0((if contained { last.unwrap() } else { now() } - f) / 60.0));
    Ok(json!({"tactics": tactics.iter().zip(&hits).map(|(t, h)| json!({"name": t, "hits": h})).collect::<Vec<_>>(), "reached": reached, "furthest": furthest, "progress": round0(reached as f64 / tactics.len() as f64 * 100.0),
        "dwell_min": dwell, "first": first, "decoy_touches": honey, "contained": contained,
        "note": "Built from the ATT&CK tactic of each incident AVT opened. Dwell time runs from the first incident until all of them are resolved. Decoy touches are honeypot and honeytoken hits: time the attacker spent on things that are not real."}))
}

// ------------------------------------------------------------------ rule drift: detections that went silent
/// When the data behind each kind of rule last arrived
pub fn source_state() -> R<HashMap<&'static str, f64>> {
    let mut st = HashMap::new();
    let mut seen = |k: &'static str, sql: &str| {
        if let Some(t) = q1!(sql).ok().flatten().and_then(|r| r.g("m").as_f64()).filter(|t| *t != 0.0) {
            st.insert(k, t);
        }
    };
    seen("auth", "SELECT MAX(ts) m FROM logs WHERE msg LIKE '%login%' OR msg LIKE '%logon%' OR msg LIKE '%password%'");
    seen("endpoint", "SELECT MAX(ts) m FROM logs WHERE src IN ('agent','syslog','ingest','wazuh')");
    seen("network", "SELECT MAX(ts) m FROM conn_events");
    for (k, kinds) in [("ids", "'suricata','zeek','webhook','syslog'"), ("edr", "'wazuh','osquery','rest'"), ("intel", "'misp'"), ("winlog", "'winlog'"), ("cloud", "'aws_cloudtrail','azure_activity'")] {
        seen(k, &format!("SELECT MAX(e.ts) m FROM conn_events e JOIN connectors c ON c.id=e.cid WHERE c.kind IN ({kinds})"));
    }
    seen("mail", "SELECT MAX(ts) m FROM phish_reports");
    seen("honeypot", "SELECT MAX(ts) m FROM honey_hits");
    if q1!("SELECT 1 FROM honeytokens LIMIT 1")?.is_some() {
        st.insert("honeytoken", now());
    }
    if q1!("SELECT 1 FROM connectors WHERE verified_at IS NOT NULL LIMIT 1")?.is_some() {
        st.insert("connectors", now());
    }
    st.insert("ai", now());
    st.insert("analyst", now());
    Ok(st)
}
pub fn drift(days: &Value) -> R {
    let (t, day) = (now(), 86400.0);
    let lim = int(days)?.clamp(7, 365) as f64 * day;
    let st = source_state()?;
    let last: HashMap<String, Value> = q!("SELECT rule, MAX(ts) last, COUNT(*) n FROM incidents GROUP BY rule")?.into_iter().map(|r| (r.s("rule").to_string(), r)).collect();
    let mut out = vec![];
    for r in core::RULES.iter() {
        let src = T.g("SOURCES").str_or(&r.id, "network");
        let (seen, l) = (st.get(src.as_str()).copied(), last.get(&r.id));
        let lf = l.map(|l| l.f("last"));
        let (state, why) = match (seen, lf) {
            (None, _) => ("blind", "The data this rule needs is not arriving at all, so it cannot fire.".into()),
            (Some(s), _) if t - s > 7.0 * day => ("source quiet", format!("Its data last arrived {} days ago: something in the pipeline may be broken.", round0((t - s) / day))),
            (_, lf) if lf.is_none_or(|l| t - l > lim) => ("silent", format!("No alert for {} while its data still arrives. Test it in Detection Lab to be sure it still works.", lf.map_or("ever".into(), |l| format!("{} days", round0((t - l) / day))))),
            _ => ("healthy", "Fired recently and its data is arriving.".into()),
        };
        out.push(json!({"rule": r.id, "name": r.name, "mitre": r.mitre, "source": src, "last_fired": lf, "fired": l.map_or(0, |l| l.i("n")), "source_last": seen, "state": state, "why": why}));
    }
    let wl = st.get("winlog").copied();
    let fired = q!("SELECT sig, MAX(ts) m FROM conn_events WHERE kind='windows' GROUP BY sig").unwrap_or_default();
    for r in winpack::rules() {
        let lf = fired.iter().find(|f| f.s("sig").contains(r.s("name"))).map(|f| f.f("m"));
        let (state, why) = match wl {
            None => ("blind", "No Windows events connector is sending data."),
            Some(w) if t - w > 7.0 * day => ("source quiet", "Windows events stopped arriving."),
            _ if lf.is_none_or(|l| t - l > lim) => ("silent", "No match recently; test it with its sample."),
            _ => ("healthy", "Matched recently."),
        };
        out.push(json!({"rule": r.g("id"), "name": r.g("name"), "mitre": r.g("mitre"), "source": "winlog", "last_fired": lf, "fired": null, "source_last": wl, "state": state, "why": why}));
    }
    let order = ["blind", "source quiet", "silent", "healthy"];
    out.sort_by(|a, b| {
        let k = |r: &Value| (order.iter().position(|o| *o == r.s("state")), r.s("name").to_string());
        k(a).cmp(&k(b))
    });
    let counts: Map<String, Value> = order.iter().map(|o| (o.to_string(), out.iter().filter(|r| r.s("state") == *o).count().into())).collect();
    Ok(json!({"days": days, "rules": out, "counts": counts, "note": "A rule is 'silent' when it has not fired for the chosen days although its data still arrives. That can mean you are safe, or that a format change broke it: test it in Detection Lab."}))
}

// ------------------------------------------------------------------ rename anything
fn rename(kind: &Value, old: &Value, new: &Value) -> R {
    let raw = or_s(new);
    let new = rx!(r"\s+").replace_all(&raw, " ");
    let new = cut(new.trim(), 60);
    if new.is_empty() {
        bail!("The new name cannot be empty.");
    }
    let kind = kind.as_str().unwrap_or("");
    match kind {
        "device" => {
            let id = int(old)?;
            if q1!("SELECT 1 FROM assets WHERE id=?", id)?.is_none() {
                bail!("That device does not exist.");
            }
            x!("UPDATE assets SET name=? WHERE id=?", new, id)?;
            push("asset", &find_asset(&json!(id))?.unwrap_or(Value::Null));
        }
        "connector" => {
            let id = int(old)?;
            if q1!("SELECT 1 FROM connectors WHERE id=?", id)?.is_none() {
                bail!("That connector does not exist.");
            }
            x!("UPDATE connectors SET name=? WHERE id=?", new, id)?;
            push("connector", &json!({"id": id}));
        }
        "design" => drop(x!("UPDATE topo_designs SET name=? WHERE id=?", new, int(old)?)?),
        "honeytoken" => drop(x!("UPDATE honeytokens SET label=? WHERE id=?", new, int(old)?)?),
        "dept" | "building" | "ap" => {
            sec::rename(kind, &pystr(old), new)?;
            if kind == "dept" {
                let _ = x!("UPDATE layouts SET profile=? WHERE profile=?", new, old);
            }
        }
        _ => bail!("You can rename zones, sites, access points, devices, connectors, designs and honeytokens."),
    }
    aud(&format!("rename.{kind}"), cut(&pystr(old), 60), json!({"new": new}));
    Ok(json!({"ok": true, "kind": kind, "name": new}))
}
fn all_names() -> R {
    let group = |c: &str| -> R<Vec<Value>> { Ok(q!(&format!("SELECT {c} d, COUNT(*) n FROM assets GROUP BY {c} ORDER BY n DESC"))?.iter().map(|r| json!({"name": r.or_str("d", "Unassigned"), "devices": r.g("n")})).collect()) };
    let dev: Vec<Value> = q!("SELECT id, name, ip, dept, type, source FROM assets ORDER BY name LIMIT 2000")?.iter().map(|r| json!({"id": r.g("id"), "name": r.g("name"), "ip": r.g("ip"), "zone": r.g("dept"), "type": r.g("type"), "sample": r.s("source") == "demo"})).collect();
    Ok(json!({"zones": group("dept")?, "sites": group("building")?, "aps": q!("SELECT ap AS name, COUNT(DISTINCT user) users FROM wifi WHERE ap!='' GROUP BY ap ORDER BY users DESC").unwrap_or_default(), "devices": dev, "connectors": q!("SELECT id, name, kind FROM connectors ORDER BY name").unwrap_or_default()}))
}

// ------------------------------------------------------------------ demo or real start, block an address from a hunt
fn start_mode(d: &Value) -> R {
    let (demo, was) = (d.t("demo"), plus::get().t("demo"));
    let mut s = json!({"demo": demo});
    for k in ["org", "sector"] {
        if d.t(k) {
            s.put(k, d.g(k).clone());
        }
    }
    s.put("setup_done", true);
    plus::save(&s)?;
    aud("setup.start", if demo { "demo" } else { "real" }, json!({}));
    Ok(json!({"demo": demo, "was": was, "note": if demo { "Sample devices, Wi-Fi users and simulated attacks are on. Everything sample is labelled." } else { "Only real data from your network is shown. Turn on sample data any time in Settings." }}))
}
fn block_ip(ip: &str) -> R {
    let a = ipaddr::ip(ip.trim()).map_err(|_| Ex::value("That is not an IP address."))?;
    if a.is_loopback() || a.is_unspecified() || a.is_multicast() {
        bail!("That address cannot be blocked.");
    }
    let a = a.to_string();
    x!("INSERT OR IGNORE INTO blocklist(ip,ts) VALUES(?,?)", a, now())?;
    aud("response.block_ip", &a, json!({"origin": "hunt"}));
    push("block", &json!({"ip": a}));
    Ok(json!({"ok": true, "ip": a, "note": "Added to AVT's block list. The web filter and firewalls that read the list stop it."}))
}
/// An entry in the audit ledger that must never stop the action itself
pub fn aud(action: &str, target: &str, meta: Value) {
    let _ = auth::audit(action, target, "ok", meta);
}

pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x"]) || s.len() < 3 {
        return Ok(None);
    }
    let get = m == "GET";
    let or = |k: &str, v: Value| if d.t(k) { d.g(k).clone() } else { v };
    ok(match (m, s[2]) {
        ("GET", "mood") => mood()?,
        ("POST", "hypo") => hypothesis(&or_s(d.g("text")), d.t("ai"))?,
        ("GET", "blast") => blast(&or("id", json!(s.get(3))), &or("minutes", json!(60)))?,
        (_, "load") => if get { load()? } else { routing_save(d)? },
        ("POST", "assign") => assign(d.g("iid"), d.g("uid"))?,
        ("GET", "assignments") => assignments()?,
        ("GET", "focus") => focus()?,
        (_, "honeytokens") => if get { tokens()? } else if d.t("delete") { token_delete(d.g("delete"))? } else { token_new(d)? },
        ("GET", "killchain") => killchain(d.g("id"), &or("hours", json!(72)))?,
        ("GET", "drift") => drift(&or("days", json!(90)))?,
        (_, "names") => if get { all_names()? } else { rename(d.g("kind"), d.g("old"), d.g("new"))? },
        ("POST", "start") => start_mode(d)?,
        ("POST", "blockip") => block_ip(&d.str_or("ip", ""))?,
        _ => return Ok(None),
    })
}
