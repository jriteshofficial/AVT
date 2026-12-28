//! avt_hub.py: connect other systems to AVT (status page, JSON address or push) and get a page for each one automatically.
//! AVT looks at the data and builds the page itself: numbers become tiles and charts, lists of records become tables, and
//! status words such as "down" or "major_outage" are flagged.
use crate::core::{self, sanitize};
use crate::fetch::{self, Ask};
use crate::http::{Routed, ok, push};
use crate::py::*;
use crate::{bail, connect, db, plus, q, q1, qn, rx, team, vault, x};
use indexmap::IndexMap;
use regex::Regex;
use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/hub.json")).unwrap());
static BAD: LazyLock<Regex> = LazyLock::new(|| re_of(T.g("BAD")));
static STATUSKEY: LazyLock<Regex> = LazyLock::new(|| re_of(T.g("STATUSKEY")));
const FIRST: [&str; 10] = ["name", "title", "host", "hostname", "service", "component", "id", "status", "state", "health"];
const MAXBODY: usize = 2_000_000;
static BUSY: LazyLock<Mutex<HashSet<i64>>> = LazyLock::new(Default::default);

pub fn init() -> R<()> {
    db::script("CREATE TABLE IF NOT EXISTS hub(id INTEGER PRIMARY KEY, name TEXT, kind TEXT, url TEXT, hname TEXT, hval TEXT, every INTEGER, expect TEXT, token TEXT,
         enabled INTEGER, created REAL, last_ts REAL, last_ms REAL, last_err TEXT, state TEXT, since REAL, snap TEXT);
CREATE TABLE IF NOT EXISTS hub_log(id INTEGER PRIMARY KEY, hub_id INTEGER, ts REAL, ok INTEGER, ms REAL, note TEXT);
CREATE INDEX IF NOT EXISTS hub_log_i ON hub_log(hub_id, ts);
CREATE TABLE IF NOT EXISTS hub_num(hub_id INTEGER, ts REAL, k TEXT, v REAL);
CREATE INDEX IF NOT EXISTS hub_num_i ON hub_num(hub_id, ts);")
}

// ------------------------------------------------------------------ reading a system
fn is_web(u: &str) -> bool {
    rx!(r"\Ahttps?://[^\s/]+").is_match(u)
}
/// GET an address: HTTP code, milliseconds and text. Network failures are a ValueError with a plain sentence.
fn get_page(url: &str, hname: &str, hval: &str) -> R<(u16, f64, String)> {
    if !is_web(url) {
        bail!("The address must start with http:// or https://");
    }
    let url = connect::check_url(url)?; // the same SSRF guard as the connectors
    let mut a = Ask::get(&url, 12.0);
    a.max = MAXBODY as u64;
    let mut h = vec![("User-Agent", "AVT-hub/1.6"), ("Accept", "application/json, text/html;q=0.8, */*;q=0.5")];
    if !hname.is_empty() && !hval.is_empty() {
        h.retain(|(k, _)| !k.eq_ignore_ascii_case(hname));
        h.push((hname, hval));
    }
    for (k, v) in h {
        a = a.head(k, v);
    }
    let t0 = now();
    match fetch::send(a) {
        Ok(mut r) => {
            if !(200..300).contains(&r.status) {
                r.body.truncate(20000);
            }
            Ok((r.status, (now() - t0) * 1000.0, r.text()))
        }
        Err(e) => {
            let why = e.msg.trim_start_matches("<urlopen error ").trim_end_matches('>');
            let kind = if why.ends_with("Connection refused") { "ConnectionRefusedError" } else if why.starts_with("[Errno 8]") { "gaierror" } else { e.name };
            bail!("No answer from {} ({kind}: {})", host_of(&url), cut(why, 120))
        }
    }
}
/// JSON, or Prometheus-style 'name value' lines.
fn parse(text: &str) -> R {
    if let Ok(v) = loads(text) {
        return Ok(v);
    }
    let mut out = json!({});
    for l in text.lines().take(3000) {
        if let Some(m) = rx!(r"^([a-zA-Z_:][\w:]*)(\{[^}]*\})?\s+(-?[\d.]+(?:e[+-]?\d+)?)\s*$").captures(l) {
            let k = format!("{}{}", &m[1], m.get(2).map_or("", |g| g.as_str()));
            out.put(cut(&k, 80), float(&json!(&m[3]))?);
        }
    }
    if !truthy(&out) {
        bail!("The address answered, but not with JSON data. For a normal web page choose 'Website or login page'.");
    }
    Ok(out)
}
fn short(v: &Value) -> String {
    let s: String = pystr(v).chars().map(|c| if c <= '\x1f' { ' ' } else { c }).collect();
    cut(&s, 160).into()
}
fn is_bad(v: &Value) -> bool {
    v.as_str().is_some_and(|s| BAD.is_match(&s.replace('_', " ")))
}
fn joined(l: &[Value], n: usize) -> String {
    l.iter().take(n).map(short).collect::<Vec<_>>().join(", ")
}
fn nested(v: &Value) -> bool {
    v.is_object() || v.is_array()
}
fn flat(d: &Map<String, Value>) -> Map<String, Value> {
    let mut r = Map::new();
    for (k, v) in d {
        match v {
            Value::Object(o) => {
                for (k2, v2) in o.iter().take(6).filter(|(_, v)| !nested(v)) {
                    r.insert(cut(&format!("{k}.{k2}"), 40).into(), v2.clone());
                }
            }
            Value::Array(l) => drop(r.insert(cut(k, 40).into(), if l.first().is_some_and(nested) { format!("{} item(s)", l.len()) } else { joined(l, 6) }.into())),
            _ => drop(r.insert(cut(k, 40).into(), v.clone())),
        }
    }
    r
}
#[derive(Default)]
struct View {
    tiles: Vec<Value>,
    facts: Vec<Value>,
    tables: Vec<Value>,
    problems: Vec<String>,
}
impl View {
    fn fact(&mut self, k: &str, v: String, bad: bool) {
        self.facts.push(json!({"k": k, "v": v, "bad": bad}));
    }
    fn table(&mut self, name: &str, l: &[Value]) {
        let rows: Vec<_> = l.iter().take(300).filter_map(|i| i.as_object()).map(flat).collect();
        let mut seen: IndexMap<&str, i64> = IndexMap::new();
        for k in rows.iter().take(60).flat_map(|r| r.keys()) {
            *seen.entry(k).or_default() += 1;
        }
        let place = |k: &str| FIRST.iter().position(|f| *f == k.to_lowercase()).unwrap_or(50);
        let mut cols: Vec<&str> = seen.keys().copied().collect();
        cols.sort_by_key(|k| (place(k), -seen[k]));
        cols.truncate(8);
        let Some(first) = cols.first() else { return };
        let sc = cols.iter().find(|c| STATUSKEY.is_match(c)).copied();
        let bad: Vec<usize> = sc.map_or(vec![], |sc| rows.iter().enumerate().filter(|(_, r)| is_bad(r.g(sc))).map(|(i, _)| i).collect());
        let nc = cols.iter().find(|c| place(c) < 6).unwrap_or(first);
        for &i in bad.iter().take(8) {
            let who = if rows[i].has(nc) { short(rows[i].g(nc)) } else { format!("row {}", i + 1) };
            self.problems.push(format!("{who}: {}", short(rows[i].g(sc.unwrap())).replace('_', " ")));
        }
        let cell = |v: &Value| if v.is_null() || v.is_number() { v.clone() } else { short(v).into() };
        let body: Vec<Vec<Value>> = rows.iter().take(200).map(|r| cols.iter().map(|c| cell(r.g(c))).collect()).collect();
        self.tables.push(json!({"name": cut(name, 60), "cols": cols, "status": sc, "bad": bad, "total": l.len(), "rows": body}));
    }
    fn walk(&mut self, d: &Map<String, Value>, path: &str, depth: i32) {
        for (k, v) in d.iter().take(80) {
            let name = if path.is_empty() { k.clone() } else { format!("{path} / {k}") };
            let n60 = cut(&name, 60);
            match v {
                Value::Bool(b) => self.fact(&name, if *b { "yes" } else { "no" }.into(), false),
                Value::Number(_) => self.tiles.push(json!({"k": n60, "v": v})),
                Value::String(s) if !s.is_empty() && s.chars().count() <= 160 => {
                    let b = STATUSKEY.is_match(k) && is_bad(v);
                    self.fact(n60, short(v), b);
                    if b {
                        self.problems.push(format!("{name}: {}", short(v).replace('_', " ")));
                    }
                }
                Value::Array(l) if l.first().is_some_and(|i| i.is_object()) => self.table(&name, l),
                Value::Array(l) if !l.is_empty() => self.fact(n60, joined(l, 8), false),
                Value::Object(o) if depth < 3 => self.walk(o, &name, depth + 1),
                _ => {}
            }
        }
    }
}
/// Look at any JSON and decide how to show it: tiles (numbers), facts (short text), tables (lists of records), problems.
fn analyze(data: &Value) -> Value {
    let mut v = View::default();
    match data {
        Value::Array(l) if l.first().is_some_and(|i| i.is_object()) => v.table("Records", l),
        Value::Array(l) => v.fact("Values", joined(l, 20), false),
        Value::Object(o) => v.walk(o, "", 0),
        _ => v.fact("Value", short(data), false),
    }
    v.tiles.truncate(24);
    v.facts.truncate(30);
    v.tables.truncate(6);
    v.problems.truncate(12);
    json!({"tiles": v.tiles, "facts": v.facts, "tables": v.tables, "problems": v.problems})
}

// ------------------------------------------------------------------ one check
fn host_of(u: &str) -> String {
    rx!(r"^https?://([^/:]+).*").replace(u, "$1").into_owned()
}
fn problems(view: &Value) -> String {
    view.arr("problems").iter().take(3).map(pystr).collect::<Vec<_>>().join("; ")
}
fn minutes(s: f64) -> i64 {
    round0(s / 60.0)
}
fn record(s: &Value, state: &str, ms: Option<f64>, note: &str, view: Option<&Value>, raw: Option<&str>) -> R<()> {
    let (t, old, id, name) = (now(), s.s("state"), s.i("id"), s.s("name"));
    x!("INSERT INTO hub_log(hub_id,ts,ok,ms,note) VALUES(?,?,?,?,?)", id, t, (state != "down") as i64, ms, cut(note, 300))?;
    let mut nums: Vec<(&str, f64)> = ms.filter(|_| s.s("kind") != "push").map(|m| ("Response time (ms)", m)).into_iter().collect();
    if let Some(v) = view {
        nums.extend(v.arr("tiles").iter().take(12).filter_map(|t| Some((t.s("k"), t.g("v").as_f64()?))));
    }
    for (k, v) in nums {
        x!("INSERT INTO hub_num(hub_id,ts,k,v) VALUES(?,?,?,?)", id, t, k, v)?;
    }
    let since = if state != old { json!(t) } else { s.g("since").clone() };
    x!("UPDATE hub SET last_ts=?, last_ms=?, last_err=?, state=?, since=?, snap=COALESCE(?,snap) WHERE id=?", t, ms, if state == "up" { "" } else { cut(note, 300) }, state, since, raw, id)?;
    if state == old {
        push("hub", &json!({"id": id, "quiet": true}));
        return Ok(());
    }
    let (sev, msg) = match state {
        "down" => ("crit", format!("Connected system '{name}' is DOWN: {note}")),
        "warn" => ("warn", format!("Connected system '{name}' reports a problem: {note}")),
        _ if matches!(old, "down" | "warn") && s.t("since") => ("info", format!("Connected system '{name}' is working again after {} minute(s)", minutes(t - s.f("since")).max(1))),
        _ => ("info", format!("Connected system '{name}' is connected and working")),
    };
    let _ = plus::host_asset().and_then(|h| core::add_log(h.i("id"), "hub", sev, &sanitize(&msg).0));
    push("hub", &json!({"id": id, "name": name, "state": state, "was": old, "note": cut(note, 200)}));
    Ok(())
}
fn tick(s: &Value) -> R<()> {
    let read = || -> R<()> {
        let (code, ms, body) = get_page(s.s("url"), s.s("hname"), &vault::unseal("hub.hval", s.s("hval"))?)?;
        let down = |note: String| record(s, "down", Some(ms), &note, None, None);
        if s.s("kind") == "status" {
            let want = s.s("expect");
            return if code >= 400 {
                down(format!("the address answered HTTP {code}"))
            } else if !want.is_empty() && !body.to_lowercase().contains(&want.to_lowercase()) {
                down(format!("the page opened but the text '{}' was not on it", cut(want, 40)))
            } else {
                record(s, "up", Some(ms), &format!("HTTP {code} in {} ms", round0(ms)), None, None)
            };
        }
        if matches!(code, 401 | 403) {
            return down(format!("the system refused the request (HTTP {code}). Check the secret header."));
        }
        if code >= 400 {
            return down(format!("the address answered HTTP {code}"));
        }
        let view = analyze(&parse(&body)?);
        let raw = Some(cut(&body, MAXBODY));
        if view.t("problems") { record(s, "warn", Some(ms), &problems(&view), Some(&view), raw) } else { record(s, "up", Some(ms), &format!("data read in {} ms", round0(ms)), Some(&view), raw) }
    };
    read().or_else(|e| if e.is_value() { record(s, "down", None, &e.msg, None, None) } else { Err(e) })
}
fn run(s: &Value) -> R<()> {
    let id = s.i("id");
    if !BUSY.lock().unwrap().insert(id) {
        return Ok(());
    }
    let r = tick(s);
    BUSY.lock().unwrap().remove(&id);
    r
}
fn hub_loop() -> R<()> {
    let t = now();
    for s in q!("SELECT * FROM hub WHERE enabled=1 AND kind!='push'")? {
        if t - s.f("last_ts") >= s.f("every") - 1.0 {
            std::thread::spawn(move || run(&s));
        }
    }
    // a push source that went silent
    for s in q!("SELECT * FROM hub WHERE enabled=1 AND kind='push' AND state='up'")? {
        if s.t("every") && t - s.f("last_ts") > s.f("every") {
            record(&s, "down", None, &format!("nothing received for {} minute(s)", minutes(t - s.f("last_ts"))), None, None)?;
        }
    }
    if t as i64 % 3600 < 6 {
        x!("DELETE FROM hub_log WHERE ts<?", t - 30.0 * 86400.0)?;
        x!("DELETE FROM hub_num WHERE ts<?", t - 7.0 * 86400.0)?;
    }
    Ok(())
}
fn token_owner(token: &str) -> R<Option<Value>> {
    Ok(q!("SELECT * FROM hub WHERE kind='push' AND enabled=1")?.into_iter().find(|s| same(s.s("token").as_bytes(), token.as_bytes())))
}
fn push_in(token: &str, data: &Value) -> R {
    let s = token_owner(token)?.ok_or_else(|| Ex::value("Unknown or switched-off connection address."))?;
    let (view, raw) = (analyze(data), dumps(data));
    let p = problems(&view);
    record(&s, if view.t("problems") { "warn" } else { "up" }, None, if p.is_empty() { "data received" } else { &p }, Some(&view), Some(cut(&raw, MAXBODY)))?;
    Ok(json!({"ok": true}))
}

// ------------------------------------------------------------------ what the screen gets
fn public(s: &Value) -> Value {
    let mut d = json!({});
    for k in ["id", "name", "kind", "url", "hname", "every", "expect", "enabled", "last_ts", "last_ms", "last_err", "state", "since"] {
        d.put(k, s.g(k).clone());
    }
    d.put("has_secret", s.t("hval"));
    d.put("push_path", if s.s("kind") == "push" { format!("/api/x/hubin/{}", s.s("token")) } else { String::new() });
    d
}
pub fn uptime(id: i64, hours: i64) -> R<Option<f64>> {
    let r = q1!("SELECT COUNT(*) n, SUM(ok) o FROM hub_log WHERE hub_id=? AND ts>=?", id, now() - hours as f64 * 3600.0)?.unwrap();
    Ok(r.t("n").then(|| round(100.0 * r.f("o") / r.f("n"), 2)))
}
pub fn items() -> R {
    let mut out = vec![];
    for s in q!("SELECT * FROM hub ORDER BY id")? {
        let mut d = public(&s);
        d.put("up24", json!(uptime(s.i("id"), 24)?));
        out.push(d);
    }
    let n = |k: &str| out.iter().filter(|i| i.s("state") == k).count();
    let (up, down, warn) = (n("up"), n("down"), n("warn"));
    Ok(json!({"items": out, "up": up, "down": down, "warn": warn}))
}
fn outages(id: i64) -> R<Vec<Value>> {
    let (mut out, mut cur): (Vec<Value>, Option<Value>) = (vec![], None);
    for r in q!("SELECT ts,ok,note FROM hub_log WHERE hub_id=? AND ts>=? ORDER BY ts", id, now() - 7.0 * 86400.0)? {
        if !r.t("ok") {
            cur.get_or_insert_with(|| json!({"start": r.g("ts"), "end": null, "note": r.g("note")}));
        } else if let Some(mut c) = cur.take() {
            c.put("end", r.g("ts").clone());
            out.push(c);
        }
    }
    out.extend(cur);
    out.reverse();
    out.truncate(30);
    Ok(out)
}
fn get(id: &Value) -> R {
    q1!("SELECT * FROM hub WHERE id=?", int(id)?)?.ok_or_else(|| Ex::value("That connection no longer exists."))
}
fn detail(id: &Value) -> R {
    let (s, day) = (get(id)?, now() - 86400.0);
    let id = s.i("id");
    let view = if s.t("snap") { if s.s("kind") == "push" { loads(s.s("snap")) } else { parse(s.s("snap")) }.ok().map(|d| analyze(&d)) } else { None };
    let mut series = vec![];
    for r in q!("SELECT k, COUNT(*) n FROM hub_num WHERE hub_id=? AND ts>=? GROUP BY k ORDER BY (k='Response time (ms)') DESC, n DESC LIMIT 6", id, day)? {
        let pts = q!("SELECT ts,v FROM hub_num WHERE hub_id=? AND k=? AND ts>=? ORDER BY ts", id, r.g("k"), day)?;
        let col = |c: &str| pts.iter().step_by((pts.len() / 240).max(1)).map(|p| p.g(c).clone()).collect::<Vec<_>>();
        series.push(json!({"k": r.g("k"), "t": col("ts"), "v": col("v")}));
    }
    Ok(json!({"source": public(&s), "view": view, "up24": uptime(id, 24)?, "up7": uptime(id, 168)?, "outages": outages(id)?, "series": series,
        "log": q!("SELECT ts,ok,ms,note FROM hub_log WHERE hub_id=? ORDER BY id DESC LIMIT 40", id)?}))
}
fn clean(d: &Value, old: &Value) -> R {
    let mut kind = [d, old].iter().find(|v| v.t("kind")).map_or("status".into(), |v| pystr(v.g("kind")));
    let mut url = d.str_or("url", "").trim().to_string();
    if kind == "statuspage" {
        kind = "json".into();
        url = url.trim_end_matches('/').to_string();
        if !url.ends_with(".json") {
            url += "/api/v2/summary.json";
        }
    }
    if !matches!(kind.as_str(), "status" | "json" | "push") {
        bail!("Unknown connection type.");
    }
    let (url, push) = (cut(&url, 500), kind == "push");
    if !push && !is_web(url) {
        bail!("Type the full address, starting with http:// or https://");
    }
    let field = |k: &str, n: usize| cut(d.str_or(k, "").trim(), n).to_string();
    let name = [field("name", 40), host_of(url), "New system".into()].into_iter().find(|n| !n.is_empty()).unwrap();
    let (hname, mut hval) = (field("hname", 60), field("hval", 600));
    if !hname.is_empty() && !rx!(r"\A[A-Za-z0-9-]+\z").is_match(&hname) {
        bail!("The header name may only contain letters, digits and dashes, for example Authorization or X-API-Key.");
    }
    if hname.is_empty() {
        hval.clear();
    } else if hval.is_empty() {
        hval = old.s("hval").into();
    }
    let every = if d.t("every") { int(d.g("every")).map_err(|_| Ex::value("'Check every' must be a number of seconds."))? } else if push { 0 } else { 60 };
    let every = if push && every <= 0 { 0 } else { every.clamp(30, 86400) };
    Ok(json!({"kind": kind, "url": if push { "" } else { url }, "name": name, "hname": hname, "hval": vault::seal("hub.hval", &hval)?, "every": every, "expect": if kind == "status" { field("expect", 80) } else { String::new() }}))
}
fn old_of(d: &Value) -> R {
    if d.t("id") { get(d.g("id")) } else { Ok(Value::Null) }
}
fn save(d: &Value) -> R {
    let old = old_of(d)?;
    let c = clean(d, &old)?;
    let id = if truthy(&old) {
        if c.g("kind") != old.g("kind") {
            bail!("The type of a connection cannot be changed. Remove it and connect again.");
        }
        let on = d.g("enabled") != &json!(false);
        x!("UPDATE hub SET name=?, url=?, hname=?, hval=?, every=?, expect=?, enabled=? WHERE id=?", c.g("name"), c.g("url"), c.g("hname"), c.g("hval"), c.g("every"), c.g("expect"), on as i64, old.g("id"))?;
        old.i("id")
    } else {
        if qn!("SELECT COUNT(*) n FROM hub")? >= 40 {
            bail!("40 connections is the limit.");
        }
        let token = if c.s("kind") == "push" { token_urlsafe(18) } else { String::new() };
        let id = x!("INSERT INTO hub(name,kind,url,hname,hval,every,expect,token,enabled,created,last_ts,state,since) VALUES(?,?,?,?,?,?,?,?,1,?,0,'new',?)", c.g("name"), c.g("kind"), c.g("url"), c.g("hname"), c.g("hval"), c.g("every"), c.g("expect"), token, now(), now())?;
        let _ = plus::host_asset().and_then(|h| core::add_log(h.i("id"), "hub", "info", &format!("Connected system added: {} ({})", c.s("name"), c.s("kind"))));
        id
    };
    let s = get(&json!(id))?;
    if s.s("kind") != "push" && s.t("enabled") {
        run(&s)?;
    }
    push("hub", &json!({"id": id, "changed": true}));
    Ok(public(&get(&json!(id))?))
}
/// Try a connection without saving it and show what the page would contain.
fn test(d: &Value) -> R {
    let c = clean(d, &old_of(d)?)?;
    if c.s("kind") == "push" {
        return Ok(json!({"ok": true, "note": "AVT gives you an address after saving. The other system sends JSON to it."}));
    }
    let (code, ms, body) = get_page(c.s("url"), c.s("hname"), &vault::unseal("hub.hval", c.s("hval"))?)?;
    let ms = round0(ms);
    if c.s("kind") == "status" {
        let want = c.s("expect");
        let good = code < 400 && (want.is_empty() || body.to_lowercase().contains(&want.to_lowercase()));
        let more = if code >= 400 || want.is_empty() { "" } else if good { " The expected text is on the page." } else { " The expected text is NOT on the page." };
        return Ok(json!({"ok": good, "note": format!("HTTP {code} in {ms} ms.{more}")}));
    }
    if code >= 400 {
        return Ok(json!({"ok": false, "note": format!("The address answered HTTP {code}.{}", if matches!(code, 401 | 403) { " The system refused the request: check the secret header." } else { "" })}));
    }
    let v = analyze(&parse(&body)?);
    let n = |k: &str| v.arr(k).len();
    let end = if n("problems") > 0 { format!(", and it already reports {} problem(s).", n("problems")) } else { ".".into() };
    let note = format!("Data read in {ms} ms. The page will show {} number(s), {} fact(s) and {} table(s){end}", n("tiles"), n("facts"), n("tables"));
    Ok(json!({"ok": true, "view": v, "note": note}))
}
fn remove(id: &Value) -> R {
    let s = get(id)?;
    for t in ["hub_log", "hub_num"] {
        x!(&format!("DELETE FROM {t} WHERE hub_id=?"), s.g("id"))?;
    }
    x!("DELETE FROM hub WHERE id=?", s.g("id"))?;
    push("hub", &json!({"id": s.g("id"), "changed": true}));
    Ok(json!({"ok": true}))
}

// ------------------------------------------------------------------ the assistant can answer about connected systems
fn how_long(t: &Value) -> String {
    let m = minutes(now() - if truthy(t) { t.as_f64().unwrap_or(0.0) } else { now() }).max(1);
    if m < 120 { format!("{m} minute{}", if m != 1 { "s" } else { "" }) } else { format!("{} hours", round0(m as f64 / 60.0)) }
}
fn say_one(s: &Value) -> R<String> {
    let tail = uptime(s.i("id"), 24)?.map_or(String::new(), |u| format!(" In the last 24 hours it was up {} percent of the time.", float_repr(u)));
    let (name, err) = (s.s("name"), s.s("last_err"));
    Ok(match s.s("state") {
        "down" => format!("{name} is down, {}. It has been down for {}: {err}.{tail}", team::boss(), how_long(s.g("since"))),
        "warn" => format!("{name} is reachable but reports a problem: {err}.{tail}"),
        "new" => format!("{name} has not been checked yet."),
        _ => format!("{name} is working.{}{tail}", if s.t("last_ms") { format!(" It answered in {} milliseconds.", round0(s.f("last_ms"))) } else { String::new() }),
    })
}
fn say(text: &str) -> R<Option<String>> {
    let plain = |s: &str| rx!(r"[^a-z0-9 ]").replace_all(&s.to_lowercase(), " ").into_owned();
    let t = format!(" {} ", plain(text));
    let list = q!("SELECT * FROM hub WHERE enabled=1 ORDER BY id")?;
    let asks = rx!(r" (down|up|working|work|online|offline|status|reachable|running|outage|slow|problem|ok|okay) ").is_match(&t);
    let mut by_len: Vec<&Value> = list.iter().collect();
    by_len.sort_by_key(|s| std::cmp::Reverse(s.s("name").chars().count()));
    for s in by_len {
        let n = plain(s.s("name"));
        let (n, words) = (n.trim(), n.split_whitespace().collect::<Vec<_>>());
        if n.is_empty() {
            continue;
        }
        let named = t.contains(&format!(" {n} ")) || (words.len() > 1 && words[0].len() > 3 && t.contains(&format!(" {} ", words[0])));
        if named && (asks || t.split_whitespace().count() <= words.len() + 2) {
            return say_one(s).map(Some);
        }
    }
    if !rx!(r" (connected systems?|services?|integrations?|connections) ").is_match(&t) || !(asks || rx!(r" (which|what|list|show|how|any|are|all) ").is_match(&t)) {
        return Ok(None);
    }
    let (boss, n) = (team::boss(), list.len());
    if n == 0 {
        return Ok(Some(format!("No other system is connected yet, {boss}. Open Connected systems and press Connect a system.")));
    }
    let bad: Vec<&Value> = list.iter().filter(|s| matches!(s.s("state"), "down" | "warn")).collect();
    if bad.is_empty() {
        let names: Vec<&str> = list.iter().take(8).map(|s| s.s("name")).collect();
        return Ok(Some(format!("All {n} connected system{} working, {boss}: {}.", if n != 1 { "s are" } else { " is" }, names.join(", "))));
    }
    let each = bad.iter().take(3).map(|s| Ok(say_one(s)?.replace(&format!(", {boss}."), "."))).collect::<R<Vec<_>>>()?;
    Ok(Some(format!("{} of {n} connected systems are working, {boss}. {}", n - bad.len(), each.join(" "))))
}
pub fn voice(text: &str, lang: &str, history: &Value) -> R {
    match say(text) {
        Ok(Some(a)) => Ok(json!({"kind": "answer", "say": a, "do": "hub"})),
        _ => team::voice(text, lang, history),
    }
}

pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x"]) || s.len() < 3 {
        return Ok(None);
    }
    ok(match (m, s[2], s.get(3)) {
        ("GET", "hub", Some(id)) if !id.is_empty() => detail(&json!(id))?,
        ("GET", "hub", _) => items()?,
        ("POST", "hub", _) => save(d)?,
        ("POST", "hubtest", _) => test(d)?,
        ("POST", "hubdel", _) => remove(d.g("id"))?,
        ("POST", "hubnow", _) => {
            let s = get(d.g("id"))?;
            if s.s("kind") == "push" {
                bail!("This system sends its data itself. There is nothing to fetch.");
            }
            run(&s)?;
            detail(s.g("id"))?
        }
        ("POST", "hubin", Some(token)) if !token.is_empty() => push_in(token, d)?,
        _ => return Ok(None),
    })
}
/// Lets a connected system post to its own secret address without a login.
pub fn start() {
    plus::guard("hub", hub_loop, 5.0);
}
