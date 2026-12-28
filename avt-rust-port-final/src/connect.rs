//! avt_connect.py: connectors for Suricata, Zeek, Wazuh, MISP, osquery and a JSON webhook; uconn.rs, winpack.rs and cloud.rs
//! add more kinds.
//!
//! A connector is "connected" only after its own connection test succeeded on this computer. Secrets are sealed by the vault and
//! never returned; push tokens are stored as hashes. Everything from another system is untrusted data: it passes the
//! prompt-injection scanner, sizes are capped and nothing in it is executed. Connectors only read.
use crate::core::{self, find_asset};
use crate::fetch::{self, Ask};
use crate::http::{Refusal, Req, Routed, ctx, ok, push};
use crate::py::*;
use crate::vault::{self, Place};
use crate::{auth, bail, cloud, db, evolve, geo, ipaddr, mail, net, nextgen, nx52, os, q, q1, qn, rx, uconn, winpack, x};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Condvar, LazyLock, Mutex, RwLock};
use std::time::Duration;

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/connect.json")).unwrap());
pub const SEV: [&str; 4] = ["low", "medium", "high", "critical"];
const MAX_READ: u64 = 2_000_000;
const MAX_LINE: usize = 65536;
const ZEEK: [&str; 6] = ["conn", "dns", "http", "ssl", "notice", "weird"];
static WAKE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());
/// Wazuh tokens in memory only: id -> (token, expiry)
static TOK: LazyLock<Mutex<HashMap<i64, (String, f64)>>> = LazyLock::new(Default::default);

pub fn init() -> R<()> {
    db::script("CREATE TABLE IF NOT EXISTS connectors(id INTEGER PRIMARY KEY, kind TEXT, name TEXT, cfg TEXT, enabled INTEGER DEFAULT 1, state TEXT DEFAULT 'not_tested',
         verified_at REAL, last_sync REAL, last_ok REAL, last_error TEXT DEFAULT '', err_at REAL, fails INTEGER DEFAULT 0, next_run REAL DEFAULT 0,
         cursor TEXT DEFAULT '{}', stats TEXT DEFAULT '{}', caps TEXT DEFAULT '{}', token_hash TEXT DEFAULT '', created REAL);
CREATE TABLE IF NOT EXISTS conn_events(id INTEGER PRIMARY KEY, cid INTEGER, ts REAL, kind TEXT, sev TEXT, src_ip TEXT, dst_ip TEXT, src_port INTEGER, dst_port INTEGER,
         proto TEXT, sig TEXT, msg TEXT, host TEXT, domain TEXT, incident INTEGER);
CREATE INDEX IF NOT EXISTS conn_events_cid ON conn_events(cid, id);
CREATE TABLE IF NOT EXISTS conn_ioc(id INTEGER PRIMARY KEY, cid INTEGER, type TEXT, value TEXT, event TEXT, info TEXT, first REAL, last REAL, UNIQUE(cid, type, value));
CREATE INDEX IF NOT EXISTS conn_ioc_value ON conn_ioc(value);")
}
pub fn wake() {
    *WAKE.0.lock().unwrap() = true;
    WAKE.1.notify_all();
}
fn listed(list: &str, k: &str) -> bool {
    T.arr(list).iter().any(|v| v == k)
}
fn fields(kind: &str) -> &'static [Value] {
    T.g("KINDS").g(kind).arr("fields")
}
fn kind_name(kind: &str) -> &'static str {
    T.g("KINDS").g(kind).s("name")
}
fn every(kind: &str) -> f64 {
    T.g("EVERY").g(kind).as_f64().unwrap_or(60.0)
}
/// d.get(key, default) where the default is a number
pub fn num(d: &Value, k: &str, default: i64) -> R<i64> {
    if d.has(k) { int(d.g(k)) } else { Ok(default) }
}

// ------------------------------------------------------------------ storage
pub fn row(cid: &Value) -> R {
    q1!("SELECT * FROM connectors WHERE id=?", int(cid)?)?.ok_or_else(|| Ex::new(Kind::Key, "LookupError", "No such connector."))
}
pub fn fresh(id: i64) -> R {
    row(&json!(id))
}
fn js(c: &Value, k: &str) -> R {
    loads(if c.t(k) { c.s(k) } else { "{}" })
}
/// The settings with their secrets opened
fn revealed(c: &Value) -> R {
    let mut cfg = js(c, "cfg")?;
    for f in fields(c.s("kind")).iter().filter(|f| f.t("secret")) {
        let k = f.s("k");
        if cfg.t(k) {
            let v = vault::unseal(&format!("conn.{}.{k}", c.i("id")), cfg.s(k))?;
            cfg.put(k, v);
        }
    }
    Ok(cfg)
}
/// UPDATE connectors SET each key of kv
pub fn set(id: i64, kv: Value) -> R<()> {
    let kv = kv.as_object().unwrap();
    let mut a: Vec<_> = kv.values().map(db::Bind::bind).collect();
    a.push(db::Bind::bind(&id));
    db::exec(&format!("UPDATE connectors SET {} WHERE id=?", kv.keys().map(|k| format!("{k}=?")).collect::<Vec<_>>().join(", ")), a).map(drop)
}
fn audit(action: &str, target: &str, result: &str, meta: Value) {
    let _ = auth::audit(action, target, result, meta);
}
fn label(c: &Value) -> String {
    format!("{} #{}", c.s("kind"), c.i("id"))
}
fn pushes(kind: &str, cfg: &Value) -> bool {
    listed("PUSH_KINDS", kind) || cfg.s("mode") == "push"
}
/// What the browser may see: never a secret, only whether one is stored.
pub fn public(c: &Value) -> R {
    let (kind, cfg) = (c.s("kind"), js(c, "cfg")?);
    let mut out = json!({});
    for f in fields(kind) {
        let k = f.s("k");
        if f.t("secret") {
            out.put(&format!("has_{k}"), cfg.t(k));
        } else {
            out.put(k, if cfg.has(k) { cfg.g(k) } else { f.g("default") }.clone());
        }
    }
    let (st, text) = state_of(c);
    let p = pushes(kind, &cfg);
    Ok(json!({"id": c.g("id"), "kind": kind, "kind_name": kind_name(kind), "cat": T.g("KINDS").g(kind).g("cat"), "name": c.g("name"), "cfg": out, "enabled": c.t("enabled"), "state": st, "state_text": text,
        "verified_at": c.g("verified_at"), "last_sync": c.g("last_sync"), "last_ok": c.g("last_ok"), "last_error": c.g("last_error"), "err_at": c.g("err_at"), "fails": c.g("fails"), "caps": js(c, "caps")?, "stats": js(c, "stats")?,
        "push": p, "push_path": if p { format!("/api/x/connin/{}", c.i("id")) } else { String::new() }, "has_token": c.t("token_hash")}))
}
/// The only place that decides what a connector is called. 'connected' needs a successful test on this computer.
pub fn state_of(c: &Value) -> (&'static str, String) {
    let err = c.s("last_error");
    if c.s("state") == "revoked" {
        ("revoked", "Credentials revoked. Enter new ones and test again.".into())
    } else if !c.t("enabled") {
        ("disconnected", "Disconnected. Settings are kept; nothing is fetched.".into())
    } else if !c.t("verified_at") {
        if err.is_empty() { ("not_tested", "Not connected yet. Run the connection test.".into()) } else { ("failing", format!("Connection test failed: {err}")) }
    } else if c.i("fails") >= 3 {
        ("failing", format!("Failing: {}", if err.is_empty() { "no answer" } else { err }))
    } else if c.i("fails") > 0 {
        ("degraded", format!("Last sync failed, retrying: {err}"))
    } else {
        ("connected", "Connected and tested on this computer.".into())
    }
}
fn listing() -> R {
    let items = q!("SELECT * FROM connectors ORDER BY id")?.iter().map(public).collect::<R<Vec<_>>>()?;
    let kinds: Map<String, Value> = T.g("KINDS").as_object().unwrap().iter().map(|(k, v)| (k.clone(), json!({"name": v.g("name"), "cat": v.g("cat"), "what": v.g("what"), "logo": v.g("logo"), "fields": v.g("fields")}))).collect();
    Ok(json!({"kinds": kinds, "items": items, "builtin": builtin(), "presets": uconn::presets()}))
}
/// Validate the settings of one kind. Secrets left empty keep the stored value; new ones are given back separately.
fn clean_cfg(kind: &str, d: &Value, old: &Value) -> R<(Value, Vec<(String, String)>)> {
    let (mut out, mut secrets) = (old.clone(), vec![]);
    for f in fields(kind).iter().filter(|f| d.has(f.s("k"))) {
        let (k, v, lab) = (f.s("k"), d.g(f.s("k")), f.s("label"));
        match f.s("type") {
            "checkbox" => out.put(k, truthy(v)),
            "number" => out.put(k, int(v).map_err(|_| Ex::value(format!("{lab}: enter a number.")))?.clamp(0, 100000)),
            "select" => {
                let v = pystr(v);
                if !f.arr("options").iter().any(|o| o[0] == v.as_str()) {
                    bail!("{lab}: choose one of the options.");
                }
                out.put(k, v);
            }
            _ if f.t("secret") => if truthy(v) {
                secrets.push((k.to_string(), cut(&pystr(v), 500).to_string()));
            },
            _ => out.put(k, cut(pystr(v).trim(), 500)),
        }
    }
    for k in ["api_url", "idx_url", "url", "token_url"] {
        if out.t(k) {
            let u = check_url(out.s(k))?;
            out.put(k, u);
        }
    }
    if listed("PATH_KINDS", kind) && out.str_or("mode", "file") == "file" && out.t("path") && !std::path::Path::new(out.s("path")).is_absolute() {
        bail!("Enter the full path, starting from the drive or /.");
    }
    uconn::clean(kind, &mut out, old)?;
    Ok((out, secrets))
}
/// Scheme, host and "has user name or password" of an address
pub fn split_url(u: &str) -> (String, String, bool) {
    let (scheme, rest) = u.split_once("://").unwrap_or(("", u));
    let net = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (user, host) = net.rsplit_once('@').map_or((false, net), |(_, h)| (true, h));
    let host = match host.strip_prefix('[') {
        Some(h) => h.split(']').next().unwrap_or(""),
        None => host.split(':').next().unwrap_or(""),
    };
    (scheme.to_lowercase(), if scheme.is_empty() { String::new() } else { host.to_lowercase() }, user)
}
pub fn check_url(u: &str) -> R<String> {
    let u = u.trim().trim_end_matches('/');
    let (scheme, host, user) = split_url(u);
    if !matches!(scheme.as_str(), "https" | "http") || host.is_empty() {
        bail!("Enter an address like https://host:port.");
    }
    let a = ipaddr::ip(&host).ok();
    // block the cloud-metadata / link-local range for any scheme (SSRF)
    if a.is_some_and(ipaddr::is_link_local) {
        bail!("That address range (link-local / cloud metadata) is not allowed.");
    }
    if scheme == "http" && !a.map_or(host == "localhost", |a| a.is_loopback()) {
        bail!("Use https://. Plain http is only accepted for a server on this computer (localhost).");
    }
    if user {
        bail!("Put the user name and password in their own fields, not in the address.");
    }
    Ok(u.into())
}
fn store_cfg(id: i64, cfg: &mut Value, secrets: Vec<(String, String)>) -> R<()> {
    for (k, v) in secrets {
        let v = vault::seal(&format!("conn.{id}.{k}"), &v)?;
        cfg.put(&k, v);
    }
    set(id, json!({"cfg": cfg}))
}
fn item(id: i64) -> R {
    public(&fresh(id)?)
}
fn create(d: &Value) -> R {
    let kind = d.str_or("kind", "");
    if !T.g("KINDS").has(&kind) {
        bail!("Choose a connector type.");
    }
    let name = d.or_str("name", kind_name(&kind));
    let name = cut(name.trim(), 60);
    let defaults: Map<String, Value> = fields(&kind).iter().filter(|f| f.has("default")).map(|f| (f.s("k").to_string(), f.g("default").clone())).collect();
    let (mut cfg, sec) = clean_cfg(&kind, d.g("cfg"), &Value::Object(defaults))?;
    let id = x!("INSERT INTO connectors(kind,name,cfg,created) VALUES(?,?,?,?)", kind, name, "{}", now())?;
    store_cfg(id, &mut cfg, sec)?;
    let mut out = json!({"item": item(id)?});
    if pushes(&kind, &cfg) {
        out.put("token", make_token(id)?);
    }
    audit("connector.create", &format!("{kind} #{id} {name}"), "ok", json!({"kind": kind}));
    Ok(out)
}
fn update(cid: &Value, d: &Value) -> R {
    let c = row(cid)?;
    let (id, old) = (c.i("id"), js(&c, "cfg")?);
    let (mut cfg, sec) = clean_cfg(c.s("kind"), d.g("cfg"), &old)?;
    let changed = !sec.is_empty() || cfg != old;
    store_cfg(id, &mut cfg, sec)?;
    if d.t("name") {
        set(id, json!({"name": cut(pystr(d.g("name")).trim(), 60)}))?;
    }
    if changed {
        set(id, json!({"verified_at": null, "fails": 0, "last_error": "", "state": "not_tested"}))?; // new settings need a new test
    }
    let mut out = json!({"item": item(id)?});
    if pushes(c.s("kind"), &cfg) && !c.t("token_hash") {
        out.put("token", make_token(id)?);
    }
    audit("connector.update", &label(&c), "ok", json!({"retest": changed}));
    Ok(out)
}
fn make_token(id: i64) -> R<String> {
    let t = format!("avtc_{}", token_urlsafe(32));
    set(id, json!({"token_hash": sha256(&t)}))?;
    Ok(t)
}
fn new_token(cid: &Value) -> R {
    let c = row(cid)?;
    if !pushes(c.s("kind"), &js(&c, "cfg")?) {
        bail!("This connector does not receive pushed events.");
    }
    let t = make_token(c.i("id"))?;
    audit("connector.token", &label(&c), "ok", json!({"replaced": c.t("token_hash")}));
    Ok(json!({"token": t, "item": item(c.i("id"))?}))
}
fn disconnect(cid: &Value) -> R {
    let c = row(cid)?;
    set(c.i("id"), json!({"enabled": 0}))?;
    TOK.lock().unwrap().remove(&c.i("id"));
    audit("connector.disconnect", &label(&c), "ok", json!({}));
    Ok(json!({"item": item(c.i("id"))?}))
}
fn reconnect(cid: &Value) -> R {
    let c = row(cid)?;
    if c.s("state") == "revoked" {
        bail!("Enter new credentials first, then run the connection test.");
    }
    set(c.i("id"), json!({"enabled": 1, "next_run": 0}))?;
    wake();
    audit("connector.enable", &label(&c), "ok", json!({}));
    Ok(json!({"item": item(c.i("id"))?}))
}
/// Delete every stored credential of this connector (passwords, keys, push token) and stop it.
fn revoke(cid: &Value) -> R {
    let c = row(cid)?;
    let mut cfg = js(&c, "cfg")?;
    for f in fields(c.s("kind")).iter().filter(|f| f.t("secret")) {
        cfg.put(f.s("k"), "");
    }
    set(c.i("id"), json!({"cfg": cfg, "token_hash": "", "enabled": 0, "state": "revoked", "verified_at": null}))?;
    TOK.lock().unwrap().remove(&c.i("id"));
    audit("connector.revoke", &label(&c), "ok", json!({}));
    Ok(json!({"item": item(c.i("id"))?}))
}
fn delete(cid: &Value) -> R {
    let c = row(cid)?;
    let id = c.i("id");
    x!("DELETE FROM conn_events WHERE cid=?", id)?;
    x!("DELETE FROM conn_ioc WHERE cid=?", id)?;
    x!("DELETE FROM connectors WHERE id=?", id)?;
    TOK.lock().unwrap().remove(&id);
    audit("connector.delete", &format!("{} {}", label(&c), c.s("name")), "ok", json!({}));
    Ok(json!({"ok": true}))
}

// ------------------------------------------------------------------ HTTP client for the connectors
pub enum Send<'a> {
    Nothing,
    Json(&'a Value),
    Raw(Vec<u8>),
}
/// Ask another system and read its JSON answer. Errors say what to check.
pub fn http(cfg: &Value, method: &str, url: &str, headers: &[(&str, &str)], body: Send, timeout: f64) -> R {
    const LIMIT: u64 = 20_000_000;
    let mut a = Ask { method, body: match body {
        Send::Nothing => None,
        Send::Json(v) => Some(dumps(v).into_bytes()),
        Send::Raw(b) => Some(b),
    }, ..Ask::get(url, timeout) };
    let mut h: Vec<(&str, &str)> = vec![("Accept", "application/json"), ("User-Agent", "AVT-connector")];
    if a.body.is_some() {
        h.push(("Content-Type", "application/json"));
    }
    h.retain(|(k, _)| !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(k)));
    a.headers = h.iter().chain(headers).map(|(k, v)| (k.to_string(), v.to_string())).collect();
    a.max = LIMIT + 1;
    if url.starts_with("https") {
        a.verify = !cfg.has("verify_tls") || cfg.t("verify_tls"); // off only as an explicit lab choice, shown as a warning in the UI
        if a.verify && cfg.t("ca_file") {
            a.ca = Some(std::fs::read_to_string(cfg.s("ca_file")).map_err(|_| Ex::value("The CA certificate file was not found."))?);
        }
    }
    let r = fetch::open(a).map_err(|e| {
        if let Some(h) = &e.http {
            return Ex::runtime(match h.0 {
                401 => "the user name, password or key was refused (401)".into(),
                403 => "the account is not allowed to do this (403)".into(),
                404 => "that address does not exist on the server (404)".into(),
                c => format!("the server answered HTTP {c}"),
            });
        }
        if e.is_value() {
            return e;
        }
        let low = e.msg.to_lowercase();
        if low.contains("certificate") || low.contains("tls") || low.contains("handshake") {
            return Ex::runtime("TLS failed: certificate problem. Check the certificate or the CA file.");
        }
        let why = e.msg.trim_start_matches("<urlopen error ").trim_end_matches('>');
        Ex::runtime(format!("could not reach the server ({})", cut(why, 80)))
    })?;
    if r.body.len() as u64 > LIMIT {
        return Err(Ex::runtime("the answer was too large"));
    }
    let t = r.text();
    loads(if t.is_empty() { "null" } else { &t }).map_err(|_| Ex::runtime("the server did not answer with JSON (is this the right address?)"))
}
pub fn basic(u: &str, p: &str) -> String {
    format!("Basic {}", b64(format!("{u}:{p}")))
}

// ------------------------------------------------------------------ normalised events, incidents and presence
/// MISP indicators in memory for fast matching (rebuilt on sync and at start): addresses and domains
static IOC: LazyLock<RwLock<(HashSet<String>, HashSet<String>)>> = LazyLock::new(Default::default);

/// The address in its usual form, "" when it is not one
pub fn clean_ip(v: &Value) -> String {
    ipaddr::ip(pystr(v).trim()).map_or(String::new(), |a| a.to_string())
}
pub fn internal(ip: &str) -> bool {
    ipaddr::ip(ip).is_ok_and(|a| ipaddr::is_private(a) || a.is_loopback() || ipaddr::is_link_local(a))
}
fn asset_for(ips: [&str; 2]) -> R<Option<Value>> {
    for ip in ips.into_iter().filter(|ip| internal(ip)) {
        if let Some(a) = q1!("SELECT * FROM assets WHERE ip=? LIMIT 1", ip)? {
            return Ok(Some(a));
        }
    }
    Ok(None)
}
pub fn sensor(c: &Value) -> R {
    let _l = db::lock();
    let name = format!("{} (connector)", c.s("name"));
    let name = cut(&name, 60);
    if let Some(a) = q1!("SELECT * FROM assets WHERE name=? AND source='connector' LIMIT 1", name)? {
        return Ok(a);
    }
    let id = x!("INSERT INTO assets(name,type,building,room,dept,ip,owner,criticality,status,managed,created,source) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", name, "Other", "", "-", "Security tools", "", "Security team", "medium", "online", 1, now(), "connector")?;
    core::asset(id)?.ok_or_else(Ex::index)
}
fn txt(v: &Value, n: usize) -> String {
    if v.is_null() || v == "" { String::new() } else { cut(&core::sanitize(&pystr(v)).0, n).into() }
}
fn bump(st: &mut Value, k: &str, n: i64) {
    st.put(k, st.i(k) + n);
}
/// Store normalised events, mark devices as seen, open incidents for serious ones and match MISP indicators.
pub fn emit(c: &Value, evs: Vec<Value>) -> R<i64> {
    for e in &evs {
        let w = |k: &str| e.str_or(k, "");
        let _ = nextgen::scan(&format!("{} {} {}", w("sig"), w("msg"), w("host")), &format!("{} events", c.str_or("name", "a connector")), &or_s(e.g("src_ip")));
    }
    if evs.is_empty() {
        return Ok(0);
    }
    let (t, id, n) = (now(), c.i("id"), evs.len() as i64);
    let (mut seen, mut made) = (indexmap::IndexSet::new(), 0);
    let mut st = js(&fresh(id).unwrap_or_else(|_| c.clone()), "stats")?;
    for mut ev in evs {
        for (k, n) in [("msg", 300), ("sig", 200), ("host", 120), ("domain", 200)] {
            let v = txt(ev.g(k), n);
            ev.put(k, if k == "domain" { v.to_lowercase() } else { v });
        }
        for k in ["src_ip", "dst_ip"] {
            let v = clean_ip(ev.g(k));
            ev.put(k, v);
        }
        for k in ["src_port", "dst_port"] {
            let v = if ev.t(k) { int(ev.g(k)).unwrap_or(0) } else { 0 };
            ev.put(k, v);
        }
        if !SEV.contains(&ev.s("sev")) {
            ev.put("sev", "low");
        }
        let mut inc = None;
        if ev.t("alert") {
            inc = Some(incident(c, &ev)?);
            made += 1;
        }
        if let Some(hit) = ioc_match(&ev).filter(|_| c.s("kind") != "misp") {
            inc = Some(ioc_incident(c, &ev, &hit)?);
        }
        let kind = ev.str_or("kind", "event");
        x!("INSERT INTO conn_events(cid,ts,kind,sev,src_ip,dst_ip,src_port,dst_port,proto,sig,msg,host,domain,incident) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            id, if ev.t("ts") { ev.g("ts").clone() } else { json!(t) }, kind, ev.g("sev"), ev.g("src_ip"), ev.g("dst_ip"), ev.g("src_port"), ev.g("dst_port"), cut(&ev.str_or("proto", ""), 12), ev.g("sig"), ev.g("msg"), ev.g("host"), ev.g("domain"), inc)?;
        for k in ["src_ip", "dst_ip"] {
            if internal(ev.s(k)) {
                seen.insert(ev.s(k).to_string());
            }
        }
        bump(&mut st, &kind, 1);
    }
    for ip in seen.iter().take(500) {
        x!("UPDATE assets SET last_seen=? WHERE ip=? AND status!='quarantined'", t, ip)?; // devices this sensor saw are online now
    }
    bump(&mut st, "events", n);
    bump(&mut st, "incidents", made);
    st.put("last_event", t);
    set(id, json!({"stats": st}))?;
    let last = qn!("SELECT MAX(id) m FROM conn_events WHERE cid=?", id)?;
    if last > 50000 {
        x!("DELETE FROM conn_events WHERE cid=? AND id < ?", id, last - 50000)?;
    }
    push("connector", &json!({"id": id, "events": n, "incidents": made}));
    Ok(n)
}
/// Same lifecycle as AVT's own detections: one open incident per key, updated for 15 minutes, then a new one.
pub fn open(rule: &str, key: &str, title: &str, sev: &str, asset: &Value, evidence: Vec<String>, mitre: &str, tactic: &str) -> R<i64> {
    let t = now();
    let aid = asset.i("id");
    let iid = {
        let _l = db::lock();
        if let Some(ex) = q1!("SELECT * FROM incidents WHERE key=? AND status!='resolved' AND ?-updated<900", key, t)? {
            let mut ev = loads(ex.s("evidence"))?.as_array().cloned().unwrap_or_default();
            for m in evidence {
                if !ev.iter().any(|e| *e == m.as_str()) {
                    ev.push(m.into());
                    ev.drain(..ev.len().saturating_sub(12));
                }
            }
            x!("UPDATE incidents SET evidence=?, updated=? WHERE id=?", dumps(&ev.into()), t, ex.g("id"))?;
            push("incident", &core::inc(ex.i("id"))?);
            return Ok(ex.i("id"));
        }
        x!("INSERT INTO incidents(ts,updated,key,title,sev,status,asset_id,rule,mitre,tactic,phase,evidence,actions,notes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            t, t, key, cut(title, 140), sev, "open", aid, rule, cut(mitre, 80), cut(tactic, 60), core::phase(0), dumps(&json!(evidence[..evidence.len().min(12)])), "[]", "[]")?
    };
    core::add_log(aid, "avt", if matches!(sev, "high" | "critical") { "crit" } else { "warn" }, &format!("ALERT #{iid}: {}", cut(title, 120)))?;
    push("incident", &core::inc(iid)?);
    crate::app::on_incident(iid);
    Ok(iid)
}
fn or<'a>(a: &'a str, b: &'a str) -> &'a str {
    if a.is_empty() { b } else { a }
}
fn incident(c: &Value, ev: &Value) -> R<i64> {
    let (src, dst, host, kind) = (ev.s("src_ip"), ev.s("dst_ip"), ev.s("host"), c.s("kind"));
    let mut a = asset_for([dst, src])?;
    if a.is_none() && !host.is_empty() {
        // Windows and cloud events name a host, not an address
        for h in [host.split('.').next().unwrap(), host] {
            if a.is_none() {
                a = q1!("SELECT * FROM assets WHERE lower(name)=lower(?) LIMIT 1", h)?;
            }
        }
    }
    let a = match a {
        Some(a) => a,
        None => sensor(c)?,
    };
    let rule = ev.or_str("rule", if matches!(kind, "wazuh" | "osquery") { "edr" } else { "ids" });
    let port = |k: &str| if ev.t(k) { ev.i(k).to_string() } else { String::new() };
    let flow = format!("{}:{} -> {}:{} {}", or(src, "?"), port("src_port"), or(dst, "?"), port("dst_port"), ev.str_or("proto", ""));
    let what = or(ev.s("sig"), ev.s("msg"));
    let mut evidence = vec![format!("{} ({}): {what}", kind_name(kind), c.s("name")), if src.is_empty() && dst.is_empty() { host.into() } else { flow.trim().into() }, ev.s("msg").into()];
    evidence.extend(ev.arr("extra").iter().take(8).map(|e| cut(&pystr(e), 400).to_string()));
    evidence.retain(|e| !e.is_empty());
    open(&rule, &format!("{kind}:{}:{}", ev.or_str("sig_id", ev.s("sig")), a.i("id")), &format!("{}: {what}", kind_name(kind)), ev.s("sev"), &a, evidence, &or_s(ev.g("mitre")), &or_s(ev.g("tactic")))
}

// ------------------------------------------------------------------ indicators (MISP) and matching
fn ioc_reload() -> R<()> {
    let (mut ips, mut doms) = (HashSet::new(), HashSet::new());
    for r in q!("SELECT type, value FROM conn_ioc")? {
        match r.s("type") {
            "ip-dst" | "ip-src" | "ip" => ips.insert(r.s("value").to_string()),
            "domain" | "hostname" => doms.insert(r.s("value").to_string()),
            _ => false,
        };
    }
    *IOC.write().unwrap() = (ips, doms);
    Ok(())
}
fn ioc_match(ev: &Value) -> Option<(&'static str, String)> {
    let l = IOC.read().unwrap();
    for k in ["src_ip", "dst_ip"] {
        if l.0.contains(ev.s(k)) {
            return Some(("ip", ev.s(k).into()));
        }
    }
    let mut d = ev.s("domain");
    while let Some((_, rest)) = d.split_once('.') {
        if l.1.contains(d) {
            return Some(("domain", d.into()));
        }
        d = rest;
    }
    None
}
pub fn ioc_info(value: &str) -> R<Vec<Value>> {
    q!("SELECT i.type, i.value, i.event, i.info, i.last, c.name source FROM conn_ioc i JOIN connectors c ON c.id=i.cid WHERE i.value=? LIMIT 5", value.trim().to_lowercase())
}
fn ioc_incident(c: &Value, ev: &Value, hit: &(&str, String)) -> R<i64> {
    let (kind, v) = hit;
    let info: Vec<String> = ioc_info(v)?.iter().take(2).map(|i| format!("MISP event {}: {}", i.s("event"), i.s("info"))).collect();
    let a = match asset_for([ev.s("src_ip"), ev.s("dst_ip")])? {
        Some(a) => a,
        None => sensor(c)?,
    };
    let seen = format!("Seen by {} ({}): {}", kind_name(c.s("kind")), c.s("name"), or(ev.s("sig"), ev.s("msg")));
    open("ioc", &format!("ioc:{v}:{}", a.i("id")), &format!("Known-bad {kind} seen: {v}"), "high", &a, vec![format!("{v} is listed in {}", or(&info.join("; "), "threat intelligence")), cut(&seen, 300).into()], "", "Command and Control")
}
/// After a MISP sync: look for the indicators in what AVT already holds (last 24 hours).
fn correlate(c: &Value) -> R<i64> {
    let (since, mut hits) = (now() - 86400.0, 0);
    for ev in q!("SELECT * FROM conn_events WHERE ts>=? ORDER BY id DESC LIMIT 20000", since)? {
        if let Some(h) = ioc_match(&ev) {
            ioc_incident(c, &ev, &h)?;
            hits += 1;
        }
    }
    for d in net::dnslog() {
        let name = d.s("name").to_lowercase();
        let name = name.trim_end_matches('.');
        let ev = json!({"src_ip": clean_ip(d.g("ip")), "dst_ip": "", "domain": name, "sig": "DNS lookup", "msg": format!("DNS lookup of {name} by {}", d.s("ip"))});
        if let Some(h) = ioc_match(&ev) {
            if ioc_incident(c, &ev, &h).is_err() {
                break;
            }
            hits += 1;
        }
    }
    let ips = IOC.read().unwrap().0.clone();
    for r in q!("SELECT asset_id, msg FROM logs WHERE ts>=? ORDER BY id DESC LIMIT 20000", since)? {
        for ip in rx!(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b").find_iter(r.s("msg")).map(|m| m.as_str()).collect::<BTreeSet<_>>() {
            if ips.contains(ip) {
                if let Some(a) = find_asset(r.g("asset_id"))? {
                    open("ioc", &format!("ioc:{ip}:{}", a.i("id")), &format!("Known-bad ip seen: {ip}"), "high", &a, vec![format!("{ip} is listed in your threat intelligence"), format!("Log line: {}", txt(r.g("msg"), 200))], "", "Command and Control")?;
                    hits += 1;
                }
            }
        }
    }
    Ok(hits)
}

// ------------------------------------------------------------------ files (Suricata, Zeek, osquery)
fn inode(path: &str) -> R<(String, u64)> {
    let p = std::path::Path::new(path);
    let get = || Ok((os::file_id(p)?, p.metadata()?.len()));
    get().map_err(|e: std::io::Error| {
        let mut e = Ex::from(e);
        e.msg += &format!(": {}", repr_str(path));
        e
    })
}
/// Up to n bytes of a file from an offset
fn read_at(path: &str, off: u64, n: u64) -> R<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path)?;
    f.seek(SeekFrom::Start(off))?;
    let mut b = vec![];
    f.take(n).read_to_end(&mut b)?;
    Ok(b)
}
/// The last complete lines of a file, for the connection tests
pub fn last_lines(path: &str) -> R<Vec<String>> {
    if !std::path::Path::new(path).is_file() {
        return Err(Ex::runtime("that file does not exist on this computer, or AVT may not read it"));
    }
    let size = std::fs::metadata(path)?.len();
    let t = String::from_utf8_lossy(&read_at(path, size.saturating_sub(65536), 65536)?).into_owned();
    let l: Vec<String> = t.lines().map(String::from).collect();
    Ok(l[l.len().saturating_sub(200)..].to_vec())
}
/// Read new complete lines since the cursor. Handles rotation (new file or truncated file).
pub fn tail_file(path: &str, cur: &Value) -> R<(Vec<String>, Value)> {
    let (ino, size) = inode(path)?;
    let known = cur.s("ino") == ino && cur.i("off") as u64 <= size;
    // first read: only the recent end; after rotation: from the start
    let off = if known { cur.i("off") as u64 } else if truthy(cur) { 0 } else { size.saturating_sub(262144) };
    let buf = read_at(path, off, MAX_READ)?;
    let Some(end) = buf.iter().rposition(|b| *b == b'\n') else { return Ok((vec![], json!({"ino": ino, "off": off}))) };
    let skip = (off > 0 && !cur.t("off")) as usize; // the first read started mid-line
    let lines = buf[..end].split(|b| *b == b'\n').skip(skip).filter(|l| !l.trim_ascii().is_empty()).map(|l| {
        let l = l.strip_suffix(b"\r").unwrap_or(l); // programs on Windows end their lines with \r\n
        String::from_utf8_lossy(&l[..l.len().min(MAX_LINE)]).into_owned()
    }).collect();
    Ok((lines, json!({"ino": ino, "off": off + end as u64 + 1})))
}
/// A time from another system: seconds, or ISO 8601; now when it is neither
pub fn when(v: &Value) -> f64 {
    v.as_f64().unwrap_or_else(|| from_iso(&pystr(v).replace("+0000", "+00:00")).unwrap_or_else(now))
}
fn first<'a>(v: &'a Value, k: &str) -> &'a str {
    v.arr(k).first().and_then(|v| v.as_str()).unwrap_or("")
}
fn with(base: &Value, more: Value) -> Value {
    let mut b = base.clone();
    b.merge(&more);
    b
}
/// str(v.get(k, ""))
fn w(v: &Value, k: &str) -> String {
    v.str_or(k, "")
}
fn suricata_events(items: impl Iterator<Item = Value>, cfg: &Value) -> R<Vec<Value>> {
    let (mut out, minsev) = (vec![], num(cfg, "min_severity", 2)?);
    for e in items.filter(|e| e.has("event_type")) {
        let base = json!({"ts": when(e.g("timestamp")), "src_ip": e.g("src_ip"), "dst_ip": e.g("dest_ip"), "src_port": e.g("src_port"), "dst_port": e.g("dest_port"), "proto": e.str_or("proto", "")});
        out.push(with(&base, match e.s("event_type") {
            "alert" => {
                let a = e.g("alert");
                let (s, meta) = (if a.t("severity") { int(a.g("severity"))? } else { 3 }, a.g("metadata"));
                let mitre = format!("{} {}", first(meta, "mitre_technique_id"), first(meta, "mitre_technique_name"));
                let sev = match s {
                    1 if w(a, "category").to_lowercase().contains("trojan") => "critical",
                    1 => "high",
                    2 => "medium",
                    _ => "low",
                };
                json!({"kind": "alert", "sev": sev, "sig": a.str_or("signature", "alert"), "sig_id": a.g("signature_id"), "msg": format!("{} (severity {s}, action {})", w(a, "category"), w(a, "action")), "alert": s <= minsev, "mitre": mitre.trim(), "tactic": first(meta, "mitre_tactic_name")})
            }
            "dns" => {
                let d = e.g("dns");
                let name = if d.t("rrname") { d.s("rrname") } else { d.arr("queries").first().map_or("", |q| q.s("rrname")) };
                json!({"kind": "dns", "domain": name, "sig": format!("dns {}", w(d, "type")), "msg": format!("DNS {} {name} {}", w(d, "type"), w(d, "rcode")).trim()})
            }
            "http" => {
                let h = e.g("http");
                json!({"kind": "http", "domain": h.str_or("hostname", ""), "sig": "http", "msg": format!("{} {}{} {}", w(h, "http_method"), w(h, "hostname"), w(h, "url"), w(h, "status")).trim()})
            }
            "tls" => {
                let t = e.g("tls");
                json!({"kind": "tls", "domain": t.str_or("sni", ""), "sig": "tls", "msg": format!("TLS {} {}", w(t, "version"), w(t, "sni")).trim()})
            }
            "anomaly" => {
                let a = e.g("anomaly");
                json!({"kind": "anomaly", "sev": "low", "sig": format!("anomaly {}", w(a, "event")), "msg": format!("{} {}", w(a, "type"), w(a, "event")).trim()})
            }
            "flow" | "netflow" => json!({"kind": "flow", "sig": "flow", "msg": format!("{} flow", if e.t("app_proto") { w(&e, "app_proto") } else { w(&e, "proto") })}),
            _ => continue,
        }));
    }
    Ok(out)
}
/// Zeek JSON or Zeek's default tab-separated format (with #fields headers).
fn zeek_parse(lines: &[String], hdr: &mut Value) -> Vec<Value> {
    let mut rows = vec![];
    for l in lines {
        let sep = hdr.str_or("sep", "\t");
        if l.starts_with('#') {
            if let Some(v) = l.strip_prefix("#separator") {
                let v = v.trim_start();
                let c = v.strip_prefix("\\x").and_then(|h| u8::from_str_radix(cut(h, 2), 16).ok()).map(|b| (b as char).to_string());
                hdr.put("sep", if v.is_empty() { "\t".to_string() } else { c.unwrap_or_else(|| v.into()) });
            } else if l.starts_with("#fields") {
                hdr.put("fields", l.split(sep.as_str()).skip(1).collect::<Vec<_>>());
            }
        } else if l.trim_start().starts_with('{') {
            rows.extend(loads(l).ok());
        } else if hdr.t("fields") {
            rows.push(Value::Object(hdr.arr("fields").iter().zip(l.split(sep.as_str())).map(|(k, v)| (pystr(k), if matches!(v, "-" | "(empty)") { Value::Null } else { v.into() })).collect()));
        }
    }
    rows
}
fn zeek_events(log: &str, rows: &[Value], cfg: &Value) -> Vec<Value> {
    let ev = |r: &Value| {
        let ts = r.g("ts");
        let ts = ts.as_str().filter(|s| is_digits(&s.replace('.', ""))).and_then(|s| s.parse::<f64>().ok()).map_or_else(|| ts.clone(), |f| json!(f));
        let base = json!({"ts": when(&ts), "src_ip": r.g("id.orig_h"), "dst_ip": r.g("id.resp_h"), "src_port": r.g("id.orig_p"), "dst_port": r.g("id.resp_p"), "proto": r.str_or("proto", "")});
        with(&base, match log {
            "notice" => {
                let serious = rx!(i r"Scan|Attack|Exploit|Brute|Password").is_match(&pystr(r.g("note")));
                let ip = |k: &str, b: &str| if r.t(k) { r.g(k).clone() } else { base.g(b).clone() };
                json!({"kind": "notice", "sev": if serious { "high" } else { "medium" }, "sig": r.str_or("note", "notice"), "msg": w(r, "msg"), "src_ip": ip("src", "src_ip"), "dst_ip": ip("dst", "dst_ip"), "alert": !cfg.has("notices") || cfg.t("notices")})
            }
            "dns" => json!({"kind": "dns", "domain": or_s(r.g("query")), "sig": "dns", "msg": format!("DNS {} {} {}", w(r, "qtype_name"), w(r, "query"), w(r, "rcode_name")).trim()}),
            "http" => json!({"kind": "http", "domain": or_s(r.g("host")), "sig": "http", "msg": format!("{} {}{} {}", w(r, "method"), w(r, "host"), w(r, "uri"), w(r, "status_code")).trim()}),
            "ssl" => json!({"kind": "tls", "domain": or_s(r.g("server_name")), "sig": "tls", "msg": format!("TLS {} {}", w(r, "version"), w(r, "server_name")).trim()}),
            "weird" => json!({"kind": "anomaly", "sig": format!("weird {}", w(r, "name")), "msg": w(r, "name")}),
            _ => json!({"kind": "flow", "sig": "conn", "msg": format!("{} {}", if r.t("service") { w(r, "service") } else { w(r, "proto") }, w(r, "conn_state")).trim()}),
        })
    };
    rows.iter().map(ev).collect()
}
fn osquery_events(lines: &[String], cfg: &Value) -> Vec<Value> {
    let watch = cfg.str_or("alert_queries", "");
    let watch: Vec<&str> = watch.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    let mut out = vec![];
    for e in lines.iter().filter_map(|l| loads(l).ok()).filter(|e| e.has("name")) {
        let mut rows: Vec<Value> = if e.g("columns").is_object() { vec![e.g("columns").clone()] } else { e.arr("snapshot").iter().take(20).cloned().collect() };
        if rows.is_empty() {
            rows.push(json!({}));
        }
        let name = pystr(e.g("name"));
        let alert = watch.contains(&name.as_str());
        for col in rows {
            let sum: Vec<String> = col.as_object().into_iter().flatten().take(5).map(|(k, v)| format!("{k}={}", cut(&pystr(v), 40))).collect();
            let ts = if e.t("unixTime") { when(e.g("unixTime")) } else { now() };
            out.push(json!({"ts": ts, "kind": "osquery", "host": e.str_or("hostIdentifier", ""), "sig": name, "sev": if alert { "medium" } else { "low" }, "msg": format!("{name} {}: {}", e.str_or("action", "snapshot"), sum.join(", ")), "alert": alert, "src_ip": if col.t("address") { or_s(col.g("address")) } else { or_s(col.g("local_address")) }}));
        }
    }
    out
}
fn test_file(c: &Value, cfg: &Value) -> R {
    let p = or_s(cfg.g("path"));
    if c.s("kind") == "zeek" {
        if !std::path::Path::new(&p).is_dir() {
            return Err(Ex::runtime("that folder does not exist on this computer, or AVT may not read it"));
        }
        let mut logs = json!({});
        for n in ZEEK {
            let f = format!("{}/{n}.log", p.trim_end_matches('/'));
            if std::path::Path::new(&f).is_file() {
                let head = String::from_utf8_lossy(&read_at(&f, 0, 4096)?).into_owned();
                logs.put(n, if head.trim_start().starts_with('{') { "json" } else if head.contains("#fields") { "tsv" } else { "unknown" });
            }
        }
        if !truthy(&logs) {
            return Err(Ex::runtime("no Zeek logs (conn.log, dns.log, http.log, ssl.log, notice.log) in that folder"));
        }
        let can = [if logs.has("notice") { "incidents from notices" } else { "" }, if logs.has("conn") { "device sightings" } else { "" }, "DNS and HTTP for investigations"];
        return Ok(json!({"logs": logs, "can": can}));
    }
    let rows: Vec<Value> = last_lines(&p)?.iter().filter_map(|l| loads(l).ok()).collect();
    if c.s("kind") == "suricata" {
        let mut types = json!({});
        for e in rows.iter().filter(|e| e.has("event_type")) {
            bump(&mut types, &pystr(e.g("event_type")), 1);
        }
        if !truthy(&types) {
            return Err(Ex::runtime("no EVE JSON lines found at the end of that file (is eve-log enabled in suricata.yaml?)"));
        }
        let can = [if types.has("alert") { "incidents from alerts" } else { "alerts (none seen yet)" }, "device sightings", "DNS, HTTP and TLS for investigations"];
        return Ok(json!({"event_types": types, "can": can}));
    }
    let names: BTreeSet<String> = rows.iter().filter(|e| e.has("name")).map(|e| pystr(e.g("name"))).collect();
    if names.is_empty() {
        return Err(Ex::runtime("no osquery result lines found at the end of that file"));
    }
    Ok(json!({"queries": names.into_iter().take(30).collect::<Vec<_>>(), "can": ["host change events", "incidents for the queries you list"]}))
}
type Synced = R<(i64, Value)>;
fn sync_file(c: &Value, cfg: &Value, mut cur: Value) -> Synced {
    let path = cfg.s("path");
    if c.s("kind") == "zeek" {
        let mut n = 0;
        for log in ZEEK {
            let f = format!("{}/{log}.log", path.trim_end_matches('/'));
            if !std::path::Path::new(&f).is_file() {
                continue;
            }
            let mut lc = if cur.has(log) { cur.g(log).clone() } else { json!({}) };
            let mut hdr = lc.as_object_mut().and_then(|m| m.shift_remove("hdr")).unwrap_or(json!({}));
            if lc.t("ino") && lc.s("ino") != inode(&f)?.0 {
                hdr = json!({});
            }
            if !hdr.t("fields") {
                // the header lines of the tab-separated format are at the top of the file
                let top: Vec<String> = String::from_utf8_lossy(&read_at(&f, 0, 8192)?).lines().map(String::from).collect();
                zeek_parse(&top, &mut hdr);
            }
            let (lines, mut pos) = tail_file(&f, &lc)?;
            let rows = zeek_parse(&lines, &mut hdr);
            n += emit(c, zeek_events(log, &rows, cfg))?;
            pos.put("hdr", hdr);
            cur.put(log, pos);
        }
        return Ok((n, cur));
    }
    let (lines, pos) = tail_file(path, &cur)?;
    let evs = if c.s("kind") == "suricata" { suricata_events(lines.iter().filter_map(|l| loads(l).ok()), cfg)? } else { osquery_events(&lines, cfg) };
    Ok((emit(c, evs)?, pos))
}

// ------------------------------------------------------------------ Wazuh
fn wazuh_token(c: &Value, cfg: &Value, again: bool) -> R<String> {
    let id = c.i("id");
    if let Some((t, exp)) = TOK.lock().unwrap().get(&id).filter(|_| !again) {
        if *exp > now() {
            return Ok(t.clone());
        }
    }
    let auth = basic(&cfg.str_or("api_user", ""), &cfg.str_or("api_password", ""));
    let r = http(cfg, "POST", &format!("{}/security/user/authenticate", cfg.s("api_url")), &[("Authorization", &auth)], Send::Nothing, 12.0)?;
    let t = r.g("data").s("token").to_string();
    if t.is_empty() {
        return Err(Ex::runtime("the Wazuh API did not return a token"));
    }
    TOK.lock().unwrap().insert(id, (t.clone(), now() + 800.0));
    Ok(t)
}
fn wazuh(c: &Value, cfg: &Value, path: &str) -> R {
    let go = |again| http(cfg, "GET", &format!("{}{path}", cfg.s("api_url")), &[("Authorization", &format!("Bearer {}", wazuh_token(c, cfg, again)?))], Send::Nothing, 12.0);
    go(false).or_else(|e| if e.msg.contains("401") { go(true) } else { Err(e) })
}
fn idx_auth(cfg: &Value) -> String {
    basic(&cfg.str_or("idx_user", ""), &cfg.str_or("idx_password", ""))
}
fn test_wazuh(c: &Value, cfg: &Value) -> R {
    if !cfg.t("api_url") || !cfg.t("api_user") || !cfg.t("api_password") {
        return Err(Ex::runtime("enter the API address, user and password"));
    }
    let (info, ag) = (wazuh(c, cfg, "/manager/info")?, wazuh(c, cfg, "/agents?limit=1&select=id")?);
    let mut can = vec!["agents and their status", "inventory: agents become devices"];
    let ver = info.g("data").arr("affected_items").first().map_or("unknown".into(), |i| i.str_or("version", "unknown"));
    let total = ag.g("data").g("total_affected_items");
    let mut caps = json!({"version": ver, "agents": if total.is_null() { json!(0) } else { total.clone() }});
    if cfg.t("idx_url") {
        let r = http(cfg, "GET", &format!("{}/wazuh-alerts-*/_count", cfg.s("idx_url")), &[("Authorization", &idx_auth(cfg))], Send::Nothing, 12.0)?;
        caps.put("alerts_indexed", r.i("count"));
        can.push("incidents from alerts");
    } else {
        can.push("alerts: add the indexer address to receive them");
    }
    caps.put("can", can);
    Ok(caps)
}
fn sync_wazuh(c: &Value, cfg: &Value, mut cur: Value) -> Synced {
    let (mut n, t, id) = (0, now(), c.i("id"));
    let r = wazuh(c, cfg, "/agents?limit=500&select=id,name,ip,status,os.name,lastKeepAlive")?;
    let ag = r.g("data").arr("affected_items");
    for a in ag {
        let (ip, name, active) = (clean_ip(a.g("ip")), txt(a.g("name"), 60), a.s("status") == "active");
        if ip.is_empty() || a.s("id") == "000" {
            continue; // 000 is the manager itself
        }
        match q1!("SELECT id FROM assets WHERE ip=? LIMIT 1", ip)? {
            Some(r) => drop(x!("UPDATE assets SET last_seen=CASE WHEN ? THEN ? ELSE last_seen END WHERE id=?", active, t, r.g("id"))?),
            None => {
                let server = a.g("os").str_or("name", "").to_lowercase().contains("server");
                let name = if name.is_empty() { format!("Wazuh agent {}", pystr(a.g("id"))) } else { name };
                x!("INSERT INTO assets(name,type,building,room,dept,ip,owner,criticality,status,managed,created,source,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", name, if server { "Server" } else { "Other" }, "", "-", "Wazuh agents", ip, "", "medium", if active { "online" } else { "offline" }, 1, t, "wazuh", if active { t } else { 0.0 })?;
            }
        }
    }
    let mut st = js(&fresh(id)?, "stats")?;
    st.merge(&json!({"agents": ag.len(), "agents_active": ag.iter().filter(|a| a.s("status") == "active").count()}));
    set(id, json!({"stats": st}))?;
    if cfg.t("idx_url") {
        let mut since = if cur.t("since") { cur.g("since").clone() } else { strftime_utc("%Y-%m-%dT%H:%M:%S+00:00", t - 3600.0).into() };
        let body = json!({"size": 200, "sort": [{"timestamp": "asc"}], "query": {"range": {"timestamp": {"gt": since}}}});
        let r = http(cfg, "POST", &format!("{}/wazuh-alerts-*/_search", cfg.s("idx_url")), &[("Authorization", &idx_auth(cfg))], Send::Json(&body), 12.0)?;
        let (mut evs, minl) = (vec![], num(cfg, "min_level", 10)?);
        for h in r.g("hits").arr("hits") {
            let s = h.g("_source");
            let (rl, data, agent) = (s.g("rule"), s.g("data"), s.g("agent"));
            let (lv, mit) = (if rl.t("level") { int(rl.g("level"))? } else { 0 }, rl.g("mitre"));
            let sev = match lv {
                13.. => "critical",
                10.. => "high",
                7.. => "medium",
                _ => "low",
            };
            evs.push(json!({"ts": when(s.g("timestamp")), "kind": "alert", "sev": sev, "sig": rl.str_or("description", "Wazuh alert"), "sig_id": rl.g("id"), "msg": format!("Wazuh rule {} level {lv} on {}", w(rl, "id"), w(agent, "name")), "host": agent.str_or("name", ""),
                "src_ip": data.str_or("srcip", ""), "dst_ip": agent.str_or("ip", ""), "alert": lv >= minl, "mitre": format!("{} {}", first(mit, "id"), first(mit, "technique")).trim(), "tactic": first(mit, "tactic")}));
            if s.t("timestamp") {
                since = s.g("timestamp").clone();
            }
        }
        n += emit(c, evs)?;
        cur.put("since", since);
    }
    Ok((n, cur))
}

// ------------------------------------------------------------------ MISP
fn misp(cfg: &Value, method: &str, path: &str, body: Send) -> R {
    http(cfg, method, &format!("{}{path}", cfg.s("url")), &[("Authorization", cfg.s("key"))], body, 30.0)
}
fn test_misp(cfg: &Value) -> R {
    if !cfg.t("url") || !cfg.t("key") {
        return Err(Ex::runtime("enter the MISP address and the automation key"));
    }
    let v = misp(cfg, "GET", "/servers/getVersion", Send::Nothing)?;
    if !v.has("version") {
        return Err(Ex::runtime("that does not look like a MISP server"));
    }
    let me = misp(cfg, "GET", "/users/view/me", Send::Nothing)?;
    Ok(json!({"version": v.g("version"), "org": or_s(me.g("Organisation").g("name")), "role": or_s(me.g("Role").g("name")), "can": ["indicators: IP addresses, domains, URLs and hashes", "matching against AVT's events, DNS lookups and logs", "enrichment in address lookups"]}))
}
fn sync_misp(c: &Value, cfg: &Value, cur: Value) -> Synced {
    let (t, mut got, id, days) = (now(), 0, c.i("id"), num(cfg, "days", 30)?);
    let types = T.g("MISP_TYPES");
    for page in 1..6 {
        let body = json!({"returnFormat": "json", "type": types, "to_ids": true, "last": format!("{days}d"), "limit": 1000, "page": page});
        let r = misp(cfg, "POST", "/attributes/restSearch", Send::Json(&body))?;
        let attrs = r.g("response").arr("Attribute");
        for a in attrs {
            let (ty, v) = (w(a, "type"), w(a, "value").trim().to_lowercase());
            let v = cut(&v, 500).split('|').next().unwrap();
            if !types.as_array().unwrap().iter().any(|t| *t == ty.as_str()) || v.is_empty() || (ty.starts_with("ip-") && ipaddr::ip(v).is_err()) {
                continue;
            }
            let ev = a.g("Event");
            let eid = if a.has("event_id") { w(a, "event_id") } else { w(ev, "id") };
            x!("INSERT INTO conn_ioc(cid,type,value,event,info,first,last) VALUES(?,?,?,?,?,?,?) ON CONFLICT(cid,type,value) DO UPDATE SET last=excluded.last, info=excluded.info, event=excluded.event", id, ty, v, eid, txt(ev.g("info"), 200), t, t)?;
            got += 1;
        }
        if attrs.len() < 1000 {
            break;
        }
    }
    x!("DELETE FROM conn_ioc WHERE cid=? AND last<?", id, t - days.max(1) as f64 * 86400.0 * 2.0)?;
    ioc_reload()?;
    let hits = correlate(c)?;
    let mut st = js(&fresh(id)?, "stats")?;
    st.put("indicators", qn!("SELECT COUNT(*) n FROM conn_ioc WHERE cid=?", id)?);
    bump(&mut st, "matches", hits);
    st.put("last_event", t);
    set(id, json!({"stats": st}))?;
    Ok((got, cur))
}

// ------------------------------------------------------------------ test, sync, loop, push
/// Failures that are the other system's or the settings' fault; anything else is a bug and goes up
fn expected(e: &Ex) -> bool {
    e.is_value() || !matches!(e.name, "KeyError" | "IndexError" | "TypeError")
}
fn run_test(c: &Value, cfg: &Value) -> R {
    let kind = c.s("kind");
    if pushes(kind, cfg) {
        if !c.t("token_hash") {
            return Err(Ex::runtime("create a push token first"));
        }
        let st = js(c, "stats")?;
        if !st.t("events") {
            return Err(Ex::runtime("no event has arrived yet. Send one to the push address with the token, then test again"));
        }
        return Ok(json!({"received": st.g("events"), "can": ["incidents from serious events", "events for investigations"]}));
    }
    match kind {
        "wazuh" => test_wazuh(c, cfg),
        "misp" => test_misp(cfg),
        "rest" => uconn::test_rest(c, cfg),
        "syslog" => uconn::test_syslog(c, cfg),
        "logfile" => uconn::test_logfile(cfg),
        "winlog" => winpack::test(c, cfg),
        "aws_cloudtrail" => cloud::test_aws(cfg),
        "azure_activity" => cloud::test_az(c, cfg),
        k if listed("FILE_KINDS", k) => test_file(c, cfg),
        _ => Err(Ex::runtime("this connector type has no connection test")),
    }
}
fn test(cid: &Value) -> R {
    let c = row(cid)?;
    let (id, kind) = (c.i("id"), c.s("kind"));
    if c.s("state") == "revoked" && !listed("FILE_KINDS", kind) && !listed("PUSH_KINDS", kind) {
        let cfg = js(&c, "cfg")?;
        if !fields(kind).iter().any(|f| f.t("secret") && cfg.t(f.s("k"))) {
            bail!("Enter the credentials again first.");
        }
    }
    let (cfg, t0) = (revealed(&c)?, now());
    match run_test(&c, &cfg) {
        Ok(mut caps) => {
            let can: Vec<Value> = caps.arr("can").iter().filter(|c| truthy(c)).cloned().collect();
            let note = format!("Connected. {}.", can.iter().map(pystr).collect::<Vec<_>>().join("; "));
            caps.put("can", can);
            caps.put("tested_ms", round0((now() - t0) * 1000.0));
            set(id, json!({"verified_at": now(), "last_ok": now(), "last_error": "", "fails": 0, "caps": caps, "state": "ok", "enabled": 1, "next_run": 0}))?;
            wake();
            caps.as_object_mut().unwrap().shift_remove("can");
            audit("connector.test", &label(&c), "ok", json!({"caps": caps}));
            Ok(json!({"ok": true, "item": item(id)?, "note": note}))
        }
        Err(e) if expected(&e) => {
            let msg = cut(&e.msg, 300);
            set(id, json!({"verified_at": null, "last_error": msg, "err_at": now(), "state": "failed"}))?;
            audit("connector.test", &label(&c), "failed", json!({"error": msg}));
            Ok(json!({"ok": false, "item": item(id)?, "note": format!("Not connected: {msg}.")}))
        }
        Err(e) => Err(e),
    }
}
fn sync(cid: &Value, manual: bool) -> R {
    type Locks = HashMap<i64, Arc<parking_lot::Mutex<()>>>;
    static LOCKS: LazyLock<Mutex<Locks>> = LazyLock::new(Default::default);
    let l = LOCKS.lock().unwrap().entry(int(cid)?).or_default().clone();
    let Some(_g) = l.try_lock_for(Duration::from_secs(if manual { 60 } else { 0 })) else {
        if manual {
            bail!("A sync of this connector is still running. Try again in a moment.");
        }
        return Ok(json!({"ok": false, "note": "busy"}));
    };
    sync1(cid, manual)
}
fn sync1(cid: &Value, manual: bool) -> R {
    let c = row(cid)?;
    let (id, kind) = (c.i("id"), c.s("kind"));
    if !c.t("verified_at") {
        bail!("Run the connection test first. AVT only syncs connectors that passed it.");
    }
    if !c.t("enabled") {
        bail!("This connector is disconnected.");
    }
    if pushes(kind, &js(&c, "cfg")?) {
        bail!("This connector receives pushed events; there is nothing to fetch.");
    }
    let (cfg, cur, t) = (revealed(&c)?, js(&c, "cursor")?, now());
    let r = match kind {
        "rest" => uconn::sync_rest(&c, &cfg, cur),
        "syslog" => uconn::sync_syslog(&c, &cfg, cur),
        "logfile" => uconn::sync_logfile(&c, &cfg, cur),
        "winlog" => winpack::sync(&c, &cfg, cur),
        "aws_cloudtrail" => cloud::sync_aws(&c, &cfg, cur),
        "azure_activity" => cloud::sync_az(&c, &cfg, cur),
        "wazuh" => sync_wazuh(&c, &cfg, cur),
        k if listed("FILE_KINDS", k) => sync_file(&c, &cfg, cur),
        _ => sync_misp(&c, &cfg, cur),
    };
    match r {
        Ok((n, cur)) => {
            let ev = if kind == "misp" { num(&cfg, "every_h", 6)?.max(1) as f64 * 3600.0 } else if cfg.t("every_s") { int(cfg.g("every_s"))?.max(10) as f64 } else { every(kind) };
            set(id, json!({"cursor": cur, "last_sync": t, "last_ok": t, "last_error": "", "fails": 0, "next_run": t + ev}))?;
            Ok(json!({"ok": true, "new": n, "item": item(id)?}))
        }
        Err(e) if expected(&e) => {
            let (f, msg) = (c.i("fails") + 1, cut(&e.msg, 300));
            let wait = if every(kind) > 0.0 { every(kind) * 2f64.powi(f.min(8) as i32) } else { 60.0 };
            set(id, json!({"last_sync": t, "last_error": msg, "err_at": t, "fails": f, "next_run": t + wait.min(1800.0)}))?;
            if f == 3 {
                let _ = sensor(&c).and_then(|s| core::add_log(s.i("id"), "connector", "warn", &format!("{} is failing: {msg}", c.s("name"))));
            }
            let mut out = json!({"ok": false, "note": msg});
            if manual {
                out.put("item", item(id)?);
            }
            Ok(out)
        }
        Err(e) => Err(e),
    }
}
fn sync_loop() {
    let _ = ioc_reload();
    loop {
        {
            let g = WAKE.0.lock().unwrap();
            let (mut g, _) = WAKE.1.wait_timeout_while(g, Duration::from_secs(2), |w| !*w).unwrap();
            *g = false;
        }
        for r in q!("SELECT id, kind, cfg FROM connectors WHERE enabled=1 AND verified_at IS NOT NULL AND next_run<=?", now()).unwrap_or_default() {
            if !js(&r, "cfg").is_ok_and(|c| pushes(r.s("kind"), &c)) {
                let _ = std::panic::catch_unwind(|| sync(r.g("id"), false));
            }
        }
    }
}
fn bearer(h: &Req) -> &str {
    let a = h.h("Authorization");
    if a.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("bearer ")) { a[7..].trim() } else { "" }
}
fn token_ok(h: &Req, hash: &str) -> bool {
    !hash.is_empty() && same(sha256(bearer(h)).as_bytes(), hash.as_bytes())
}
/// Events pushed by another system. The token travels in the Authorization header, never in the address.
fn push_in(cid: &str, h: &Req, d: &Value) -> R {
    let c = row(&json!(cid))?;
    if !token_ok(h, c.s("token_hash")) {
        return Err(Ex::perm("Wrong or missing token."));
    }
    if !c.t("enabled") {
        return Err(Ex::perm("This connector is disconnected."));
    }
    let items: Vec<Value> = if d.g("events").is_array() { d.arr("events").iter().take(500).filter(|i| i.is_object()).cloned().collect() } else { vec![d.clone()] };
    let cfg = js(&c, "cfg")?;
    let evs = match c.s("kind") {
        "winlog" => winpack::events_from(&items, &c)?,
        "suricata" => suricata_events(items.into_iter(), &cfg)?,
        _ => {
            let rank = |s: &str| SEV.iter().position(|v| *v == s);
            let min = rank(&cfg.str_or("min_sev", "high")).ok_or_else(|| Ex::value("tuple.index(x): x not in tuple"))?;
            items.iter().map(|i| {
                let any = |ks: &[&str], none: &str| ks.iter().find(|k| i.t(k)).map_or(none.to_string(), |k| pystr(i.g(k)));
                let sv = any(&["severity", "level"], "low").to_lowercase();
                let sv = SEV.into_iter().find(|s| *s == sv).unwrap_or(match sv.as_str() {
                    "1" => "critical",
                    "2" => "high",
                    "3" => "medium",
                    _ => "low",
                });
                let ts = if i.t("timestamp") { when(i.g("timestamp")) } else if i.t("ts") { when(i.g("ts")) } else { now() };
                json!({"ts": ts, "kind": "event", "sev": sv, "sig": any(&["title", "rule", "name"], "event"), "msg": any(&["message", "description", "title"], ""), "src_ip": any(&["src_ip", "source_ip"], ""), "dst_ip": any(&["dst_ip", "dest_ip"], ""), "host": any(&["host"], ""), "domain": any(&["domain"], ""), "alert": rank(sv) >= Some(min)})
            }).collect()
        }
    };
    let n = emit(&c, evs)?;
    set(c.i("id"), json!({"last_ok": now()}))?;
    Ok(json!({"ok": true, "accepted": n}))
}
fn events(cid: &str, d: &Value) -> R {
    let c = row(&json!(cid))?;
    let lim = if d.t("limit") { int(d.g("limit"))?.clamp(1, 200) } else { 50 };
    let iocs = if c.s("kind") == "misp" { q!("SELECT type, value, event, info, last FROM conn_ioc WHERE cid=? ORDER BY last DESC LIMIT 50", c.g("id"))? } else { vec![] };
    Ok(json!({"item": public(&c)?, "events": q!("SELECT * FROM conn_events WHERE cid=? ORDER BY id DESC LIMIT ?", c.g("id"), lim)?, "iocs": iocs}))
}

// ------------------------------------------------------------------ everything else AVT talks to, in one list
fn builtin() -> Vec<Value> {
    let mut out = vec![];
    let mut add = |cat: &str, name: &str, state: &str, text: String, page: &str, what: &str| out.push(json!({"cat": cat, "name": name, "state": state, "text": text, "page": page, "what": what}));
    add("Log intake", "Syslog", "connected", format!("Listening on UDP {}. Any device can send lines.", core::cfg().syslog), "con", "Raw log lines from firewalls, servers and network gear");
    add("Log intake", "HTTP ingest API", "connected", "POST /api/ingest with the ingest key.".into(), "con", "Log lines from scripts and agents");
    if let Ok(rows) = q!("SELECT state FROM hub WHERE enabled=1") {
        let up = rows.iter().filter(|r| r.s("state") == "up").count();
        add("Monitoring", "Connected systems", if rows.is_empty() { "not_configured" } else if up == rows.len() { "connected" } else { "degraded" }, if rows.is_empty() { "None added yet.".into() } else { format!("{} system(s): {up} working.", rows.len()) }, "hub", "Status pages, JSON APIs and systems that push to AVT");
    }
    for s in q!("SELECT * FROM kb_source").unwrap_or_default() {
        let Ok(h) = evolve::health(&s) else { break };
        let st = match h.s("state") {
            "ok" => "connected",
            "retrying" | "stale" => "degraded",
            "failing" => "failing",
            "off" => "disconnected",
            _ => "not_tested",
        };
        let text = if h.t("last_ok") { format!("{} records, last sync {}", commas(h.i("records")), strftime("%d %b %H:%M", h.f("last_ok"))) } else if h.s("state") == "off" { "Off. Turn it on in EVOLVE.".into() } else { "Not synced yet.".into() };
        add("Threat intelligence", h.s("name"), st, text, "evo", h.s("kind"));
    }
    if let Ok(m) = mail::public() {
        add("Notifications", "E-mail", if m.s("provider") != "outbox" { "connected" } else { "not_configured" }, m.s("provider_label").into(), "sc", "Alerts, sign-in and recovery messages");
    }
    if let Ok(st) = nx52::ai_state() {
        let e = net::engine();
        let live = e != "offline";
        let model = [st.s("model"), st.s("default_model"), "provider default"].into_iter().find(|m| !m.is_empty()).unwrap();
        add("AI", "AI provider", if !live { "not_configured" } else if st.t("verified") { "connected" } else { "not_tested" },
            if live { format!("{e}, model {model}: {}", if st.t("verified") { "test passed." } else { "not tested since the last change." }) } else { "Built-in answers only. Add Ollama, OpenAI, Anthropic or another provider in Settings.".into() }, "set", "Maya's free-form answers and investigations");
    }
    if let Ok(g) = geo::public() {
        let on = g.t("active");
        add("Enrichment", "IP location (online)", if on && g.t("last_ok") { "connected" } else if on { "not_tested" } else { "disconnected" }, if on { g.s("label").into() } else { "Off. Choose an HTTPS provider and allow lookups to turn it on.".into() }, "sc", "Approximate location of outside addresses (HTTPS)");
        if let Ok(o) = geo::offline_status() {
            let inst = o.t("installed");
            add("Enrichment", "IP location (offline database)", if inst { "connected" } else { "not_configured" }, if inst { format!("DB-IP Lite {} installed, checksum verified.", pystr(o.g("version"))) } else { "Not downloaded. Download it in Settings; lookups then never leave this computer.".into() }, "set", "City, state and country of outside addresses without sending them anywhere");
        }
    }
    out
}

pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if m == "POST" && s.starts_with(&["api", "x", "connin"]) && s.len() == 4 {
        let h = ctx(|c| c.req.clone());
        return ok(push_in(s[3], &h, d)?);
    }
    if !s.starts_with(&["api", "x", "connect"]) {
        return Ok(None);
    }
    let cid = d.g("id");
    ok(match (m, &s[3..]) {
        ("GET", []) => listing()?,
        ("GET", [id, "events"]) => events(id, d)?,
        ("GET", ["ioc"]) => json!({"items": ioc_info(&d.str_or("value", ""))?}),
        ("POST", []) => {
            let a = d.str_or("action", "");
            let r = match a.as_str() {
                "create" => create(d)?,
                "update" => update(cid, d)?,
                "test" => test(cid)?,
                "sync" => sync(cid, true)?,
                "disconnect" => disconnect(cid)?,
                "enable" => reconnect(cid)?,
                "revoke" => revoke(cid)?,
                "delete" => delete(cid)?,
                "token" => new_token(cid)?,
                _ => bail!("Unknown action."),
            };
            if !matches!(a.as_str(), "test" | "sync" | "token") {
                uconn::ensure_listeners()?;
            }
            r
        }
        _ => return Ok(None),
    })
}
/// Lets a sending system post to /api/x/connin/<id> with its token and no dashboard sign-in.
pub fn key_ok(h: &Req, m: &str, p: &str) -> bool {
    let Some(id) = p.strip_prefix("/api/x/connin/").filter(|_| m == "POST").and_then(|_| p.rsplit('/').next()).and_then(|i| int_str(i).ok()) else { return false };
    q1!("SELECT token_hash FROM connectors WHERE id=? AND enabled=1", id).ok().flatten().is_some_and(|r| token_ok(h, r.s("token_hash")))
}
pub fn guard(h: &Req, m: &str, p: &str) -> Refusal {
    (m == "POST" && p.starts_with("/api/x/connin/") && !key_ok(h, m, p)).then(|| (401, "Wrong or missing token, or the connector is disconnected.".into()))
}
/// Every stored connector secret, for key rotation
pub fn secret_places() -> R<Vec<Place>> {
    fn cfg(id: i64) -> R {
        js(&fresh(id)?, "cfg")
    }
    let mut l = vec![];
    for r in q!("SELECT id, kind, cfg FROM connectors")? {
        for f in fields(r.s("kind")).iter().filter(|f| f.t("secret")) {
            let (id, k) = (r.i("id"), f.s("k"));
            if js(&r, "cfg")?.t(k) {
                l.push(Place {
                    name: format!("conn.{id}.{k}"),
                    get: Box::new(move || Ok(cfg(id)?.s(k).into())),
                    put: Box::new(move |v| {
                        let mut c = cfg(id)?;
                        c.put(k, v);
                        x!("UPDATE connectors SET cfg=? WHERE id=?", dumps(&c), id).map(drop)
                    }),
                });
            }
        }
    }
    Ok(l)
}
pub fn start() {
    let _ = uconn::ensure_listeners();
    std::thread::spawn(sync_loop);
}
