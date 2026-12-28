//! avt_sec.py: self-protection, heal, departments, Wi-Fi signal tracker, drills, log search, forensic report.
use crate::core::{self, act_label, add_log, find_asset, fire, ips_in, joined, playbook, stamp};
use crate::http::{Refusal, Reply, Req, Routed, ctx, ok, push};
use crate::net;
use crate::xm::dns_decide;
use crate::py::*;
use crate::{auth, bail, db, plus, q, q1, qn, rx, x};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{LazyLock, Mutex};

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/sec.json")).unwrap());

pub fn init() -> R<()> {
    db::script("CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts REAL, ip TEXT, what TEXT); CREATE INDEX IF NOT EXISTS logs_ts ON logs(ts);")?;
    let _ = db::script("ALTER TABLE wifi ADD COLUMN rssi INTEGER"); // already there
    Ok(())
}

// ------------------------------------------------------------------ settings additions
pub fn save_into(s: &mut Value, d: &Value) -> R<()> {
    let p = d.g("perms2");
    if p.is_object() {
        let keys: Vec<String> = s.g("perms2").as_object().unwrap().keys().filter(|k| *k != "oslogs" || p.has(k)).cloned().collect();
        for k in keys.iter().filter(|k| p.has(k)) {
            s["perms2"].put(k, p.t(k));
        }
    }
    let m = d.g("me");
    if m.is_object() {
        if m.has("name") {
            let n = pystr(m.g("name"));
            let n = rx!(r"[^\w .\-]").replace_all(&n, "");
            s["me"].put("name", cut(&n, 30).trim());
        }
        if m.has("wake") {
            s["me"].put("wake", m.t("wake"));
        }
    }
    let c = d.g("sec");
    if c.is_object() && c.has("idle") {
        s["sec"].put("idle", int(c.g("idle"))?.clamp(0, 240));
    }
    Ok(())
}
pub fn public0() -> Value {
    let mut d = net::public0();
    let s = json!({"idle": d.g("sec").g("idle"), "has_pin": d.g("sec").t("pin")});
    d.put("sec", s);
    d
}

// ------------------------------------------------------------------ self-protection
static TRIES: Mutex<VecDeque<(f64, String)>> = Mutex::new(VecDeque::new());

/// The address the current request came from
pub fn who_ip() -> String {
    ctx(|c| if c.ip.is_empty() { "local".into() } else { c.ip.clone() })
}
/// The change log. It keeps the line, writes it to the logs and records who did it.
pub fn audit(what: &str) -> R<()> {
    let _l = db::lock();
    let ip = who_ip();
    let id = x!("INSERT INTO audit(ts,ip,what) VALUES(?,?,?)", now(), ip, cut(what, 160))?;
    if let Ok(h) = plus::host_asset() {
        let _ = add_log(h.i("id"), "admin", "info", &format!("Admin action from {ip}: {}", cut(what, 120)));
    }
    if db::has_column("audit", "actor") {
        let who = if auth::enabled() { auth::cur().map_or(String::new(), |u| u.s("username").into()) } else { "local".into() };
        x!("UPDATE audit SET actor=? WHERE id=?", who, id)?;
    }
    Ok(())
}
pub fn is_local() -> bool {
    matches!(core::cfg().host.as_str(), "127.0.0.1" | "localhost")
}
pub fn guard(h: &Req, m: &str, p: &str) -> R<Refusal> {
    ctx(|c| c.ip = h.ip.clone());
    let no = |code, msg: &str| Ok(Some((code, msg.to_string())));
    let host = h.h("Host");
    if is_local() && !matches!(host.rsplit_once(':').map_or(host, |(a, _)| a), "localhost" | "127.0.0.1" | "[::1]") {
        return no(403, "Refused: unexpected host name.");
    }
    if m != "GET" {
        let o = h.h("Origin");
        let netloc = o.split_once("://").map_or("", |(_, r)| r.split(['/', '?', '#']).next().unwrap_or(""));
        if !o.is_empty() && netloc != host {
            return no(403, "Refused: this request came from another website.");
        }
        if !T.arr("QUIET").iter().any(|q| p.starts_with(q.as_str().unwrap())) {
            audit(&format!("{m} {p}"))?;
        }
    }
    Ok(None)
}
/// A locked account means someone is guessing passwords: raise an incident about AVT itself.
pub fn login_locked(user: &str, ip: &str) -> R<()> {
    let (a, msg) = (plus::host_asset()?, format!("Dashboard login locked: too many wrong passwords for {user} from {ip}"));
    add_log(a.i("id"), "security", "crit", &msg)?;
    fire("authlock", &a, &msg)
}
pub fn pin_hash(pin: &str, salt: &str) -> String {
    let mut o = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(pin.as_bytes(), salt.as_bytes(), 100000, &mut o);
    hex(&o)
}
pub fn pin_ok(pin: &str) -> bool {
    let s = net::get();
    let s = s.g("sec");
    s.t("pin") && same(pin_hash(pin, s.s("salt")).as_bytes(), s.s("pin").as_bytes())
}
pub fn pin_rate() -> R<()> {
    let (ip, t) = (who_ip(), now());
    let mut l = TRIES.lock().unwrap();
    if l.iter().filter(|(ts, i)| *i == ip && t - ts < 60.0).count() >= 5 {
        bail!("Too many wrong PINs. Wait one minute.");
    }
    l.push_back((t, ip));
    if l.len() > 200 {
        l.pop_front();
    }
    Ok(())
}
pub fn unlock(pin: &str) -> R<()> {
    pin_rate()?;
    if !pin_ok(pin) {
        bail!("Wrong PIN.");
    }
    Ok(())
}
pub fn security() -> R {
    let (s, local, login) = (net::get(), is_local(), auth::enabled());
    let (pin, cloud) = (s.g("sec").t("pin"), s.g("perms2").t("cloud_ai"));
    let c = |n: &str, ok: bool, d: &str| json!({"name": n, "ok": ok, "detail": d});
    let checks = vec![
        c("Login", login, if login { "required: everyone signs in with their own account" } else { "off (--no-login): anyone using this computer can open AVT" }),
        c("Protection from other websites", true, "requests that do not come from this dashboard are refused"),
        c("Wrong-password lockout", true, "5 wrong passwords lock an account for 15 minutes and raise an incident"),
        c("Screen lock PIN", pin, if pin { "set" } else { "not set: anyone at this screen can use AVT" }),
        c("Encrypted connection", local, if local { "not needed while only this computer connects" } else { "NOT encrypted: put AVT behind an HTTPS proxy before using it across the network" }),
        c("Cloud AI data sharing", !cloud, if cloud { "on: short log excerpts go to your AI provider" } else { "off: nothing leaves this computer for AI" }),
        c("Key for log senders", true, "in use; make a new one if it leaks"),
        c("AI reads logs through an injection filter", true, "hidden instructions in logs are removed and raise an alert"),
    ];
    Ok(json!({"checks": checks, "audit": q!("SELECT * FROM audit ORDER BY id DESC LIMIT 80")?}))
}

// ------------------------------------------------------------------ situation, departments, renaming
fn or_unassigned(v: &Value) -> Value {
    if matches!(v.as_str(), None | Some("" | "-")) { "Unassigned".into() } else { v.clone() }
}
pub fn situation() -> R {
    let mut out = vec![];
    for r in q!("SELECT id FROM incidents WHERE status!='resolved' ORDER BY CASE sev WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, ts DESC LIMIT 20")? {
        let i = core::inc(r.i("id"))?;
        let a = find_asset(i.g("asset_id"))?.unwrap_or(json!({}));
        let pb = playbook(i.s("rule"));
        let name = pystr(i.g("asset"));
        let b = or_s(a.g("building"));
        out.push(json!({"id": i.g("id"), "title": i.g("title"), "sev": i.g("sev"), "status": i.g("status"), "asset": i.g("asset"), "ts": i.g("ts"), "mitre": i.g("mitre"), "why": i.g("why"), "acts": i.g("acts"), "ip": a.s("ip"),
            "building": if b.is_empty() { "Unassigned".into() } else { b }, "room": a.s("room"), "dept": or_unassigned(a.g("dept")), "owner": a.s("owner"),
            "steps": pb.need("now")?.as_array().unwrap().iter().map(|s| core::fill(s.as_str().unwrap(), &name)).collect::<Vec<_>>()}));
    }
    Ok(json!({"items": out}))
}
pub fn dept_info(name: &str) -> R {
    let hm = net::healthmap()?;
    let mut devs: Vec<Value> = hm.arr("devices").iter().filter(|d| d.s("dept") == name).cloned().collect();
    let ids = if devs.is_empty() { "NULL".into() } else { devs.iter().map(|d| d.i("id").to_string()).collect::<Vec<_>>().join(",") };
    let extra: HashMap<i64, Value> = q!(&format!("SELECT id,ip,mac,building,room,owner,criticality FROM assets WHERE id IN ({ids})"))?.into_iter().map(|r| (r.i("id"), r)).collect();
    for d in &mut devs {
        if let Some(e) = extra.get(&d.i("id")) {
            d.merge(e);
        }
    }
    let ws = net::wifi_state()?;
    let users: Vec<&Value> = ws.arr("users").iter().filter(|u| if u.t("dept") { u.s("dept") == name } else { name == "Unassigned" }).collect();
    if devs.is_empty() && users.is_empty() {
        bail!("no department called {name}");
    }
    let score = hm.arr("depts").iter().find(|d| d.s("dept") == name).map(|d| d.g("score").clone());
    let incs: Vec<Value> = q!(&format!("SELECT id FROM incidents WHERE status!='resolved' AND asset_id IN ({ids}) ORDER BY ts DESC"))?.iter().map(|r| core::inc(r.i("id"))).collect::<R<_>>()?;
    let logs = q!(&format!("SELECT l.ts,l.sev,l.src,l.msg,a.name AS asset FROM logs l JOIN assets a ON a.id=l.asset_id WHERE l.asset_id IN ({ids}) ORDER BY l.id DESC LIMIT 40"))?;
    Ok(json!({"name": name, "score": score, "devices": devs, "users": users, "incidents": incs, "logs": logs}))
}
pub fn rename(kind: &str, old: &str, new: &str) -> R {
    let old = old.trim();
    let new = rx!(r"\s+").replace_all(new, " ");
    let new = cut(new.trim(), 60);
    if new.is_empty() {
        bail!("the new name cannot be empty");
    }
    let none = old == "Unassigned";
    match (kind, none) {
        ("dept", true) => {
            x!("UPDATE assets SET dept=? WHERE dept IN ('','-')", new)?;
            x!("UPDATE netusers SET dept=? WHERE dept=''", new)?;
        }
        ("dept", _) => {
            x!("UPDATE assets SET dept=? WHERE dept=?", new, old)?;
            x!("UPDATE netusers SET dept=? WHERE dept=?", new, old)?;
        }
        ("building", true) => drop(x!("UPDATE assets SET building=? WHERE building=''", new)?),
        ("building", _) => drop(x!("UPDATE assets SET building=? WHERE building=?", new, old)?),
        ("ap", _) => drop(x!("UPDATE wifi SET ap=? WHERE ap=?", new, old)?),
        _ => bail!("can rename dept, building or ap"),
    }
    push("asset", &json!({"reload": true}));
    Ok(json!({"ok": true, "name": new}))
}

// ------------------------------------------------------------------ Wi-Fi signal tracker
type Track = HashMap<String, VecDeque<(f64, String, i64)>>;
static TRACK: LazyLock<Mutex<Track>> = LazyLock::new(Default::default);
fn band(r: i64) -> &'static str {
    match r {
        -55.. => "excellent",
        -67.. => "good",
        -75.. => "fair",
        _ => "weak",
    }
}
fn dist(r: i64) -> f64 {
    round(10f64.powf((-40 - r) as f64 / 30.0).clamp(0.5, 80.0), 1)
}
pub fn track(user: &str, mac: &str, ap: &str, rssi: &Value) -> R<()> {
    let Ok(rssi) = int(rssi) else { return Ok(()) };
    if !(-110..=-10).contains(&rssi) {
        return Ok(());
    }
    let mac = net::norm_mac(mac);
    let k = if mac.is_empty() { user.to_string() } else { mac };
    {
        let mut t = TRACK.lock().unwrap();
        let l = t.entry(k.clone()).or_default();
        l.push_back((now(), ap.into(), rssi));
        if l.len() > 60 {
            l.pop_front();
        }
    }
    x!("UPDATE wifi SET rssi=? WHERE online=1 AND ((mac!='' AND mac=?) OR user=?)", rssi, k, user).map(drop)
}
fn sig(s: &Value) -> Value {
    let Some(r) = s.g("rssi").as_i64() else { return json!({"rssi": null, "band": null, "dist": null, "hist": [], "roams": []}) };
    let h: Vec<_> = TRACK.lock().unwrap().get(if s.t("mac") { s.s("mac") } else { s.s("user") }).into_iter().flatten().cloned().collect();
    let mut roams: Vec<Value> = vec![];
    for (t, ap, _) in &h {
        if !ap.is_empty() && roams.last().is_none_or(|l| l.s("ap") != ap) {
            roams.push(json!({"ts": t, "ap": ap}));
        }
    }
    let hist: Vec<i64> = h.iter().map(|v| v.2).collect();
    json!({"rssi": r, "band": band(r), "dist": dist(r), "hist": hist[hist.len().saturating_sub(40)..], "roams": roams[roams.len().saturating_sub(6)..]})
}
pub fn track_state() -> R {
    if !net::get().g("perms2").t("track") {
        bail!("Signal tracking is switched off in Settings > Permissions.");
    }
    let mut items = vec![];
    for s in q!("SELECT * FROM wifi WHERE online=1 ORDER BY ap, user")? {
        let mut v = json!({"user": s.g("user"), "mac": s.g("mac"), "ip": s.g("ip"), "ap": s.g("ap"), "since": s.g("start")});
        v.merge(&sig(&s));
        items.push(v);
    }
    Ok(json!({"items": items, "me": net::netinfo().g("wifi")}))
}
fn track_demo() -> R<()> {
    if !(plus::get().t("demo") && core::sim()) {
        return Ok(());
    }
    for s in q!("SELECT * FROM wifi WHERE online=1 AND ap LIKE 'DEMO-%'")? {
        let mut ap = s.s("ap").to_string();
        let mut r = s.g("rssi").as_i64().unwrap_or_else(|| randint(-78, -46));
        if rnd() < 0.02 {
            let other: Vec<&str> = ["DEMO-AP-BRANCH", "DEMO-AP-LAB", "DEMO-AP-GUEST"].into_iter().filter(|a| *a != ap).collect();
            ap = choice(&other).to_string();
            x!("UPDATE wifi SET ap=? WHERE id=?", ap, s.g("id"))?;
            r = randint(-72, -55);
            add_log(net::wifi_asset()?.i("id"), "wifi", "info", &format!("{} moved to {ap}", s.s("user")))?;
            push("roam", &json!({"user": s.g("user"), "ap": ap, "ts": now()}));
        }
        track(s.s("user"), s.s("mac"), &ap, &json!((r + randint(-4, 4)).clamp(-90, -38)))?;
    }
    Ok(())
}
pub fn userinfo(user: &str) -> R {
    let u = q1!("SELECT * FROM netusers WHERE user=?", user)?.ok_or_else(|| Ex::value("user not found"))?;
    let ses = q!("SELECT * FROM wifi WHERE user=? ORDER BY id DESC LIMIT 12", user)?;
    let cur = ses.iter().find(|s| s.t("online"));
    let ips: HashSet<&str> = ses.iter().map(|s| s.s("ip")).filter(|i| !i.is_empty()).collect();
    let tot = q1!("SELECT COALESCE(SUM(rx),0) rx, COALESCE(SUM(tx),0) tx, COUNT(*) n, MIN(start) first FROM wifi WHERE user=?", user)?;
    let looks: Vec<Value> = net::dnslog().into_iter().rev().filter(|d| d.s("user") == user || ips.contains(d.s("ip"))).take(40).collect();
    Ok(json!({"user": u, "sessions": ses, "current": cur, "totals": tot, "allowed": net::access_ok(user, "", ""), "dev_allowed": cur.is_none_or(|c| net::access_ok("", c.s("mac"), c.s("ip"))), "lookups": looks, "signal": cur.map(sig)}))
}

// ------------------------------------------------------------------ heal the system
pub fn heal_plan() -> R<Vec<Value>> {
    let (mut steps, t) = (vec![], now());
    let mut blocked: HashSet<String> = q!("SELECT ip FROM blocklist")?.iter().map(|r| r.s("ip").into()).collect();
    for r in q!("SELECT id FROM incidents WHERE status='open' ORDER BY ts")? {
        let i = core::inc(r.i("id"))?;
        let a = find_asset(i.g("asset_id"))?.unwrap_or(json!({}));
        let tag = format!(" (incident #{}: {})", i.i("id"), i.s("title"));
        let ev = joined(&i, "evidence");
        if let Some(ip) = ips_in(&ev).into_iter().find(|p| *p != a.s("ip")) {
            if !blocked.contains(ip) && i.s("rule") != "webblock" {
                steps.push(json!({"kind": "block_ip", "iid": i.g("id"), "auto": true, "text": format!("Block attacker address {ip}{tag}")}));
                blocked.insert(ip.into());
            }
        }
        if T.arr("DANGER").contains(i.g("rule")) && truthy(&a) && a.s("status") != "quarantined" {
            let crit = matches!(a.s("criticality"), "high" | "critical") || matches!(a.s("source"), "host" | "wifi");
            let text = if crit { format!("Decide yourself: isolate {}? It is a {}-importance device, so AVT will not cut it off on its own", a.s("name"), a.s("criticality")) } else { format!("Isolate {}", a.s("name")) };
            steps.push(json!({"kind": "isolate", "iid": i.g("id"), "auto": !crit, "text": text + &tag}));
        }
    }
    let mut cnt = vec![];
    for d in net::dnslog() {
        if d.s("verdict") == "block" && d.t("user") && t - d.f("ts") < 3600.0 {
            plus::bump(&mut cnt, d.s("user"), 1.0);
        }
    }
    for (u, n) in cnt {
        if n >= 3.0 && net::access_ok(&u, "", "") {
            steps.push(json!({"kind": "deny_user", "user": u, "auto": false, "text": format!("Decide yourself: {u} tried blocked websites {n} times in the last hour. Block this user's internet on the Wi-Fi users page?")}));
        }
    }
    let um = qn!("SELECT COUNT(*) c FROM assets WHERE managed=0")?;
    if um > 0 {
        steps.push(json!({"kind": "review", "auto": false, "text": format!("Review {um} unknown device(s) on the Devices page: adopt the ones you know, isolate the rest")}));
    }
    let ch = qn!("SELECT COUNT(*) c FROM fim_events WHERE ts>?", t - 86400.0)?;
    if ch > 0 {
        steps.push(json!({"kind": "files", "auto": false, "text": format!("{ch} file change(s) in watched folders in the last day. Open Forensics, read the diff, and restore from a clean copy if nobody on your team made them")}));
    }
    let err = net::DNS.lock().unwrap().err.clone();
    if net::get().g("dns").t("on") && !err.is_empty() {
        steps.push(json!({"kind": "dns", "auto": true, "text": format!("Restart the website filter (it reported: {})", cut(&err, 90))}));
    }
    let n = plus::worker_errors();
    if n > 0 {
        steps.push(json!({"kind": "errors", "auto": true, "text": format!("Clear {n} background error(s) that already recovered")}));
    }
    let integ = q1!("PRAGMA integrity_check")?.map_or(String::new(), |r| r.s("integrity_check").to_string());
    steps.push(json!({"kind": "db", "auto": true, "text": format!("Check AVT's database and trim old records{}", if integ == "ok" { String::new() } else { format!(" (problem found: {})", cut(&integ, 60)) })}));
    Ok(steps)
}
/// Restart the website filter, clear old errors, or trim the database
pub fn service_fix(what: &str) -> R<()> {
    match what {
        "dns" => net::dns_restart(),
        "errors" => plus::clear_worker_errors(),
        _ => {
            x!("DELETE FROM audit WHERE id < (SELECT MAX(id) FROM audit) - 5000")?;
            x!("DELETE FROM fim_events WHERE id < (SELECT MAX(id) FROM fim_events) - 2000")?;
            x!("PRAGMA optimize")?;
        }
    }
    Ok(())
}
/// The original S.heal_run; twin::heal_run checks the emergency stop first.
pub fn heal_run0() -> R {
    if !net::get().g("perms2").t("heal") {
        bail!("One-click healing is switched off in Settings > Permissions.");
    }
    let (mut done, mut failed) = (vec![], vec![]);
    for s in heal_plan()?.iter().filter(|s| s.t("auto")) {
        let r = match s.s("kind") {
            k @ ("block_ip" | "isolate") => auth::action(s.i("iid"), k, "").and_then(|_| plus::note(s.i("iid"), &format!("Heal: {}", s.s("text")))),
            k => service_fix(k),
        };
        match r {
            Ok(_) => done.push(s.s("text").to_string()),
            Err(e) => failed.push(format!("{}: {}", s.s("text"), cut(&e.msg, 90))),
        }
    }
    let manual: Vec<Value> = heal_plan()?.iter().filter(|s| !s.t("auto")).map(|s| s.g("text").clone()).collect();
    add_log(plus::host_asset()?.i("id"), "heal", "ok", &format!("Heal run: {} fix(es) applied, {} failed, {} need a person", done.len(), failed.len(), manual.len()))?;
    audit(&format!("Heal run: {} fixes", done.len()))?;
    Ok(json!({"done": done, "failed": failed, "manual": manual, "open": core::stats()?.g("open")}))
}

// ------------------------------------------------------------------ drills
static DRILLS: Mutex<VecDeque<Value>> = Mutex::new(VecDeque::new());

fn intruder(f: f64) -> R<()> {
    let (u, mac, ip) = ("guest-9912", "02:de:00:00:99:12", "10.40.0.212");
    x!("INSERT OR IGNORE INTO netusers(user,dept,note) VALUES(?,?,?)", u, "Guests", "drill user")?;
    x!("INSERT OR REPLACE INTO policy(kind,key,allowed,ts) VALUES('user',?,0,?)", u, now())?;
    net::wifi_event("start", u, mac, ip, "DEMO-AP-BRANCH", None, None)?;
    let s = net::get();
    let sites: Vec<&Value> = s.arr("sites").iter().filter(|s| s.t("on")).take(3).collect();
    for s in sites.iter().chain(&sites) {
        sleep(f);
        dns_decide(ip, &format!("www.{}", s.s("domain")))?;
    }
    sleep(f);
    net::wifi_event("stop", u, mac, "", "", None, None).map(drop)
}
pub fn drill(key: &str, aid: &Value, speed: &str) -> R {
    let sc = core::scenario(key).map_err(|_| Ex::value("unknown drill"))?.clone();
    let f = match speed {
        "slow" => 2.2,
        "fast" => 0.3,
        _ => 1.0,
    };
    let mut a = None;
    match key {
        "intruder" => {
            a = Some(net::wifi_asset()?);
            std::thread::spawn(move || intruder(f));
        }
        "rogue" => drop(std::thread::spawn(|| core::run_scenario("rogue", &Value::Null))),
        _ => {
            if truthy(aid) {
                a = find_asset(aid)?;
            }
            if a.is_none() {
                let mut pool: Vec<Value> = q!("SELECT * FROM assets WHERE managed=1 AND status='online' AND source NOT IN ('wifi','host')")?.into_iter().filter(|v| sc[1].as_array().unwrap().contains(v.g("type"))).collect();
                if pool.is_empty() {
                    pool = q!("SELECT * FROM assets WHERE managed=1 AND source NOT IN ('wifi','host')")?;
                }
                if pool.is_empty() {
                    bail!("add or adopt a device first, or load sample data in Settings");
                }
                a = Some(choice(&pool).clone());
            }
            let (id, sc) = (a.as_ref().unwrap().g("id").clone(), sc.clone());
            std::thread::spawn(move || core::run_steps(&sc, f, &id));
        }
    }
    let mut l = DRILLS.lock().unwrap();
    l.push_front(json!({"id": token_hex(3), "key": key, "name": sc[0], "asset_id": a.as_ref().map(|a| a.g("id")), "asset": a.as_ref().map_or(&json!("new unknown device"), |a| a.g("name")), "start": now(), "speed": speed}));
    l.truncate(12);
    Ok(json!({"ok": true, "name": sc[0], "target": a.as_ref().map(|a| a.g("name"))}))
}
pub fn drills() -> R {
    let mut out = vec![];
    for d in DRILLS.lock().unwrap().clone() {
        let st = d.f("start");
        let inc = if d.t("asset_id") { q!("SELECT ts, updated, status FROM incidents WHERE asset_id=? AND ts>=?", d.g("asset_id"), st - 0.5)? } else { q!("SELECT ts, updated, status FROM incidents WHERE rule='rogue' AND ts>=?", st - 0.5)? };
        let det = inc.iter().map(|i| i.f("ts")).reduce(f64::min).map(|t| round(t - st, 1));
        let con = if inc.iter().all(|i| i.s("status") != "open") { inc.iter().map(|i| i.f("updated")).reduce(f64::max).map(|t| round(t - st, 1)) } else { None };
        let mut v = d.clone();
        v.merge(&json!({"alerts": inc.len(), "detect": det, "contain": con}));
        out.push(v);
    }
    Ok(json!({"items": out}))
}

// ------------------------------------------------------------------ logs by date
pub fn logsearch(date: &str, text: &str, limit: i64) -> R {
    let bad = || Ex::value("date must look like 2026-11-14");
    let m = rx!(r"\A(\d{4})-(\d{1,2})-(\d{1,2})\z").captures(date).ok_or_else(bad)?;
    let n = |i: usize| m[i].parse::<i32>().unwrap();
    let t0 = day_start(chrono::NaiveDate::from_ymd_opt(n(1), n(2) as u32, n(3) as u32).ok_or_else(bad)?);
    let text = cut(text.trim(), 80);
    let like = format!("%{text}%");
    let w = "FROM logs l LEFT JOIN assets a ON a.id=l.asset_id WHERE l.ts>=? AND l.ts<? AND (?='' OR l.msg LIKE ? OR a.name LIKE ? OR l.src LIKE ?)";
    let rows = q!(&format!("SELECT l.id,l.ts,l.sev,l.src,l.msg,COALESCE(a.name,'?') AS asset {w} ORDER BY l.id DESC LIMIT ?"), t0, t0 + 86400.0, text, like, like, like, limit.clamp(1, 2000))?;
    let total = qn!(&format!("SELECT COUNT(*) c {w}"), t0, t0 + 86400.0, text, like, like, like)?;
    Ok(json!({"rows": rows, "total": total, "first": q1!("SELECT MIN(ts) m FROM logs")?.map(|r| r.g("m").clone())}))
}

// ------------------------------------------------------------------ forensic report v2
pub fn report_html(iid: i64) -> R<String> {
    let c = plus::case(iid)?;
    let (i, a, s) = (c.g("incident"), c.g("asset"), plus::get());
    let chain = c.arr("chain");
    let t0 = chain[0].f("ts");
    let e = |v: &Value| esc(&pystr(v));
    let ev = chain.iter().map(|k| joined(k, "evidence")).collect::<Vec<_>>().join(" ");
    let low = ev.to_lowercase();
    let ips: Vec<&str> = c.arr("sources").iter().map(|s| s.s("ip")).collect();
    let set = |v: BTreeSet<&str>| {
        let v = v.into_iter().collect::<Vec<_>>().join(", ");
        if v.is_empty() { "none".to_string() } else { esc(&v) }
    };
    let doms: BTreeSet<&str> = rx!(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|xyz|test|io|ru|cn|info|biz|top)\b").find_iter(&low).map(|m| m.as_str()).collect();
    let accts: BTreeSet<&str> = rx!(r"(?:user[= ]|for |by )([A-Za-z][\w.\-]{2,})").captures_iter(&ev).map(|m| m.get(1).unwrap().as_str()).filter(|v| !matches!(*v, "user" | "non")).collect();
    let files: BTreeSet<&str> = rx!(r"[\w./\\-]+\.(?:exe|docm|php|zip|dll|ps1|sh)\b").find_iter(&ev).map(|m| m.as_str()).collect();
    let wu = q1!("SELECT user, mac, ap FROM wifi WHERE ip=? AND ip!='' ORDER BY id DESC LIMIT 1", a.s("ip"))?;
    let looks: Vec<Value> = net::dnslog().into_iter().filter(|d| d.g("ip") == a.g("ip") && d.f("ts") >= t0 - 600.0).collect();
    let first_act = c.arr("actions").iter().map(|v| v.f("ts")).reduce(f64::min).filter(|t| *t != 0.0);
    let open_now = chain.iter().any(|k| k.s("status") == "open");
    let rank = |k: &&Value| core::T.arr("CRIT").iter().position(|v| v == k.g("sev")).unwrap_or(0);
    let worst = plus::first_max(chain, |x, y| rank(x) > rank(y)).unwrap().s("sev");
    let name = a.str_or("name", "the device");
    let mut todo: Vec<String> = vec![];
    for k in chain {
        for s in playbook(k.s("rule")).arr("now").iter().chain(playbook(k.s("rule")).arr("later")) {
            let s = core::fill(s.as_str().unwrap(), &name);
            if !todo.contains(&s) {
                todo.push(s);
            }
        }
    }
    let dur = |s: Option<f64>| s.map_or("not yet".into(), |s| if s < 120.0 { format!("{s:.0} s") } else { format!("{:.1} min", s / 60.0) });
    let li = |v: Vec<String>| if v.is_empty() { "<li>None recorded</li>".to_string() } else { v.iter().map(|s| format!("<li>{s}</li>")).collect() };
    let col = match worst {
        "critical" => "#c0392b",
        "high" => "#d35400",
        "medium" => "#b7950b",
        _ => "#1e8449",
    };
    let ts = |v: &Value| stamp(v.f("ts"));
    let logo = if s.t("logo") { format!("<img alt=\"\" src=\"{}\">", e(s.g("logo"))) } else { String::new() };
    let wifi = wu.map_or(String::new(), |w| format!(" Wi-Fi user on that address: <b>{}</b> via {}.", e(w.g("user")), e(w.g("ap"))));
    let story: String = chain.iter().map(|k| {
        let first = core::sanitize(&k.arr("evidence").first().map(pystr).unwrap_or_default()).0;
        format!("<div><b>{}</b> &middot; {} &middot; <code>{}</code><br>{} <span class=m>({}, now {})</span><br><code>{}</code></div>", ts(k), e(k.g("tactic")), e(k.g("mitre")), e(k.g("title")), e(k.g("sev")), e(k.g("status")), esc(cut(&first, 200)))
    }).collect();
    let sources = li(c.arr("sources").iter().map(|s| format!("<code>{}</code><br>{}", esc(&plus::intel_line(s)), e(s.g("verdict")))).collect());
    let logs = c.arr("logs").iter().map(|l| format!("{} [{}] {}", ts(l), pystr(l.g("src")), pystr(l.g("msg")))).collect::<Vec<_>>().join("\n");
    let changed: String = c.arr("files").iter().map(|f| format!("<p><b>{}</b> {} <span class=m>{}</span></p><pre>{}</pre>", e(f.g("kind")), e(f.g("path")), ts(f), esc(&or_s(f.g("diff"))))).collect();
    Ok(format!(r##"<!doctype html><html lang="en"><meta charset="utf-8"><title>Forensic report #{id}</title>
<style>body{{font:15px/1.55 "Segoe UI",system-ui,sans-serif;max-width:940px;margin:24px auto;padding:0 20px;color:#14202b;background:#fff}}header{{display:flex;gap:16px;align-items:center;border-bottom:3px solid #14202b;padding-bottom:12px}}header img{{height:54px}}h1{{margin:0;font-size:24px}}h2{{margin:30px 0 8px;font-size:18px;border-left:5px solid {col};padding-left:10px}}
.m{{color:#5a6b78}}.kp{{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:16px 0}}.kp div{{background:#f1f4f7;border-radius:8px;padding:10px}}.kp b{{display:block;font-size:20px}}table{{border-collapse:collapse;width:100%}}td,th{{padding:6px 10px 6px 0;text-align:left;vertical-align:top;border-bottom:1px solid #e3e8ec}}pre{{background:#f1f4f7;padding:10px;border-radius:8px;white-space:pre-wrap;font-size:12.5px;overflow:auto}}
.tl{{border-left:3px solid #c5d0d8;margin-left:8px;padding-left:16px}}.tl div{{position:relative;margin:0 0 12px}}.tl div:before{{content:"";position:absolute;left:-23px;top:6px;width:11px;height:11px;border-radius:50%;background:{col}}}.w{{background:#fff7e0;border-left:4px solid #d68910;padding:8px 12px}}.sv{{color:#fff;background:{col};padding:2px 10px;border-radius:12px;font-size:13px}}code{{font-size:12.5px}}li{{margin:3px 0}}@media print{{button{{display:none}}h2{{break-after:avoid}}}}</style>
<button data-print>Print or save as PDF</button><script src="/js/print.js"></script>
<header>{logo}<div><h1>Forensic report, incident #{id}</h1><div class="m">{org} &middot; produced by AVT on {gen}</div></div></header>
<div class="kp"><div>Highest severity<b><span class="sv">{sev}</span></b></div><div>Attack stages<b>{stages}</b></div><div>First response after<b>{first}</b></div><div>Status<b>{status}</b></div></div>
<h2>1. Summary for management</h2><p>{why}</p><p>Device: <b>{an}</b> ({at}), {ab} {ar}, department {ad}, address {ai}, owner {ao}.{wifi}</p>
<h2>2. How the attack unfolded</h2><div class="tl">{story}</div>
<h2>3. Who and where</h2><ul>{sources}</ul><p class="w">An address is a lead, not proof of identity. Traffic through a VPN, proxy or Tor cannot be traced back from the victim side; naming a person needs the provider's records and legal process.</p>
<h2>4. Indicators to search for elsewhere</h2><table><tr><th>Addresses</th><td>{ips}</td></tr><tr><th>Websites / domains</th><td>{doms}</td></tr><tr><th>Accounts</th><td>{accts}</td></tr><tr><th>Files</th><td>{files}</td></tr></table>
<h2>5. Evidence timeline</h2><pre>{logs}</pre><p class="m">SHA-256 fingerprint of this evidence: <code>{sha}</code>. Keep it with the report to show the evidence was not altered later.</p>
<h2>6. Website lookups from this device</h2><ul>{looks}</ul>
<h2>7. What was changed on disk</h2>{changed}
<h2>8. Response so far</h2><ul>{acts}</ul>
<h2>9. Checklist: what to do next</h2><ul>{todo}</ul>
<h2>10. Notes from the team</h2><ul>{notes}</ul>
<p class="m">This report is built only from logs AVT received. Missing logs do not prove nothing else happened. Structure follows the NIST SP 800-61 incident lifecycle; techniques use MITRE ATT&amp;CK names.</p></html>"##,
        id = i.i("id"), org = e(s.g("org")), gen = stamp(now()), sev = esc(worst), stages = chain.len(), first = dur(first_act.map(|t| t - t0)), status = if open_now { "still open" } else { "handled" }, why = e(i.g("why")),
        an = e(a.g("name")), at = e(a.g("type")), ab = e(a.g("building")), ar = e(a.g("room")), ad = e(a.g("dept")), ai = e(a.g("ip")), ao = e(a.g("owner")),
        ips = if ips.is_empty() { "none".into() } else { esc(&ips.join(", ")) }, doms = set(doms), accts = set(accts), files = set(files), logs = if logs.is_empty() { "No log lines recorded.".into() } else { esc(&logs) }, sha = c.s("evidence_sha256"),
        looks = li(looks[looks.len().saturating_sub(15)..].iter().map(|d| esc(&format!("{} {}: {}", ts(d), d.s("name"), d.s("verdict")))).collect()),
        changed = if changed.is_empty() { "<p>No file changes recorded for this device. File monitoring covers only the folders you chose to watch on the AVT computer.</p>".into() } else { changed },
        acts = li(c.arr("actions").iter().map(|v| esc(&format!("{} {} {} (incident #{})", ts(v), act_label(v.s("action")), pystr(v.g("detail")), v.i("incident")))).collect()),
        todo = li(todo.iter().map(|s| format!("&#9744; {}", esc(s))).collect()), notes = li(i.arr("notes").iter().map(|n| esc(&format!("{}: {}", ts(n), pystr(n.g("text"))))).collect())))
}

// ------------------------------------------------------------------ assistant: wake by name, report, your name
/// The security module's version of the assistant; callers use nextgen::assistant.
pub fn assistant(question: &str) -> R {
    let (s, n) = (plus::get(), net::get());
    let (me, name) = (n.g("me").s("name"), s.s("mascot_name"));
    let t = regex::RegexBuilder::new(&regex::escape(name)).case_insensitive(true).build().unwrap().replace_all(question, " ").into_owned();
    let rest = rx!(r"[\s,.!?]+").replace_all(&t, " ").trim().to_lowercase();
    let greet = rx!(r"\A((hello|hi|hey|ok|okay|namaste|wake up|good (morning|afternoon|evening)) ?)?((give me |tell me )?(a |the |your |my )?(status )?report)?\z");
    if greet.is_match(&rest) && (question.to_lowercase().contains(&name.to_lowercase()) || rest.contains("report")) {
        let (t, st) = (now(), core::stats()?);
        let mood = if st.t("critical") { "The network is under attack right now." } else if st.t("open") { "A few things need your attention." } else { "The network is calm." };
        let hi = if me.is_empty() { String::new() } else { format!(" {me}") };
        return Ok(json!({"engine": "built-in", "answer": format!("Hello{hi}! {name} here, reporting for {}. {mood}\n{}", s.s("org"), net::summary(t - 12.0 * 3600.0, t, "in the last 12 hours")?)}));
    }
    let mut r = net::assistant0(if t.trim().is_empty() { question } else { &t })?;
    if !me.is_empty() {
        if let Some(a) = r.s("answer").strip_prefix("Hello!").map(|a| format!("Hello {me}!{a}")) {
            r.put("answer", a);
        }
    }
    Ok(r)
}
/// Asks for permission before anything goes to a cloud model.
pub fn llm(system: &str, user: &str) -> R<String> {
    if matches!(net::provider().as_str(), "anthropic" | "openai") && !net::get().g("perms2").t("cloud_ai") {
        return Err(Ex::perm("cloud AI is not allowed yet. Tick 'Send short log excerpts to my cloud AI provider' in Settings > Permissions."));
    }
    net::llm0(system, user)
}

/// The admin console as the dashboard uses it.
pub fn command(line: &str) -> R<String> {
    let p: Vec<&str> = line.split_whitespace().collect();
    let c = p.first().map_or(String::new(), |c| c.to_lowercase());
    let arg = p.get(1..).unwrap_or(&[]).join(" ");
    let some = |v: Vec<String>, none: &str| if v.is_empty() { none.to_string() } else { v.join("\n") };
    let list = |v: &Value, k: &str, head: &str, mark: &str| -> Vec<String> {
        let l: Vec<String> = v.arr(k).iter().map(|s| format!("  {mark} {}", pystr(s))).collect();
        if l.is_empty() && k != "done" { vec![] } else { std::iter::once(head.to_string()).chain(l).collect() }
    };
    Ok(match c.as_str() {
        "help" => format!("{}\n{}", net::command0(line)?, T.s("HELP3")),
        "heal" if arg == "run" => {
            let r = crate::twin::heal_run()?;
            [list(&r, "done", "Fixed:", "+"), list(&r, "failed", "Failed:", "!"), list(&r, "manual", "Needs a person:", "?")].concat().join("\n")
        }
        "heal" => format!("{}\nType 'heal run' to carry out the automatic steps.", heal_plan()?.iter().map(|s| format!("{}{}", if s.t("auto") { "  auto   " } else { "  you    " }, s.s("text"))).collect::<Vec<_>>().join("\n")),
        "situation" => {
            let l: Vec<String> = situation()?.arr("items").iter().map(|i| format!("[{}] {} on {}\n  where: {} {}, department {}\n  do:    {}", i.s("sev"), i.s("title"), pystr(i.g("asset")), i.s("building"), i.s("room"), i.s("dept"), i.arr("steps").iter().map(pystr).collect::<Vec<_>>().join("\n         "))).collect();
            if l.is_empty() { "No open incidents.".into() } else { l.join("\n\n") }
        }
        "dept" if arg.is_empty() => net::healthmap()?.arr("depts").iter().map(|d| format!("{:24} {:>3}%  {} devices", cut(d.s("dept"), 24), d.i("score"), d.i("devices"))).collect::<Vec<_>>().join("\n"),
        "dept" => {
            let d = dept_info(&arg)?;
            format!("{}: health {}%, {} devices, {} Wi-Fi users, {} open incidents\n{}", d.s("name"), pystr(d.g("score")), d.arr("devices").len(), d.arr("users").len(), d.arr("incidents").len(),
                d.arr("devices").iter().map(|v| format!("  {:26} {:11} {}%  {}", cut(v.s("name"), 26), v.s("status"), v.i("score"), v.s("why"))).collect::<Vec<_>>().join("\n"))
        }
        "track" => some(track_state()?.arr("items").iter().map(|t| {
            let head = format!("{:18} {:14}", cut(t.s("user"), 18), cut(t.s("ap"), 14));
            if t.g("rssi").is_null() { format!("{head} no signal data") } else { format!("{head} {:>14}  {:9} ~{} m", format!("{} dBm", t.i("rssi")), t.s("band"), pystr(t.g("dist"))) }
        }).collect(), "No Wi-Fi users online."),
        "logs" if p.len() > 1 => {
            let r = logsearch(p[1], &p[2..].join(" "), 40)?;
            format!("{} line(s) on {}; newest first:\n{}", r.i("total"), p[1], r.arr("rows").iter().map(|l| format!("{} {:16} {}", &stamp(l.f("ts"))[11..], cut(l.s("asset"), 16), cut(l.s("msg"), 90))).collect::<Vec<_>>().join("\n"))
        }
        "drill" if p.len() > 1 => {
            let r = drill(p[1], &Value::Null, p.get(2).unwrap_or(&"normal"))?;
            format!("Drill '{}' launched{}", r.s("name"), if r.t("target") { format!(" against {}.", r.s("target")) } else { ".".into() })
        }
        "security" => security()?.arr("checks").iter().map(|k| format!("[{}] {}: {}", if k.t("ok") { "ok" } else { "!!" }, k.s("name"), k.s("detail"))).collect::<Vec<_>>().join("\n"),
        _ => match net::command0(line) {
            Err(e) if e.is_value() && e.msg.contains("unknown command") => format!("(Not a command, so I read it as a question.)\n{}", crate::nextgen::assistant(line)?.s("answer")),
            r => return r,
        },
    })
}

pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x"]) || s.len() < 3 {
        return Ok(None);
    }
    let arg = s.get(3).map(|a| unquote(a));
    let word = arg.clone().unwrap_or_default();
    ok(match (m, s[2]) {
        ("GET", "situation") => situation()?,
        ("GET", "dept") => dept_info(&word)?,
        ("GET", "track") => track_state()?,
        ("GET", "drills") => drills()?,
        ("GET", "userinfo") => userinfo(&word)?,
        ("GET", "security") => security()?,
        ("GET", "healplan") => json!({"steps": heal_plan()?, "allowed": net::get().g("perms2").g("heal")}),
        ("GET", "forensics") => return ok(Reply::bytes(report_html(int(&arg.map_or(Value::Null, Value::from))?)?, "text/html")),
        ("POST", "wifi") => {
            let out = net::wifi_event_from(d)?;
            let ev = d.str_or("event", "update").to_lowercase();
            if d.t("ap") && !matches!(ev.as_str(), "start" | "stop" | "online" | "offline" | "connect" | "disconnect") {
                x!("UPDATE wifi SET ap=? WHERE online=1 AND user=?", cut(&pystr(d.g("ap")), 60), pystr(d.g("user")))?;
            }
            if !d.g("rssi").is_null() {
                track(&pystr(d.g("user")), &or_s(d.g("mac")), &or_s(d.g("ap")), d.g("rssi"))?;
            }
            out
        }
        ("POST", "rename") => rename(d.s("kind"), &d.str_or("old", ""), &d.str_or("new", ""))?,
        ("POST", "heal") => crate::twin::heal_run()?,
        ("POST", "drill") => drill(&pystr(d.g("scenario")), d.g("asset_id"), &d.str_or("speed", "normal"))?,
        ("POST", "logsearch") => logsearch(&pystr(d.g("date")), &or_s(d.g("q")), if d.has("limit") { int(d.g("limit"))? } else { 800 })?,
        ("POST", "rotatekey") => {
            let k = token_urlsafe(18);
            core::set_ingest_key(&k)?;
            json!({"key": k})
        }
        _ => return Ok(None),
    })
}
pub fn start() {
    plus::guard("track-demo", track_demo, 2.0);
}
