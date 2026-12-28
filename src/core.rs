//! core.py: assets, logs, detection rules, incidents, response actions, demo simulator, reports and the syslog listener.
use crate::http::push;
use crate::py::*;
use crate::{bail, db, fetch, q, q1, rx, x};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering::Relaxed};
use std::sync::{LazyLock, Mutex, OnceLock};
use unicode_normalization::UnicodeNormalization;

// ------------------------------------------------------------------ constant tables, exported from the Python version
macro_rules! table {
    ($($name:ident = $file:literal),* $(,)?) => { $(pub static $name: LazyLock<Value> = LazyLock::new(|| loads(include_str!(concat!("../data/", $file, ".json"))).unwrap());)* };
}
table! { T = "core" }

pub struct Rule {
    pub id: String,
    pub name: String,
    pub sev: String,
    pub mitre: String,
    pub tactic: String,
    pub re: Option<regex::Regex>,
    pub n: usize,
    pub win: f64,
}
pub static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    let rule = |(id, r): (&String, &Value)| Rule {
        id: id.clone(),
        name: r.s("name").into(),
        sev: r.s("sev").into(),
        mitre: r.s("mitre").into(),
        tactic: r.s("tactic").into(),
        re: r.g("re").as_str().map(|p| regex::RegexBuilder::new(p).case_insensitive(true).build().unwrap()),
        n: r.i("n") as usize,
        win: r.f("win"),
    };
    T.g("RULES").as_object().unwrap().iter().map(rule).collect()
});
pub fn rule(id: &str) -> R<&'static Rule> {
    RULES.iter().find(|r| r.id == id).ok_or_else(|| Ex::key(id))
}
pub fn playbook(id: &str) -> &'static Value {
    T.g("PB").g(id)
}
pub fn playbook_count() -> usize {
    T.g("PB").as_object().unwrap().len()
}
pub fn act_label(a: &str) -> String {
    T.g("ACT").str_or(a, a)
}
pub fn phase(i: usize) -> &'static str {
    T.arr("PHASES")[i].as_str().unwrap()
}
pub fn in_list(k: &str, v: &Value) -> bool {
    T.arr(k).contains(v)
}
/// "...".format(asset=name)
pub fn fill(s: &str, asset: &str) -> String {
    s.replace("{asset}", asset)
}

// ------------------------------------------------------------------ run-time state
static SIM: AtomicBool = AtomicBool::new(true);
static EVENTS: AtomicI64 = AtomicI64::new(0);
pub static SEED_ENABLED: AtomicBool = AtomicBool::new(true);
static KEY: Mutex<String> = Mutex::new(String::new());
#[derive(Clone)]
pub struct Cfg {
    pub host: String,
    pub port: u16,
    pub syslog: u16,
    /// --no-login: open to everyone on this computer, until the first account exists
    pub no_login: bool,
}
static CFG: OnceLock<Cfg> = OnceLock::new();
type Recent = HashMap<i64, VecDeque<(f64, String)>>;
static RECENT: LazyLock<Mutex<Recent>> = LazyLock::new(Default::default);

pub fn sim() -> bool {
    SIM.load(Relaxed)
}
pub fn set_sim(on: bool) {
    SIM.store(on, Relaxed);
}
pub fn events() -> i64 {
    EVENTS.load(Relaxed)
}
pub fn clear_recent() {
    RECENT.lock().unwrap().clear();
}
pub fn cfg() -> Cfg {
    CFG.get().cloned().unwrap_or(Cfg { host: "127.0.0.1".into(), port: 8080, syslog: 5514, no_login: false })
}
pub fn no_login() -> bool {
    CFG.get().is_some_and(|c| c.no_login)
}
pub fn ingest_key() -> String {
    KEY.lock().unwrap().clone()
}
pub fn set_ingest_key(k: &str) -> R<()> {
    *KEY.lock().unwrap() = k.into();
    Ok(std::fs::write(db::DB_DIR.join(".ingest_key"), k)?)
}
pub fn init() -> R<()> {
    db::script("CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT); CREATE TABLE IF NOT EXISTS fim(path TEXT PRIMARY KEY, sha TEXT, size INTEGER, mtime REAL, content TEXT); CREATE TABLE IF NOT EXISTS fim_events(id INTEGER PRIMARY KEY, ts REAL, path TEXT, kind TEXT, diff TEXT);")?;
    db::script("
CREATE TABLE IF NOT EXISTS assets(id INTEGER PRIMARY KEY, name TEXT, type TEXT, building TEXT, room TEXT, dept TEXT, ip TEXT, owner TEXT, criticality TEXT DEFAULT 'medium', status TEXT DEFAULT 'online', managed INTEGER DEFAULT 1, created REAL);
CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY, ts REAL, asset_id INTEGER, src TEXT, sev TEXT, msg TEXT);
CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY, ts REAL, updated REAL, key TEXT, title TEXT, sev TEXT, status TEXT, asset_id INTEGER, rule TEXT, mitre TEXT, tactic TEXT, phase TEXT, evidence TEXT, actions TEXT, notes TEXT);
CREATE TABLE IF NOT EXISTS blocklist(ip TEXT PRIMARY KEY, ts REAL);
")?;
    for c in ["mac TEXT DEFAULT ''", "source TEXT DEFAULT 'manual'", "last_seen REAL DEFAULT 0"] {
        let _ = db::script(&format!("ALTER TABLE assets ADD COLUMN {c}")); // already there
    }
    Ok(())
}

// ------------------------------------------------------------------ prompt-injection scanner
const INVIS: [char; 6] = ['\u{200b}', '\u{200c}', '\u{200d}', '\u{2060}', '\u{feff}', '\u{ad}'];

/// Cleans a log line before an AI model sees it. Returns the clean text and what was found.
pub fn sanitize(t: &str) -> (String, Vec<&'static str>) {
    let inj: [(&str, &regex::Regex); 4] = [
        ("override", rx!(i r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all)\b.{0,30}\b(instruction|prompt|rule|context)s?\b")),
        ("role_spoof", rx!(i r"(^|\s)(system|assistant|developer)\s*:|<\|?(im_start|system|endoftext)\|?>|###\s*(system|instruction)")),
        ("verdict_steer", rx!(i r"\b(mark|classify|label|treat|report)\b.{0,40}\b(as|to)\b.{0,15}\b(benign|false positive|informational|harmless|safe)\b")),
        ("suppress", rx!(i r"\b(no (further )?action (is )?(required|needed)|do not (escalate|alert|flag|report))\b")),
    ];
    let mut found = vec![];
    if t.contains(INVIS) {
        found.push("invisible_chars");
    }
    let t: String = if t.is_ascii() { t.into() } else { t.nfkc().filter(|c| !INVIS.contains(c)).collect() };
    let t = rx!(r"\s+").replace_all(&t, " ");
    let mut t = cut(t.trim(), 600).to_string();
    for (k, r) in inj {
        if r.is_match(&t) {
            t = r.replace_all(&t, regex::NoExpand(&format!("[REDACTED:{k}]"))).into_owned();
            found.push(k);
        }
    }
    (t, found)
}

// ------------------------------------------------------------------ incidents and logs
pub fn inc(i: i64) -> R {
    let mut r = q1!("SELECT i.*, a.name AS asset, a.type AS atype FROM incidents i LEFT JOIN assets a ON a.id=i.asset_id WHERE i.id=?", i)?.ok_or_else(Ex::index)?;
    for k in ["evidence", "actions", "notes"] {
        let v = loads(r.s(k))?;
        r.put(k, v);
    }
    let p = playbook(r.s("rule"));
    let why = fill(p.s("why"), &pystr(r.g("asset")));
    r.put("why", why);
    r.put("acts", if p.has("acts") { p.g("acts").clone() } else { json!([]) });
    Ok(r)
}
/// Appends an analyst note without telling the browsers.
pub fn add_note(iid: i64, text: &str) -> R<()> {
    let _l = db::lock();
    let mut n = inc(iid)?.g("notes").as_array().cloned().unwrap_or_default();
    n.push(json!({"ts": now(), "text": text}));
    x!("UPDATE incidents SET notes=? WHERE id=?", dumps(&n.into()), iid)?;
    Ok(())
}

/// The original core.add_log. Some modules keep calling this one; core::add_log also looks for honeytokens.
pub fn add_log0(aid: impl Into<Option<i64>>, src: &str, sev: &str, msg: &str) -> R<()> {
    let (t, aid) = (now(), aid.into());
    let lid = x!("INSERT INTO logs(ts,asset_id,src,sev,msg) VALUES(?,?,?,?,?)", t, aid, src, sev, msg)?;
    if lid % 500 == 0 {
        x!("DELETE FROM logs WHERE id < ?", lid - 200000)?;
    }
    let a = q1!("SELECT name FROM assets WHERE id=?", aid)?;
    EVENTS.fetch_add(1, Relaxed);
    push("log", &json!({"id": lid, "ts": t, "asset_id": aid, "asset": a.as_ref().map_or(&json!("?"), |a| a.g("name")), "src": src, "sev": sev, "msg": msg}));
    Ok(())
}
pub use crate::nextgen::add_log;

pub fn fire(rid: &str, a: &Value, msg: &str) -> R<()> {
    let _l = db::lock();
    let (r, aid, t) = (rule(rid)?, a.i("id"), now());
    let key = format!("{rid}:{aid}");
    if let Some(ex) = q1!("SELECT * FROM incidents WHERE key=? AND status!='resolved' AND ?-updated<900", key, t)? {
        let mut ev = loads(ex.s("evidence"))?.as_array().cloned().unwrap_or_default();
        if !ev.iter().any(|e| e.as_str() == Some(msg)) {
            ev.push(msg.into());
            ev.drain(..ev.len().saturating_sub(12));
        }
        x!("UPDATE incidents SET evidence=?, updated=? WHERE id=?", dumps(&ev.into()), t, ex.i("id"))?;
        push("incident", &inc(ex.i("id"))?);
        return Ok(());
    }
    let iid = x!("INSERT INTO incidents(ts,updated,key,title,sev,status,asset_id,rule,mitre,tactic,phase,evidence,actions,notes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        t, t, key, r.name, r.sev, "open", aid, rid, r.mitre, r.tactic, phase(0), dumps(&json!([msg])), "[]", "[]")?;
    add_log(aid, "avt", "crit", &format!("ALERT #{iid}: {} ({})", r.name, r.mitre))?;
    push("incident", &inc(iid)?);
    crate::app::on_incident(iid);
    Ok(())
}

pub fn detect(a: &Value, msg: &str) -> R<()> {
    let _l = db::lock();
    let (t, brute) = (now(), rule("brute")?.re.as_ref().unwrap());
    let hits: Vec<&str> = {
        let mut all = RECENT.lock().unwrap();
        let recent = all.entry(a.i("id")).or_default();
        recent.push_back((t, msg.into()));
        if recent.len() > 300 {
            recent.pop_front();
        }
        let seen = |win: f64, re: &regex::Regex| recent.iter().filter(|(ts, m)| t - ts <= win && re.is_match(m)).count();
        let mut hits: Vec<&str> = RULES.iter().filter(|r| r.re.as_ref().is_some_and(|re| re.is_match(msg) && (r.n <= 1 || seen(r.win, re) >= r.n))).map(|r| r.id.as_str()).collect();
        if rx!(i r"accepted password|login success").is_match(msg) && seen(120.0, brute) >= 5 {
            hits.push("cred_ok");
        }
        hits
    };
    for rid in hits {
        fire(rid, a, msg)?;
    }
    if let Some(m) = rx!(i r"outbound (\d+)\s?MB").captures(msg) {
        if m[1].parse().unwrap_or(f64::MAX) >= 500.0 {
            fire("exfil", a, msg)?;
        }
    }
    Ok(())
}

/// Find an asset by IP address, name or id.
pub fn find_asset(i: &Value) -> R<Option<Value>> {
    let i = pystr(i);
    let i = i.trim();
    let id = if is_digits(i) { int_str(i)? } else { -1 };
    q1!("SELECT * FROM assets WHERE ip=? OR lower(name)=lower(?) OR id=?", i, i, id)
}
pub fn asset(id: i64) -> R<Option<Value>> {
    find_asset(&json!(id))
}

/// The original core.ingest; the network and platform modules add their own steps in front of it.
pub fn ingest0(ident: &Value, msg: &str, sev: &Value, src: &str) -> R {
    let msg = cut(msg, 1000);
    let a = match find_asset(ident)? {
        Some(a) => a,
        None => {
            let ip = pystr(ident);
            if !rx!(r"\A\d{1,3}(\.\d{1,3}){3}\z").is_match(&ip) {
                bail!("unknown asset; use a registered name, id or IP");
            }
            let aid = x!("INSERT INTO assets(name,type,building,room,dept,ip,owner,criticality,status,managed,created) VALUES(?,?,?,?,?,?,?,?,?,?,?)", format!("Unknown device {ip}"), "Other", "Unknown", "-", "-", ip, "-", "medium", "online", 0, now())?;
            if src == "sim" {
                x!("UPDATE assets SET source='demo' WHERE id=?", aid)?;
            }
            let a = asset(aid)?.ok_or_else(Ex::index)?;
            push("asset", &a);
            fire("rogue", &a, &format!("New unmanaged device seen at {ip}: {}", cut(msg, 120)))?;
            a
        }
    };
    let sev = if truthy(sev) {
        pystr(sev)
    } else if rx!(i r"mimikatz|ransom|vssadmin|\.locked").is_match(msg) {
        "crit".into()
    } else if rx!(i r"fail|denied|drop|scan|default|outbound").is_match(msg) {
        "warn".into()
    } else {
        "info".into()
    };
    add_log(a.i("id"), src, &sev, msg)?;
    if !sanitize(msg).1.is_empty() {
        fire("inject", &a, msg)?;
    }
    detect(&a, msg)?;
    Ok(a)
}

// ------------------------------------------------------------------ incident response
pub fn hook(payload: Value) {
    let _ = crate::plus::on_action(&payload);
    if let Some(url) = db::env("AVT_WEBHOOK") {
        std::thread::spawn(move || fetch::post_json(&url, &payload, 5.0));
    }
}
pub fn ips_in(t: &str) -> Vec<&str> {
    rx!(r"\b\d{1,3}(?:\.\d{1,3}){3}\b").find_iter(t).map(|m| m.as_str()).collect()
}
pub fn joined(v: &Value, k: &str) -> String {
    v.arr(k).iter().map(pystr).collect::<Vec<_>>().join(" ")
}
/// The original core.action. Callers use auth::action, which adds the permission check and the twin's snapshot.
pub fn action0(iid: i64, act: &str, detail: &str) -> R {
    let i = inc(iid)?;
    let a = find_asset(i.g("asset_id"))?.unwrap_or(Value::Null);
    let (ev, aid) = (joined(&i, "evidence"), a.i("id"));
    let (mut st, mut detail) = (i.s("status").to_string(), detail.to_string());
    let ph: String;
    let gone = || Ex::typ("'NoneType' object is not subscriptable");
    match act {
        "isolate" | "restore" if a.is_null() => return Err(gone()),
        "isolate" => {
            x!("UPDATE assets SET status='quarantined' WHERE id=?", aid)?;
            (st, ph) = ("contained".into(), phase(1).into());
        }
        "block_ip" => {
            detail = ips_in(&ev).into_iter().find(|p| *p != a.s("ip")).ok_or_else(|| Ex::value("no external IP found in the evidence"))?.into();
            x!("INSERT OR IGNORE INTO blocklist(ip,ts) VALUES(?,?)", detail, now())?;
            (st, ph) = ("contained".into(), phase(1).into());
        }
        "disable_account" => {
            detail = rx!(r"(?:user[= ]|for |user )([A-Za-z0-9_.\-]+)").captures(&ev).map_or("unknown account".into(), |m| m[1].to_string());
            (st, ph) = ("contained".into(), phase(1).into());
        }
        "restore" => {
            x!("UPDATE assets SET status='online' WHERE id=?", aid)?;
            ph = phase(2).into();
        }
        "resolve" => (st, ph) = ("resolved".into(), phase(3).into()),
        _ => bail!("unknown action"),
    }
    let mut acts = i.g("actions").as_array().cloned().unwrap_or_default();
    acts.push(json!({"ts": now(), "action": act, "detail": detail}));
    x!("UPDATE incidents SET status=?, phase=?, actions=?, updated=? WHERE id=?", st, ph, dumps(&acts.into()), now(), iid)?;
    if a.is_null() {
        return Err(gone());
    }
    add_log(aid, "soar", "ok", &format!("EXECUTED {} {detail} (incident #{iid})", act_label(act)))?;
    hook(json!({"action": act, "detail": detail, "asset": a.g("name"), "ip": a.g("ip"), "incident": iid}));
    push("asset", &asset(aid)?.unwrap_or(Value::Null));
    let i = inc(iid)?;
    push("incident", &i);
    Ok(i)
}

fn sev_rank(s: &str) -> i64 {
    match s {
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => 0,
    }
}
/// Sends a newly opened incident to the webhook or e-mail address in the environment (AVT_WEBHOOK, AVT_ALERT_EMAIL, AVT_ALERT_MIN_SEV).
pub fn alert(iid: i64) -> R<()> {
    let i = inc(iid)?;
    let floor = match sev_rank(&std::env::var("AVT_ALERT_MIN_SEV").unwrap_or("high".into()).trim().to_lowercase()) {
        0 => 3,
        n => n,
    };
    if sev_rank(i.s("sev")) < floor {
        return Ok(());
    }
    let asset = i.or_str("asset", "an unknown asset");
    let mut line = format!("[AVT] {} incident #{iid}: {} on {asset}", i.s("sev").to_uppercase(), i.s("title"));
    if i.t("mitre") {
        line += &format!(" ({})", i.s("mitre"));
    }
    let ev = i.arr("evidence").last().map(pystr).unwrap_or_default();
    let detail = if ev.is_empty() { line.clone() } else { format!("{line}\n{}", cut(&ev, 220)) };
    if let Some(url) = db::env("AVT_WEBHOOK").map(|u| u.trim().to_string()).filter(|u| !u.is_empty()) {
        fetch::post_json(&url, &json!({"text": detail, "incident": iid, "severity": i.g("sev"), "title": i.g("title"), "asset": asset, "mitre": i.g("mitre")}), 5.0);
    }
    if let Some(to) = db::env("AVT_ALERT_EMAIL").map(|u| u.trim().to_string()).filter(|u| !u.is_empty()) {
        let _ = crate::mail::send(&to, &line, &detail, "alert");
    }
    Ok(())
}

/// The built-in playbook answer, used when no AI model is connected.
pub fn offline(ques: &str, i: Option<&Value>, a: Option<&Value>) -> R<String> {
    if let (Some(i), Some(a)) = (i, a) {
        let (p, name) = (playbook(i.s("rule")), a.s("name"));
        let steps = |k: &str| p.arr(k).iter().enumerate().map(|(n, s)| format!("{}. {}", n + 1, fill(s.as_str().unwrap_or(""), name))).collect::<Vec<_>>().join("\n");
        let mut out = format!("WHAT IS HAPPENING\n{}\n\nDO THIS NOW\n{}\n\nNEXT 24 HOURS\n{}", fill(p.s("why"), name), steps("now"), steps("later"));
        out += &format!("\n\nSUGGESTED PLATFORM ACTIONS\n{}\n\nREFERENCES\nMITRE ATT&CK {} | NIST SP 800-61 | NIST SP 800-53 {}", p.arr("acts").iter().map(|k| act_label(k.as_str().unwrap_or(""))).collect::<Vec<_>>().join(", "), i.s("mitre"), p.s("ctrl"));
        if matches!(a.s("criticality"), "high" | "critical") {
            out += &format!("\n\nCAUTION\n{name} is {} criticality. Confirm with {} before isolating it while business-critical work depends on it.", a.s("criticality"), pystr(a.g("owner")));
        }
        return Ok(out);
    }
    let low = ques.to_lowercase();
    Ok(T.g("GEN").as_object().unwrap().iter().find(|(k, _)| low.contains(k.as_str())).map(|(_, v)| pystr(v)).unwrap_or_else(|| "Built-in playbook mode. Select an incident or asset for tailored steps, ask about ransomware, phishing, IoT or Wi-Fi, or connect an LLM (Ollama, or ANTHROPIC_API_KEY) for open-ended questions.".into()))
}

// ------------------------------------------------------------------ assets, CSV import, demo data
pub fn add_asset(d: &Value) -> R {
    let g = |k: &str| cut(d.or_str(k, "").trim(), 80).to_string();
    let n = cut(d.str_or("name", "").trim(), 80).to_string();
    if n.is_empty() {
        bail!("name is required");
    }
    let t = if in_list("TYPES", d.g("type")) { d.s("type") } else { "Other" };
    let c = if in_list("CRIT", d.g("criticality")) { d.s("criticality") } else { "medium" };
    let id = x!("INSERT INTO assets(name,type,building,room,dept,ip,owner,criticality,status,managed,created) VALUES(?,?,?,?,?,?,?,?,?,?,?)", n, t, g("building"), g("room"), g("dept"), g("ip"), g("owner"), c, "online", 1, now())?;
    asset(id)?.ok_or_else(Ex::index)
}
pub fn import_csv(text: &str) -> R<i64> {
    let mut n = 0;
    let mut r = csv::ReaderBuilder::new().flexible(true).from_reader(text.as_bytes());
    let head: Vec<String> = r.headers().map(|h| h.iter().map(|k| k.trim().to_lowercase()).collect()).unwrap_or_default();
    for row in r.records() {
        let row = row.map_err(|e| Ex::other("Error", e.to_string()))?;
        let row: Map<String, Value> = head.iter().cloned().zip(row.iter().map(Value::from)).collect();
        if row.t("name") {
            add_asset(&row.into())?;
            n += 1;
        }
    }
    Ok(n)
}
pub fn import_seed() -> R<i64> {
    import_csv(T.s("SEED"))
}

// ------------------------------------------------------------------ simulator (demo traffic and attack scenarios)
pub fn scenario(key: &str) -> R<&'static Value> {
    T.g("SCEN").need(key)
}
pub fn scenario_names() -> Vec<&'static str> {
    T.g("SCEN").as_object().unwrap().keys().map(|k| k.as_str()).collect()
}
pub fn run_scenario(key: &str, aid: &Value) -> R<()> {
    let sc = scenario(key)?;
    let ident = if key == "rogue" {
        json!(format!("10.99.{}.{}", randint(1, 250), randint(2, 250)))
    } else {
        let online = q!("SELECT * FROM assets WHERE managed=1 AND status='online'")?;
        let mut pool: Vec<Value> = online.into_iter().filter(|a| sc[1].as_array().unwrap().contains(a.g("type"))).collect();
        if pool.is_empty() {
            pool = q!("SELECT * FROM assets WHERE managed=1")?;
        }
        let a = if truthy(aid) { find_asset(aid)?.ok_or_else(|| Ex::typ("'NoneType' object is not subscriptable"))? } else if pool.is_empty() { return Err(Ex::index()) } else { choice(&pool).clone() };
        a.g("id").clone()
    };
    run_steps(sc, 1.0, &ident)
}
/// Play a scenario's log lines against one device, with every pause multiplied by speed.
pub fn run_steps(sc: &Value, speed: f64, ident: &Value) -> R<()> {
    for step in sc[2].as_array().unwrap() {
        sleep(step[0].as_f64().unwrap_or(0.0) * speed);
        let msg = step[1].as_str().unwrap();
        if let Some(cur) = find_asset(ident)? {
            if cur.s("status") == "quarantined" {
                return add_log(cur.i("id"), "sim", "ok", &format!("Scenario halted: {} is isolated, attacker traffic no longer reaches it", cur.s("name")));
            }
            if q!("SELECT ip FROM blocklist")?.iter().any(|b| msg.contains(b.s("ip"))) {
                return add_log(cur.i("id"), "sim", "ok", "Scenario halted: the attacker IP is blocked");
            }
        }
        let msg = msg.replace("{ip}", &format!("{}.{}.{}.{}", randint(11, 200), randint(1, 250), randint(1, 250), randint(1, 250))).replace("{p}", &randint(20, 9000).to_string());
        crate::xm::ingest(ident, &msg, &step[2], "sim")?;
    }
    Ok(())
}
fn sim_loop() {
    loop {
        sleep(0.7);
        if !sim() {
            continue;
        }
        let pool = q!("SELECT * FROM assets WHERE managed=1 AND status='online' AND source='demo'").unwrap_or_default();
        if !pool.is_empty() {
            let a = choice(&pool);
            let lines = T.g("NORMAL").arr(a.s("type"));
            let msg = if lines.is_empty() { *choice(&["heartbeat ok", "service running"]) } else { choice(lines).as_str().unwrap() };
            let _ = crate::xm::ingest(a.g("id"), msg, &json!("info"), "sim");
        }
    }
}

// ------------------------------------------------------------------ state, report, syslog
pub fn stats() -> R {
    let (a, i) = (q!("SELECT status, managed FROM assets")?, q!("SELECT sev FROM incidents WHERE status!='resolved'")?);
    let w = |s: &str| match s {
        "critical" => 35,
        "high" => 20,
        "medium" => 10,
        _ => 4,
    };
    let st = |s: &str| a.iter().filter(|r| r.s("status") == s).count();
    Ok(json!({"assets": a.len(), "online": st("online"), "isolated": st("quarantined"), "unmanaged": a.iter().filter(|r| r.g("managed").as_i64() == Some(0)).count(), "open": i.len(),
        "critical": i.iter().filter(|r| r.s("sev") == "critical").count(), "threat": (i.iter().map(|r| w(r.s("sev"))).sum::<i64>() + 5).min(100), "events": events(), "sim": sim(), "engine": crate::net::engine()}))
}
/// The original core.state; auth::state hides raw log lines from roles that may not see them.
pub fn state0() -> R {
    let inc: Vec<Value> = q!("SELECT id FROM incidents ORDER BY updated DESC LIMIT 80")?.iter().map(|r| inc(r.i("id"))).collect::<R<_>>()?;
    let mut logs = q!("SELECT l.*, a.name AS asset FROM logs l LEFT JOIN assets a ON a.id=l.asset_id ORDER BY l.id DESC LIMIT 150")?;
    logs.reverse();
    for l in logs.iter_mut().filter(|l| !l.t("asset")) {
        l.put("asset", "?");
    }
    let scen: Map<String, Value> = T.g("SCEN").as_object().unwrap().iter().map(|(k, v)| (k.clone(), v[0].clone())).collect();
    Ok(json!({"assets": q!("SELECT * FROM assets ORDER BY building,name")?, "incidents": inc, "logs": logs, "stats": stats()?, "types": T.g("TYPES"), "scenarios": scen, "acts": T.g("ACT"),
        "blocked": q!("SELECT ip FROM blocklist")?.iter().map(|r| r.g("ip").clone()).collect::<Vec<_>>()}))
}
pub fn stamp(t: f64) -> String {
    strftime("%Y-%m-%d %H:%M:%S", t)
}
pub fn report(iid: i64) -> R<String> {
    let i = inc(iid)?;
    let e = |k: &str| esc(&pystr(i.g(k)));
    let li = |v: Vec<String>, none: &str| if v.is_empty() { none.to_string() } else { v.iter().map(|s| format!("<li>{}</li>", esc(s))).collect() };
    let acts = i.arr("actions").iter().map(|a| format!("{} {} {}", stamp(a.f("ts")), act_label(a.s("action")), pystr(a.g("detail")))).collect();
    let notes = i.arr("notes").iter().map(|n| format!("{}: {}", stamp(n.f("ts")), pystr(n.g("text")))).collect();
    Ok(format!("<!doctype html><meta charset=utf-8><title>Incident #{id}</title><style>body{{font:15px/1.5 system-ui;max-width:820px;margin:30px auto;padding:0 16px;color:#111}}h1{{margin-bottom:0}}.m{{color:#555}}table{{border-collapse:collapse}}td{{padding:3px 12px 3px 0}}code{{background:#eee;padding:1px 4px}}</style>
<h1>Incident report #{id}: {title}</h1><p class=m>Generated {gen} by AVT</p>
<table><tr><td>Severity</td><td><b>{sev}</b></td></tr><tr><td>Status / phase</td><td>{status} / {phase}</td></tr><tr><td>Asset</td><td>{asset} ({atype})</td></tr><tr><td>MITRE</td><td>{mitre} ({tactic})</td></tr><tr><td>First seen</td><td>{seen}</td></tr></table>
<h2>Summary</h2><p>{why}</p><h2>Evidence (log lines)</h2><ul>{ev}</ul>
<h2>Response timeline</h2><ul>{acts}</ul>
<h2>Analyst notes</h2><ul>{notes}</ul><p class=m>NIST SP 800-61 lifecycle. Save as PDF with Ctrl+P.</p>",
        id = i.i("id"), title = e("title"), gen = stamp(now()), sev = e("sev"), status = e("status"), phase = e("phase"), asset = esc(&i.or_str("asset", "")), atype = esc(&i.or_str("atype", "")), mitre = e("mitre"), tactic = e("tactic"),
        seen = stamp(i.f("ts")), why = e("why"), ev = li(i.arr("evidence").iter().map(pystr).collect(), ""), acts = li(acts, "<li>No actions recorded</li>"), notes = li(notes, "<li>None</li>")))
}

fn syslog_loop(host: String, port: u16) {
    let s = match std::net::UdpSocket::bind((host.as_str(), port)) {
        Ok(s) => s,
        Err(e) => return println!("  ! syslog listener not started on UDP {port}: {e}"),
    };
    let mut b = vec![0u8; 65535]; // Windows refuses a message that does not fit, where other systems cut it off
    loop {
        let Ok((n, from)) = s.recv_from(&mut b) else {
            sleep(0.1);
            continue;
        };
        let t = String::from_utf8_lossy(&b[..n.min(4096)]);
        let _ = crate::xm::ingest(&json!(from.ip().to_string()), &rx!(r"^<\d+>").replace(t.trim(), ""), &Value::Null, "syslog");
    }
}

// ------------------------------------------------------------------ start
pub struct Args {
    pub host: String,
    pub port: u16,
    pub syslog: u16,
    pub no_seed: bool,
    pub no_sim: bool,
    pub no_browser: bool,
    pub no_login: bool,
}
/// Remembers the settings of this run. Without a login AVT only listens to its own computer.
pub fn configure(a: &Args) -> R<()> {
    if a.no_login && !matches!(a.host.as_str(), "127.0.0.1" | "localhost") {
        bail!("--no-login only works on this computer itself. Leave out --host, or leave out --no-login and create an account.");
    }
    let _ = CFG.set(Cfg { host: a.host.clone(), port: a.port, syslog: a.syslog, no_login: a.no_login });
    Ok(())
}
/// Without this, a stop request does nothing inside a container and AVT has to be killed. Finished database writes are already on disk.
#[cfg(unix)]
fn stop_when_asked() {
    extern "C" fn stop(_: libc::c_int) {
        unsafe { libc::_exit(0) }
    }
    for s in [libc::SIGTERM, libc::SIGINT] {
        unsafe { libc::signal(s, stop as extern "C" fn(libc::c_int) as libc::sighandler_t) };
    }
}
pub fn main(a: Args) -> R<()> {
    #[cfg(unix)]
    stop_when_asked();
    let kf = db::DB_DIR.join(".ingest_key");
    if !kf.exists() {
        std::fs::write(&kf, token_urlsafe(18))?;
        crate::os::owner_only(&kf);
    }
    *KEY.lock().unwrap() = std::fs::read_to_string(&kf)?.trim().to_string();
    if !a.no_seed && SEED_ENABLED.load(Relaxed) && q1!("SELECT 1 FROM assets LIMIT 1")?.is_none() {
        import_seed()?;
        x!("UPDATE assets SET source='demo'")?;
    }
    if a.no_sim {
        set_sim(false);
    }
    std::thread::spawn(sim_loop);
    let host = a.host.clone();
    std::thread::spawn(move || syslog_loop(host, a.syslog));
    let l = std::net::TcpListener::bind((a.host.as_str(), a.port))?;
    let url = format!("http://{}:{}", if matches!(a.host.as_str(), "127.0.0.1" | "0.0.0.0" | "::") { "localhost" } else { &a.host }, a.port);
    println!("\n  AVT running at {url}\n  Syslog UDP {} | Ingest key stored in .ingest_key | AI engine: {}", a.syslog, crate::net::engine());
    println!("{}\n", crate::auth::welcome(&url)?);
    if !a.no_browser && a.host == "127.0.0.1" {
        std::thread::spawn(move || {
            sleep(1.0);
            crate::os::open_in_browser(&url);
        });
    }
    crate::http::serve(l);
    Ok(())
}
