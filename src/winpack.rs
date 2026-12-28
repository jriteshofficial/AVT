//! avt_winpack.py: Windows and Sysmon detection pack, and the Windows events connector.
//!
//! Records arrive as JSON from Winlogbeat (ECS), Wazuh (data.win), NXLog or any flat {"EventID": ...} shape. Only records that
//! match a rule are stored; counts of everything else are kept.
use crate::connect::{self, emit, last_lines, tail_file, when};
use crate::http::{Routed, ok};
use crate::py::*;
use crate::{auth, bail, q, q1, rx, x};
use regex::Regex;
use std::collections::{HashMap, VecDeque};
use std::sync::{LazyLock, Mutex};

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/winpack.json")).unwrap());
static ADMIN_GROUPS: LazyLock<Regex> = LazyLock::new(|| re_of(T.g("ADMIN_GROUPS")));
static SHADOW: LazyLock<Regex> = LazyLock::new(|| re_of(T.g("SHADOW")));
static LOLBIN: LazyLock<Regex> = LazyLock::new(|| re_of(T.g("LOLBIN")));
static HEXLABEL: LazyLock<Regex> = LazyLock::new(|| re_of(T.g("HEXLABEL")));

pub fn rules() -> &'static [Value] {
    T.arr("RULES")
}
fn by_id(id: &Value) -> Option<&'static Value> {
    rules().iter().find(|r| r.g("id") == id)
}

// ------------------------------------------------------------------ one shape for every shipper
struct Ev {
    eid: i64,
    host: String,
    user: String,
    ts: f64,
    f: HashMap<String, String>,
}
impl Ev {
    /// The first of these fields that has a value
    fn g(&self, keys: &[&str]) -> &str {
        keys.iter().filter_map(|k| self.f.get(*k)).find(|v| !v.is_empty()).map_or("", |v| v)
    }
    fn or<'a>(&'a self, keys: &[&str], none: &'a str) -> &'a str {
        Some(self.g(keys)).filter(|v| !v.is_empty()).unwrap_or(none)
    }
}
fn lower(v: &Value) -> Map<String, Value> {
    v.as_object().into_iter().flatten().map(|(k, v)| (k.to_lowercase(), v.clone())).collect()
}
fn pick(m: &impl D, keys: &[&str]) -> Value {
    keys.iter().map(|k| m.g(k)).find(|v| truthy(v)).cloned().unwrap_or(Value::Null)
}
fn normalise(r: &Value) -> Option<Ev> {
    r.as_object()?;
    let (wl, wz) = (r.g("winlog"), r.g("data").g("win"));
    let mut f: Map<String, Value> = Map::new();
    let mut ts = pick(r, &["@timestamp", "timestamp", "TimeCreated", "EventTime", "UtcTime"]);
    let (eid, mut host);
    let add = |f: &mut Map<String, Value>, v: &Value| f.extend(lower(v));
    let default = |f: &mut Map<String, Value>, k: &str, v: Value| {
        f.entry(k).or_insert(v);
    };
    if wl.is_object() && truthy(wl) {
        add(&mut f, wl.g("event_data"));
        add(&mut f, wl.g("user_data"));
        eid = if wl.t("event_id") { wl.g("event_id").clone() } else { r.g("event").g("code").clone() };
        host = if wl.t("computer_name") { wl.g("computer_name").clone() } else { r.g("host").g("name").clone() };
        f.put("channel", wl.str_or("channel", ""));
        f.put("provider", wl.str_or("provider_name", ""));
        let block = r.g("powershell").g("file").g("script_block_text");
        if truthy(block) {
            default(&mut f, "scriptblocktext", block.clone());
        }
        let p = r.g("process");
        if p.is_object() {
            default(&mut f, "commandline", p.str_or("command_line", "").into());
            default(&mut f, "image", p.str_or("executable", "").into());
        }
    } else if truthy(wz) {
        let sys = lower(wz.g("system"));
        add(&mut f, wz.g("eventdata"));
        eid = sys.g("eventid").clone();
        host = sys.g("computer").clone();
        f.put("channel", sys.str_or("channel", ""));
        f.put("provider", sys.str_or("providername", ""));
        if !truthy(&ts) {
            ts = sys.g("systemtime").clone();
        }
        if !truthy(&host) {
            host = r.g("agent").g("name").clone();
        }
    } else {
        let lr = lower(r);
        f.extend(lr.iter().filter(|(_, v)| !v.is_array() && !v.is_object()).map(|(k, v)| (k.clone(), v.clone())));
        add(&mut f, &pick(&lr, &["eventdata", "event_data"]));
        eid = pick(&lr, &["eventid", "event_id", "eventcode", "id"]);
        host = pick(&lr, &["computer", "hostname", "computername", "host"]);
        default(&mut f, "channel", lr.str_or("channel", "").into());
        default(&mut f, "provider", pick(&lr, &["sourcename", "providername"]));
    }
    let eid = int_str(pystr(&eid).trim()).ok()?;
    let f: HashMap<String, String> = f.into_iter().filter(|(_, v)| !v.is_array() && !v.is_object()).map(|(k, v)| (k, if v.is_null() { String::new() } else { cut(&pystr(&v), 4000).into() })).collect();
    let mut e = Ev { eid, host: cut(&or_s(&host), 120).into(), user: String::new(), ts: if truthy(&ts) { when(&ts) } else { now() }, f };
    let user = match (e.g(&["targetdomainname"]), e.g(&["targetusername"])) {
        (d, u) if !d.is_empty() && !u.is_empty() => format!("{d}\\{u}"),
        _ => e.g(&["targetusername", "subjectusername", "user"]).to_string(),
    };
    e.user = cut(&user, 120).into();
    Some(e)
}

// ------------------------------------------------------------------ rules
const CMD: [&str; 2] = ["commandline", "processcommandline"];
const FROM: [&str; 2] = ["ipaddress", "workstationname"];

/// Does this rule match the record, and why
fn check(rule: &str, e: &Ev) -> (bool, String) {
    let has = |t: &str, w: &[&str]| w.iter().any(|w| t.contains(w));
    match rule {
        "win_bruteforce" => (true, format!("Failed logon for {} from {} (logon type {})", if e.user.is_empty() { "an account" } else { &e.user }, e.or(&FROM, "unknown"), e.g(&["logontype"]))),
        "win_pwsh_scriptblock" => {
            let t = e.g(&["scriptblocktext"]).to_lowercase();
            let hits: Vec<&str> = T.arr("PS_WORDS").iter().filter_map(|w| w.as_str()).filter(|w| t.contains(w)).map(|w| w.trim()).collect();
            (hits.len() >= 2 || has(&t, &["invoke-mimikatz", "amsiutils", "frombase64string("]), format!("Script block uses: {}", hits[..hits.len().min(6)].join(", ")))
        }
        "win_encoded_powershell" => {
            let c = e.g(&CMD).to_lowercase();
            if !has(&c, &["powershell", "pwsh"]) {
                return (false, String::new());
            }
            let hits: Vec<&str> = [" -enc", " -e ", "-encodedcommand", "-w hidden", "-windowstyle hidden", "-nop", "downloadstring", "iex", "bypass"].into_iter().filter(|w| c.contains(w)).map(|w| w.trim()).collect();
            (hits.len() >= 2, format!("PowerShell started with {}", hits.join(", ")))
        }
        "win_lsass_access" => {
            let (tgt, src, mask) = (e.g(&["targetimage", "objectname"]).to_lowercase(), e.g(&["sourceimage", "processname"]).to_lowercase(), e.g(&["grantedaccess", "accessmask"]).to_lowercase());
            let hit = tgt.contains("lsass.exe") && (T.arr("LSASS_MASK").iter().any(|m| *m == mask.as_str()) || matches!(e.eid, 4656 | 4663))
                && !has(&src, &["msmpeng.exe", "csrss.exe", "wininit.exe", "svchost.exe", "lsm.exe", "mrt.exe", "wmiprvse.exe"]);
            (hit, format!("{} opened LSASS memory with access {}", if src.is_empty() { "a process" } else { &src }, if mask.is_empty() { "requested" } else { &mask }))
        }
        "win_psexec" if e.eid == 7045 => {
            let path = e.g(&["imagepath", "servicefilename"]);
            let (n, ip) = (e.g(&["servicename"]).to_lowercase(), path.to_lowercase());
            (n.contains("psexesvc") || ip.contains("\\admin$") || rx!(r"\\\\127\.0\.0\.1\\|%comspec%.*/c").is_match(&ip), format!("New service '{}' runs {}", e.g(&["servicename"]), cut(path, 120)))
        }
        "win_psexec" => {
            let (s, t) = (e.g(&["sharename"]).to_lowercase(), e.g(&["relativetargetname"]).to_lowercase());
            ((s.ends_with("admin$") || s.ends_with("c$")) && (t.ends_with(".exe") || t.contains("psexesvc")), format!("{} wrote {t} to share {s}", e.or(&["ipaddress"], "A host")))
        }
        "win_admin_group_add" => {
            let grp = e.g(&["targetusername", "groupname"]);
            (ADMIN_GROUPS.is_match(grp), format!("{} was added to {grp} by {}", e.or(&["membername", "membersid"], "An account"), e.or(&["subjectusername"], "someone")))
        }
        "win_new_account" => (true, format!("{} created the account {}", e.or(&["subjectusername"], "Someone"), e.g(&["targetusername"]))),
        "win_shadow_delete" => (SHADOW.is_match(e.g(&CMD)), format!("Command: {}", cut(e.g(&CMD), 200))),
        "win_lolbin_download" => (LOLBIN.is_match(e.g(&CMD)), format!("Command: {}", cut(e.g(&CMD), 200))),
        "win_ransom_files" => {
            let name = e.g(&["targetfilename"]);
            let low = name.to_lowercase();
            (T.arr("RANSOM_EXT").iter().any(|x| low.ends_with(x.as_str().unwrap())) || rx!(r"(readme|how_to_decrypt|restore_files|decrypt_instructions)[^\\]*\.(txt|html|hta)$").is_match(&low), format!("File written: {}", cut(name, 200)))
        }
        "win_dns_tunnel" => {
            let q = e.g(&["queryname"]).to_lowercase();
            let q = q.trim_matches('.');
            if q.is_empty() {
                return (false, String::new());
            }
            let n = q.chars().count();
            let longest = q.split('.').fold("", |a, l| if l.chars().count() > a.chars().count() { l } else { a });
            (n > 50 && (HEXLABEL.is_match(longest) || longest.chars().count() > 40), format!("{} asked for {} ({n} characters)", e.or(&["image"], "A process"), cut(q, 120)))
        }
        "win_log_cleared" => (true, format!("{} cleared the {} log", e.or(&["subjectusername"], if e.user.is_empty() { "Someone" } else { &e.user }), e.or(&["channel"], "event"))),
        "win_sched_task" => (true, format!("Task {} created by {}", e.g(&["taskname"]), e.or(&["subjectusername"], "someone"))),
        _ => (false, String::new()),
    }
}
fn cfg() -> R {
    Ok(q1!("SELECT v FROM settings WHERE k='winpack'")?.map_or(json!({}), |r| loads_or(r.s("v"), json!({}))))
}
fn rule_cfg(r: &Value) -> R {
    let c = cfg()?.g(r.s("id")).clone();
    let n = |k: &str, none: i64| if c.has(k) { int(c.g(k)) } else { connect::num(r, k, none) };
    Ok(json!({"on": if c.has("on") { c.g("on").clone() } else { json!(true) }, "threshold": n("threshold", 1)?, "window": n("window", 0)?, "exceptions": if c.has("exceptions") { c.g("exceptions").clone() } else { json!([]) }}))
}
fn save(d: &Value) -> R {
    let Some(r) = by_id(d.g("rule")) else { bail!("Unknown rule.") };
    let rid = r.s("id");
    let mut c = cfg()?;
    let mut cur = if c.has(rid) { c.g(rid).clone() } else { json!({}) };
    if d.has("on") {
        cur.put("on", d.t("on"));
    }
    if d.has("threshold") {
        cur.put("threshold", int(d.g("threshold"))?.clamp(1, 1000));
    }
    if d.has("window") {
        cur.put("window", int(d.g("window"))?.clamp(0, 86400));
    }
    if d.has("exceptions") {
        let mut ex = vec![];
        for e in d.arr("exceptions").iter().take(30) {
            let (field, val) = (e.str_or("field", "").to_lowercase(), e.str_or("value", ""));
            let (field, val) = (field.trim(), val.trim());
            if !matches!(field, "host" | "user" | "image" | "sourceimage" | "commandline" | "queryname" | "servicename" | "taskname" | "ipaddress" | "parentimage") || val.is_empty() {
                bail!("An exception needs a field (host, user, image, ...) and a value.");
            }
            ex.push(json!({"field": field, "value": cut(val, 200)}));
        }
        cur.put("exceptions", ex);
    }
    c.put(rid, cur.clone());
    x!("INSERT OR REPLACE INTO settings(k,v) VALUES('winpack',?)", dumps(&c))?;
    let _ = auth::audit("detection.rule_changed", rid, "ok", cur);
    listing()
}
fn excepted(e: &Ev, ex: &[Value]) -> bool {
    ex.iter().any(|x| {
        let v = match x.s("field") {
            "host" => &e.host,
            "user" => &e.user,
            f => e.g(&[f]),
        };
        v.to_lowercase().contains(&x.s("value").to_lowercase())
    })
}

/// Evaluates records; windows are per engine (one per connector, one for each test).
#[derive(Default)]
struct Engine {
    win: HashMap<String, VecDeque<f64>>,
}
type Hit = (&'static Value, String);
impl Engine {
    fn run(&mut self, rec: &Value) -> R<Option<(Ev, Vec<Hit>)>> {
        let Some(e) = normalise(rec) else { return Ok(None) };
        let mut out = vec![];
        for r in rules().iter().filter(|r| r.arr("eids").iter().any(|i| *i == e.eid)) {
            let c = rule_cfg(r)?;
            if !c.t("on") {
                continue;
            }
            let (hit, mut why) = check(r.s("id"), &e);
            if !hit || excepted(&e, c.arr("exceptions")) {
                continue;
            }
            let (need, win) = (c.i("threshold"), if c.t("window") { c.i("window") } else { 300 });
            if need > 1 {
                let group = if r.s("id") == "win_bruteforce" { format!("{}\0{}", e.g(&FROM), e.user) } else { e.host.clone() };
                let dq = self.win.entry(format!("{}\0{group}", r.s("id"))).or_default();
                dq.push_back(e.ts);
                if dq.len() > 2000 {
                    dq.pop_front();
                }
                while dq.front().is_some_and(|t| *t < e.ts - win as f64) {
                    dq.pop_front();
                }
                let n = dq.len() as i64;
                // one detection per threshold step, not per record
                if n < need || (n - need) % need != 0 {
                    continue;
                }
                why += &format!(" ({n} times in {win} s)");
            }
            out.push((r, why));
        }
        Ok(Some((e, out)))
    }
}
static ENG: LazyLock<Mutex<HashMap<i64, Engine>>> = LazyLock::new(Default::default);

/// Records -> connector events (only detections), plus stats.
pub fn events_from(records: &[Value], c: &Value) -> R<Vec<Value>> {
    let (id, mut evs, mut seen) = (c.i("id"), vec![], 0);
    let mut eng = ENG.lock().unwrap().remove(&id).unwrap_or_default(); // taken out, so no lock is held while the database is used
    for rec in records {
        let Some((e, hits)) = eng.run(rec)? else { continue };
        seen += 1;
        for (r, why) in hits {
            let ip = e.g(&["ipaddress", "sourceip", "destinationip"]);
            let who = if e.user.is_empty() { String::new() } else { format!(", account {}", e.user) };
            evs.push(json!({"ts": e.ts, "kind": r.g("id"), "sev": r.g("sev"), "sig": r.g("name"), "msg": why, "host": e.host, "src_ip": if matches!(ip, "-" | "::1" | "127.0.0.1") { "" } else { ip },
                "alert": true, "rule": "windows", "mitre": r.g("mitre"), "tactic": r.g("tactic"), "sig_id": format!("{}:{}", r.s("id"), e.host),
                "extra": [format!("Windows event {} on {}{who}", e.eid, if e.host.is_empty() { "unknown host" } else { &e.host }), format!("Rule: {} ({})", r.s("name"), r.s("mitre")), format!("Tuning: {}", r.s("tune")), format!("Known false positives: {}", r.s("fp"))]}));
        }
    }
    ENG.lock().unwrap().insert(id, eng);
    let mut st = loads(&connect::fresh(id)?.or_str("stats", "{}"))?;
    st.put("records", st.i("records") + seen);
    connect::set(id, json!({"stats": st}))?;
    Ok(evs)
}
/// Runs the rule's sample through a fresh engine. Nothing is stored and no incident opens.
fn test_rule(rid: &Value) -> R {
    let Some(r) = by_id(rid) else { bail!("Unknown rule.") };
    let (mut eng, mut fired) = (Engine::default(), vec![]);
    for rec in r.arr("sample") {
        if let Some((_, hits)) = eng.run(rec)? {
            fired.extend(hits.into_iter().filter(|h| h.0.g("id") == rid).map(|h| h.1));
        }
    }
    Ok(json!({"rule": rid, "fired": !fired.is_empty(), "detections": fired[..fired.len().min(5)], "records": r.arr("sample").len(), "sample": r.arr("sample")[0],
        "note": "A test runs the built-in sample through this rule only, with your current threshold and exceptions. Nothing is stored and no incident opens."}))
}
/// Ad-hoc check of pasted records (lab and interview use). Nothing is stored.
fn evaluate(records: &Value) -> R {
    let Some(l) = records.as_array().filter(|l| !l.is_empty()) else { bail!("Paste a JSON list of Windows events.") };
    let (mut eng, mut out, mut parsed, mut n) = (Engine::default(), vec![], 0, 0);
    for rec in l.iter().take(2000) {
        let (e, hits) = eng.run(rec)?.map_or((None, vec![]), |(e, h)| (Some(e), h));
        parsed += e.is_some() as i64;
        n += hits.len();
        let det: Vec<Value> = hits.iter().map(|(r, why)| json!({"rule": r.g("id"), "name": r.g("name"), "sev": r.g("sev"), "mitre": r.g("mitre"), "why": why})).collect();
        out.push(json!({"eid": e.as_ref().map(|e| e.eid), "host": e.as_ref().map_or("", |e| &e.host), "parsed": e.is_some(), "detections": det}));
    }
    Ok(json!({"records": out.len(), "parsed": parsed, "detections": n, "results": out}))
}
fn listing() -> R {
    let counts = q!("SELECT kind, COUNT(*) n, MAX(ts) last FROM conn_events WHERE ts>=? AND kind LIKE 'win_%' GROUP BY kind", now() - 30.0 * 86400.0).unwrap_or_default();
    let mut list = vec![];
    for r in rules() {
        let c = counts.iter().find(|c| c.g("kind") == r.g("id"));
        list.push(json!({"id": r.g("id"), "name": r.g("name"), "mitre": r.g("mitre"), "tactic": r.g("tactic"), "sev": r.g("sev"), "eids": r.g("eids"), "tune": r.g("tune"), "fp": r.g("fp"), "cfg": rule_cfg(r)?, "fired_30d": c.map_or(0, |c| c.i("n")), "last": c.map(|c| c.g("last"))}));
    }
    let sources: Vec<Value> = q!("SELECT * FROM connectors WHERE kind='winlog'")?.iter().map(|c| json!({"id": c.g("id"), "name": c.g("name"), "state": connect::state_of(c).0})).collect();
    Ok(json!({"rules": list, "sources": sources, "note": "Records reach these rules through a Windows events connector (Integrations). Only matches are stored."}))
}

// ------------------------------------------------------------------ connector
pub fn test(c: &Value, cfg: &Value) -> R {
    let can = ["Windows detection pack (13 rules)", "incidents with MITRE technique and tuning notes"];
    if cfg.s("mode") == "file" {
        let n = last_lines(&or_s(cfg.g("path")))?.iter().filter(|l| loads(l).ok().and_then(|r| normalise(&r)).is_some()).count();
        if n == 0 {
            return Err(Ex::runtime("no line at the end of the file is a Windows event AVT understands"));
        }
        return Ok(json!({"records": n, "can": can}));
    }
    let st = loads(&connect::fresh(c.i("id"))?.or_str("stats", "{}"))?;
    if !st.t("records") {
        return Err(Ex::runtime("no Windows events were pushed yet. Configure the shipper with the address and token, then test again"));
    }
    Ok(json!({"records": st.g("records"), "can": can}))
}
pub fn sync(c: &Value, cfg: &Value, cur: Value) -> R<(i64, Value)> {
    let (lines, pos) = tail_file(cfg.need("path")?.as_str().unwrap_or(""), &cur)?;
    let recs: Vec<Value> = lines.iter().filter_map(|l| loads(l).ok()).collect();
    Ok((emit(c, events_from(&recs, c)?)?, pos))
}
pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x", "winpack"]) {
        return Ok(None);
    }
    ok(match (m, s.get(3).copied().unwrap_or("")) {
        ("GET", "") => listing()?,
        ("POST", "") => save(d)?,
        ("POST", "test") => test_rule(d.g("rule"))?,
        ("POST", "eval") => evaluate(d.g("records"))?,
        _ => return Ok(None),
    })
}
