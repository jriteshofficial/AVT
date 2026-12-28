//! avt_nx54.py: attack replay, incident report PDF, Maya's briefing, phone alerts and approvals, attacker dossiers and the
//! ATT&CK coverage map (the training games are in training.rs). Everything shown comes from what AVT recorded. The phone can
//! only see alerts and decide work orders that are already waiting; it cannot start any action itself.
use crate::fetch::{self, Ask};
use crate::http::{Reply, Req, Routed, ctx, ok, push};
use crate::pdf::{self, ACCENT, DARK, GREY, Pdf, Rgb, plain, wrap};
use crate::py::*;
use crate::{auth, bail, cloud, core, db, ipaddr, nextgen, plus, q, q1, qn, rx, sec, team, training, twin, ui, vault, winpack, x};
use indexmap::{IndexMap, IndexSet};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, LazyLock};

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/nx54.json")).unwrap());

pub fn init() -> R<()> {
    db::script("CREATE TABLE IF NOT EXISTS ctf_runs(id INTEGER PRIMARY KEY, uid TEXT, name TEXT, scenario TEXT, seed INTEGER, started REAL, finished REAL, score INTEGER DEFAULT 0, state TEXT);
CREATE TABLE IF NOT EXISTS purple_tests(id INTEGER PRIMARY KEY, ts REAL, scenario TEXT, expected TEXT, fired TEXT, result TEXT, done REAL, by TEXT);
CREATE TABLE IF NOT EXISTS phone_devices(id INTEGER PRIMARY KEY, name TEXT, uid TEXT, uname TEXT, token_hash TEXT UNIQUE, created REAL, last REAL, expires REAL, revoked REAL);
CREATE TABLE IF NOT EXISTS phone_pair(code_hash TEXT PRIMARY KEY, uid TEXT, uname TEXT, created REAL, expires REAL, used REAL);
UPDATE purple_tests SET result='missed (AVT restarted)' WHERE result='running'")
}
/// An audit entry that never stops the work it describes
pub fn note(action: &str, target: &str, meta: Value, result: &str) {
    let _ = auth::audit(action, cut(target, 120), result, meta);
}
fn settings(k: &str, default: Value) -> R {
    let mut d = default;
    if let Some(r) = q1!("SELECT v FROM settings WHERE k=?", k)? {
        d.merge(&loads_or(r.s("v"), json!({})));
    }
    Ok(d)
}
fn save(k: &str, v: &Value) -> R<()> {
    x!("INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)", k, dumps(v)).map(|_| ())
}
fn weight(sev: &str) -> i64 {
    T.g("SEVW").i(sev)
}
fn addresses(s: &str) -> impl Iterator<Item = &str> {
    rx!(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b").find_iter(s).map(|m| m.as_str())
}
fn public(ip: &str) -> bool {
    ipaddr::ip(ip).is_ok_and(|a| !(ipaddr::is_private(a) || a.is_loopback() || ipaddr::is_link_local(a) || a.is_multicast() || ipaddr::is_reserved(a) || a.is_unspecified()))
}
/// An address that is not ours: public, or (with sample data) one of the documentation ranges the demo uses
fn outside(ip: &str) -> bool {
    let sample = || matches!(ipaddr::ip(ip), Ok(std::net::IpAddr::V4(a)) if matches!(a.octets(), [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _]));
    public(ip) || (plus::get().t("demo") && sample())
}
fn place(ip: &str) -> Value {
    ui::locate(ip, plus::get().t("demo")).unwrap_or(Value::Null)
}
/// (name, uid) of who is asking
pub fn user_name() -> (String, String) {
    match auth::cur() {
        Some(u) => (if u.t("name") { pystr(u.g("name")) } else { u.or_str("username", "user") }, or_s(u.g("uid"))),
        None => ("You".into(), "local".into()),
    }
}
fn day(t: f64) -> String {
    strftime("%Y-%m-%d %H:%M", t)
}
fn span(s: f64) -> String {
    match s.max(0.0) as i64 {
        s @ ..90 => format!("{s}s"),
        s @ ..5400 => format!("{} min", s / 60),
        s => format!("{} h {} min", s / 3600, s % 3600 / 60),
    }
}
fn least(l: impl Iterator<Item = f64>) -> Option<f64> {
    l.min_by(f64::total_cmp)
}
fn most(l: impl Iterator<Item = f64>) -> Option<f64> {
    l.max_by(f64::total_cmp)
}
fn action_text(t: &Value) -> String {
    format!("{} {}", core::act_label(t.s("action")), or_s(t.g("detail")))
}

// ======================================================================== 1. attack replay
fn replay(iid: &Value) -> R {
    let i = int(iid).and_then(core::inc).map_err(|e| if e.is_value() || e.name == "IndexError" { Ex::value("That incident does not exist.") } else { e })?;
    let a = core::find_asset(i.g("asset_id"))?.unwrap_or(json!({}));
    let evidence: Vec<&str> = i.arr("evidence").iter().filter_map(|e| e.as_str()).collect();
    let all = evidence.join(" ");
    let attackers: IndexSet<&str> = addresses(&all).filter(|ip| *ip != a.s("ip") && outside(ip)).collect();
    let (actions, notes, aid) = (i.arr("actions"), i.arr("notes"), i.g("asset_id"));
    let end = most(actions.iter().chain(notes).map(|t| t.f("ts")).chain([i.f("updated")])).unwrap() + 300.0;
    let t0 = i.f("ts") - 1800.0;
    let mut ev: Vec<Value> = vec![];
    let entry = |ts: &Value, kind: &str, who: &str, text: &str, sev: &str| json!({"ts": ts, "kind": kind, "who": who, "text": cut(text, 240), "sev": sev});
    // what happened on the device in the half hour before and during the incident
    for r in q!("SELECT ts, src, sev, msg FROM logs WHERE asset_id=? AND ts BETWEEN ? AND ? ORDER BY ts LIMIT 400", aid, t0, end)? {
        let (src, sev, msg) = (r.s("src"), r.s("sev"), r.s("msg"));
        if src == "avt" && msg.starts_with("ALERT #") || src == "soar" {
            continue;
        }
        let hit = attackers.iter().any(|ip| msg.contains(ip)) || evidence.contains(&msg);
        if !hit && (matches!(sev, "info" | "ok") || addresses(msg).any(outside)) {
            continue; // another attacker's traffic is another story
        }
        let sev = match sev {
            "crit" => "high",
            "warn" => "medium",
            _ => "low",
        };
        let mut e = entry(r.g("ts"), "log", if hit { "attacker" } else { "device" }, msg, sev);
        e.put("src", src);
        ev.push(e);
    }
    let first_ev = least(ev.iter().map(|e| e.f("ts"))).unwrap_or(i.f("ts"));
    // every incident on this device (or from the same attacker) in the window: the attack's stages
    let related = q!("SELECT id, ts, title, sev, rule, mitre, tactic, asset_id, evidence FROM incidents WHERE ts BETWEEN ? AND ? ORDER BY ts", t0, end)?;
    let mut stages = vec![];
    for r in &related {
        let theirs: HashSet<&str> = addresses(r.s("evidence")).filter(|v| outside(v)).collect();
        let same = theirs.iter().any(|v| attackers.contains(v)) || (r.g("asset_id") == aid && theirs.is_empty());
        if !same && r.g("id") != i.g("id") {
            continue;
        }
        let mut e = entry(r.g("ts"), "alert", "avt", &format!("AVT alert #{}: {}", r.i("id"), r.s("title")), r.s("sev"));
        e.merge(&json!({"mitre": r.g("mitre"), "tactic": r.g("tactic"), "iid": r.g("id")}));
        ev.push(e);
        stages.push(json!({"iid": r.g("id"), "ts": r.g("ts"), "title": r.g("title"), "tactic": r.g("tactic"), "mitre": r.g("mitre"), "stage": T.g("STAGE").str_or(r.s("tactic"), "foothold"), "asset_id": r.g("asset_id")}));
    }
    let others: BTreeSet<i64> = related.iter().filter(|r| r.g("asset_id") != aid && attackers.iter().any(|ip| r.s("evidence").contains(ip))).filter_map(|r| r.g("asset_id").as_i64()).collect();
    for ip in attackers.iter().take(3) {
        for r in q!("SELECT ts, sev, sig, src_ip, dst_ip FROM conn_events WHERE (src_ip=? OR dst_ip=?) AND ts BETWEEN ? AND ? ORDER BY ts LIMIT 60", ip, ip, t0, end).unwrap_or_default() {
            ev.push(entry(r.g("ts"), "sensor", "attacker", &format!("Sensor: {} ({} to {})", pystr(r.g("sig")), pystr(r.g("src_ip")), pystr(r.g("dst_ip"))), &r.or_str("sev", "low")));
        }
    }
    for t in actions {
        let mut e = entry(t.g("ts"), "action", "analyst", action_text(t).trim(), "ok");
        e.put("action", t.g("action").clone());
        ev.push(e);
    }
    ev.extend(notes.iter().map(|n| entry(n.g("ts"), "note", "analyst", n.s("text"), "info")));
    for r in q!("SELECT ts, name FROM inc_assign WHERE iid=?", i.g("id")).unwrap_or_default() {
        ev.push(entry(r.g("ts"), "assign", "analyst", &format!("Assigned to {}", pystr(r.g("name"))), "info"));
    }
    for r in q!("SELECT created, title, sha256 FROM evidence WHERE incident_id=? ORDER BY n", i.g("id")).unwrap_or_default() {
        ev.push(entry(r.g("created"), "evidence", "analyst", &format!("Evidence preserved: {} (SHA-256 {}...)", r.s("title"), cut(r.s("sha256"), 12)), "info"));
    }
    ev.sort_by(|a, b| a.f("ts").total_cmp(&b.f("ts")));
    let start = ev.first().map_or(i.f("ts"), |e| e.f("ts"));
    for e in &mut ev {
        let t = round(e.f("ts") - start, 1);
        e.put("t", t);
    }
    let first_alert = least(ev.iter().filter(|e| e.s("kind") == "alert").map(|e| e.f("ts"))).unwrap_or(i.f("ts"));
    let contain = least(actions.iter().filter(|t| matches!(t.s("action"), "isolate" | "block_ip" | "disable_account")).map(|t| t.f("ts")));
    let resolved = actions.iter().find(|t| t.s("action") == "resolve").map(|t| t.f("ts"));
    // chapters, told in plain words from the records above
    let att = attackers.first().copied();
    let spot = att.map_or(Value::Null, place);
    let who = att.map_or("an unknown source".into(), |ip| if truthy(&spot) { format!("{ip} ({})", pystr(spot.g("place"))) } else { ip.into() });
    let last = most(ev.iter().map(|e| e.f("t")));
    let mut ch = vec![json!({"t": 0, "title": "First signs", "text": if ev.is_empty() { "AVT has no log lines before the alert.".into() } else { format!("The first related activity on {} came from {who}.", a.str_or("name", "the device")) }})];
    let mut seen = HashSet::new();
    for s in &stages {
        if seen.insert(s.s("stage")) {
            let title = match s.s("stage") {
                "recon" => "Looking around",
                "entry" => "Getting in",
                "foothold" => "Taking hold",
                "spread" => "Spreading out",
                _ => "Doing damage",
            };
            ch.push(json!({"t": round(s.f("ts") - start, 1), "title": title, "text": format!("AVT raised '{}' ({}, {}).", s.s("title"), s.or_str("mitre", "no ATT&CK mapping"), s.or_str("tactic", "no tactic"))}));
        }
    }
    if let Some(c) = contain {
        ch.push(json!({"t": round(c - start, 1), "title": "Fighting back", "text": format!("An analyst contained it {} after the first alert.", span(c - first_alert))}));
    }
    if let Some(r) = resolved {
        ch.push(json!({"t": round(r - start, 1), "title": "Closed", "text": format!("The incident was resolved {} after it began.", span(r - start))}));
    } else if contain.is_none() {
        ch.push(json!({"t": last.map_or(json!(0), |t| json!(round(t, 1))), "title": "Still open", "text": "Nobody has contained this incident yet."}));
    }
    ch.sort_by(|a, b| a.f("t").total_cmp(&b.f("t")));
    let mut cast = vec![
        json!({"id": "att", "kind": "attacker", "label": att.unwrap_or("Unknown source"), "sub": or_s(spot.g("place")), "ips": attackers.iter().take(4).collect::<Vec<_>>()}),
        json!({"id": "dev", "kind": "device", "label": a.or_str("name", "Device"), "sub": format!("{} {}", or_s(a.g("type")), or_s(a.g("ip"))).trim()}),
        json!({"id": "avt", "kind": "avt", "label": "AVT", "sub": "detection and response"}),
    ];
    for id in others.into_iter().take(4) {
        if let Some(o) = core::asset(id)? {
            cast.push(json!({"id": format!("o{id}"), "kind": "device2", "label": o.g("name"), "sub": or_s(o.g("ip"))}));
        }
    }
    let sim = a.s("source") == "demo" || ev.iter().any(|e| e.s("src") == "sim");
    let since = |t: Option<f64>, from: f64| t.map(|t| round(t - from, 1));
    let numbers = json!({"detect": since(Some(first_alert).filter(|_| !ev.is_empty()), first_ev), "contain": since(contain, first_alert), "resolve": since(resolved, start), "alerts": stages.len(), "lines": ev.iter().filter(|e| e.s("kind") == "log").count()});
    let duration = round(ev.last().map_or(start, |e| e.f("ts")) - start, 1);
    ev.truncate(500);
    Ok(json!({"incident": {"id": i.g("id"), "title": i.g("title"), "sev": i.g("sev"), "status": i.g("status"), "mitre": i.g("mitre"), "tactic": i.g("tactic"), "asset": a.g("name")}, "start": start, "duration": duration, "events": ev, "chapters": ch, "cast": cast,
        "attackers": attackers, "stages": stages, "numbers": numbers, "simulated": sim,
        "note": format!("Built only from what AVT recorded for this incident. Times are the real times of each record.{}", if sim { " This incident came from sample data or a drill." } else { "" })}))
}

// ======================================================================== 2. incident report as a PDF
fn sev_color(sev: &str, other: Rgb) -> Rgb {
    match sev {
        "critical" => (0.86, 0.2, 0.27),
        "high" => (0.93, 0.47, 0.13),
        "medium" => (0.85, 0.65, 0.1),
        "low" => (0.2, 0.55, 0.85),
        _ => other,
    }
}
fn report_pdf(iid: i64) -> R<Vec<u8>> {
    let (rp, i, name, org) = (replay(&iid.into())?, core::inc(iid)?, user_name().0, or_s(plus::get().g("org")));
    let (id, title, status, pb) = (i.i("id"), i.s("title"), i.s("status"), core::playbook(i.s("rule")));
    let mut p = Pdf::new(format!("Incident report #{id}: {title}"), format!("Generated by AVT from its own records on {}{}. Confidential.", day(now()), if org.is_empty() { String::new() } else { format!(" for {org}") }));
    p.rect(0.0, pdf::H - 118.0, pdf::W, 118.0, (0.07, 0.08, 0.14));
    p.rect(0.0, pdf::H - 122.0, pdf::W, 4.0, sev_color(i.s("sev"), (0.4, 0.4, 0.5)));
    p.text(pdf::M, pdf::H - 52.0, &if org.is_empty() { "INCIDENT REPORT".into() } else { format!("INCIDENT REPORT  -  {org}") }, 9.0, "F2", (0.62, 0.64, 0.95));
    for (k, l) in wrap(&format!("#{id}  {title}"), 20.0, pdf::W - 2.0 * pdf::M, true).iter().take(2).enumerate() {
        p.text(pdf::M, pdf::H - 78.0 - k as f64 * 24.0, l, 20.0, "F2", (1.0, 1.0, 1.0));
    }
    p.text(pdf::M, pdf::H - 106.0, &format!("{}  |  {status}  |  {}  |  {}", i.s("sev").to_uppercase(), i.s("phase"), i.or_str("asset", "no device")), 9.5, "F1", (0.8, 0.82, 0.9));
    p.y = pdf::H - 140.0;
    if rp.t("simulated") {
        p.para("This incident came from AVT's sample data or a drill. It is not a real attack.", 10.0, "F2", (0.75, 0.45, 0.05));
    }
    p.h2("Summary");
    let n = rp.g("numbers");
    let (detect, contain, resolve) = (n.g("detect").as_f64(), n.g("contain").as_f64(), n.g("resolve").as_f64());
    let from = rp.arr("attackers").iter().take(4).map(pystr).collect::<Vec<_>>().join(", ");
    let why = if i.t("why") { i.s("why").into() } else { format!("AVT raised '{title}'.") };
    p.para(&format!("{why} Source: {}. AVT recorded {} alert(s) and {} related log line(s) for this attack.{}{}{}", if from.is_empty() { "no outside address in the evidence" } else { &from }, n.i("alerts"), n.i("lines"),
        detect.map_or(String::new(), |d| format!(" It was detected {} after the first related activity", span(d))),
        contain.map_or(", and has not been contained yet".into(), |c| format!(", contained {} after the first alert", span(c))),
        resolve.map_or(".".into(), |r| format!(" and closed {} after it began.", span(r)))), 10.5, "F1", DARK);
    p.h2("Facts");
    let own = q1!("SELECT name FROM inc_assign WHERE iid=?", id).ok().flatten();
    let pair = |a: &str, b: &str| (i.or_str(a, "-"), i.or_str(b, "-"));
    let ((asset, kind), (mitre, tactic)) = (pair("asset", "atype"), pair("mitre", "tactic"));
    p.rows(&[
        ("Severity", i.s("sev").into()),
        ("Status", format!("{status} ({})", i.s("phase"))),
        ("Device", format!("{asset} ({kind})")),
        ("ATT&CK", format!("{mitre} | {tactic}")),
        ("Opened", day(i.f("ts"))),
        ("Last update", day(i.f("updated"))),
        ("Owner", own.as_ref().map_or("not assigned".into(), |o| pystr(o.g("name")))),
        ("Report by", if name == "You" { "the local AVT user".into() } else { name }),
    ]);
    p.h2("Timeline");
    let events = rp.arr("events");
    let mut keep: Vec<&Value> = events.iter().filter(|e| e.s("kind") != "log").chain(events.iter().filter(|e| e.s("kind") == "log").take(25)).collect();
    keep.sort_by(|a, b| a.f("ts").total_cmp(&b.f("ts")));
    for e in keep.iter().take(60) {
        let kind = e.s("kind");
        let label = match kind {
            "log" => "Log",
            "alert" => "ALERT",
            "action" => "Action",
            "note" => "Note",
            "sensor" => "Sensor",
            "assign" => "Owner",
            _ => "Evidence",
        };
        let lines = wrap(e.s("text"), 9.0, pdf::W - 2.0 * pdf::M - 120.0, false);
        p.need(12.0 * lines.len() as f64 + 2.0);
        p.y -= 12.0;
        p.text(pdf::M, p.y, &strftime("%H:%M:%S", e.f("ts")), 8.5, "F3", GREY);
        p.text(pdf::M + 58.0, p.y, label, 8.5, "F2", if kind == "alert" { sev_color(e.s("sev"), ACCENT) } else { ACCENT });
        for (j, l) in lines.iter().enumerate() {
            if j > 0 {
                p.y -= 11.0;
            }
            p.text(pdf::M + 120.0, p.y, l, 9.0, "F1", DARK);
        }
    }
    if events.len() > 60 {
        p.para(&format!("{} more record(s) are in AVT.", events.len() - 60), 8.5, "F1", GREY);
    }
    p.h2("MITRE ATT&CK");
    let mut tech = IndexMap::new();
    for s in rp.arr("stages") {
        tech.entry(s.or_str("mitre", "(no mapping)")).or_insert_with(|| s.or_str("tactic", "-"));
    }
    let or = |l: Vec<String>, other: &str| if l.is_empty() { vec![other.to_string()] } else { l };
    p.bullets(&or(tech.iter().map(|(k, v)| format!("{k}  -  {v}")).collect(), "No technique recorded."), 9.5, false);
    p.h2("Evidence");
    p.bullets(&or(i.arr("evidence").iter().take(12).map(pystr).collect(), "No evidence lines."), 8.5, true);
    let kept = q!("SELECT title, sha256 FROM evidence WHERE incident_id=? ORDER BY n", id).unwrap_or_default();
    if !kept.is_empty() {
        p.para("Preserved in the evidence ledger (SHA-256):", 9.5, "F2", DARK);
        p.bullets(&kept.iter().map(|r| format!("{}: {}", r.s("title"), r.s("sha256"))).collect::<Vec<_>>(), 8.0, true);
    }
    p.h2("What was done");
    p.bullets(&or(i.arr("actions").iter().map(|t| format!("{}  {}", day(t.f("ts")), action_text(t))).collect(), "No response action is recorded yet."), 9.5, false);
    if i.t("notes") {
        p.para("Analyst notes:", 9.5, "F2", DARK);
        p.bullets(&i.arr("notes").iter().map(|n| format!("{}  {}", day(n.f("ts")), n.s("text"))).collect::<Vec<_>>(), 9.5, false);
    }
    p.h2("Lessons learned");
    let mut les: Vec<String> = pb.arr("later").iter().map(pystr).collect();
    if let Some(d) = detect.filter(|d| *d > 300.0) {
        les.push(format!("Detection took {}. Check whether an earlier signal could raise the alert sooner.", span(d)));
    }
    match contain {
        None if status != "resolved" => les.push("No containment action is recorded. Agree who may contain incidents like this, and how fast.".into()),
        Some(c) if c > 1800.0 => les.push(format!("Containment took {} after the alert. Look at what slowed the decision.", span(c))),
        _ => {}
    }
    if own.is_none() {
        les.push("Nobody owned this incident. Use automatic routing or assign an owner when it opens.".into());
    }
    p.bullets(&or(les, "Nothing to add from AVT's records. Add your own lessons as notes on the incident."), 9.5, false);
    if pb.t("ctrl") {
        p.para(&format!("Related NIST SP 800-53 controls: {}.", pb.s("ctrl")), 9.0, "F1", GREY);
    }
    p.para("Lifecycle: NIST SP 800-61 (detection and analysis, containment, recovery, post-incident). Every fact in this report comes from AVT's records; lessons marked from the playbook are general advice.", 8.5, "F1", GREY);
    note("report.pdf", &format!("incident #{id}"), json!({}), "ok");
    p.build()
}

// ======================================================================== 3. Maya's briefing
fn briefing(hours: &Value) -> R {
    let hours = if truthy(hours) { int(hours)? } else { 12 }.clamp(1, 72);
    let t = now();
    let since = t - hours as f64 * 3600.0;
    const COLS: &str = "SELECT i.id, i.title, i.sev, i.status, i.ts, i.rule, a.name asset, a.criticality crit FROM incidents i LEFT JOIN assets a ON a.id=i.asset_id";
    let new = q!(&format!("{COLS} WHERE i.ts>=? ORDER BY i.ts"), since)?;
    let open = q!(&format!("{COLS} WHERE i.status!='resolved'"))?;
    let closed = qn!("SELECT COUNT(*) n FROM incidents WHERE status='resolved' AND updated>=?", since)?;
    let sevs: Vec<(&str, usize)> = ["critical", "high", "medium", "low"].iter().map(|k| (*k, new.iter().filter(|i| i.s("sev") == *k).count())).collect();
    let owned: HashSet<i64> = q!("SELECT iid FROM inc_assign").unwrap_or_default().iter().map(|r| r.i("iid")).collect();
    let risk = |i: &Value| {
        let crit = match i.s("crit") {
            "high" => 4.0,
            "critical" => 5.0,
            _ => 0.0,
        };
        weight(i.s("sev")) as f64 * 10.0 + crit + ((t - i.f("ts")) / 3600.0).min(6.0) + if owned.contains(&i.i("id")) { 0.0 } else { 3.0 }
    };
    let mut top: Vec<&Value> = open.iter().collect();
    top.sort_by(|a, b| risk(b).total_cmp(&risk(a)));
    let mut risks: Vec<Value> = top.iter().take(3).map(|i| {
        let text = format!("#{} {} on {} is still {}{} (open {}).", i.i("id"), i.s("title"), i.or_str("asset", "an unknown device"), i.s("status"), if owned.contains(&i.i("id")) { "" } else { " and has no owner" }, span(t - i.f("ts")));
        json!({"kind": "incident", "id": i.g("id"), "title": i.g("title"), "sev": i.g("sev"), "text": text})
    }).collect();
    let mut extra = vec![];
    if let Some(n) = nextgen::drift(&json!(30)).ok().map(|d| d.g("counts").i("source quiet")).filter(|n| *n > 0) {
        extra.push(json!({"kind": "drift", "text": format!("{n} detection(s) lost their data source: something in the log pipeline may be broken."), "sev": "high"}));
    }
    if let Some(h) = q1!("SELECT COUNT(*) n, COUNT(DISTINCT src_ip) s FROM honey_hits WHERE ts>=?", since).ok().flatten().filter(|h| h.t("n")) {
        extra.push(json!({"kind": "honeypot", "text": format!("The honeypot was touched {} time(s) by {} address(es).", h.i("n"), h.i("s")), "sev": "medium"}));
    }
    let unknown = qn!("SELECT COUNT(*) n FROM assets WHERE managed=0 AND created>=?", since)?;
    if unknown > 0 {
        extra.push(json!({"kind": "devices", "text": format!("{unknown} unknown device(s) joined the network."), "sev": "medium"}));
    }
    let room = 3 - risks.len();
    risks.extend(extra.into_iter().take(room));
    let mood = nextgen::mood().unwrap_or(json!({"mood": "calm", "label": "All calm"}));
    let h = hour(t);
    let hello = match h {
        4..12 => "Good morning",
        12..17 => "Good afternoon",
        _ => "Good evening",
    };
    let period = if hours <= 14 && (4..12).contains(&h) { "overnight".into() } else { format!("in the last {hours} hours") };
    let mut parts = vec![format!("{hello}, {}.", team::boss())];
    if new.is_empty() {
        parts.push(format!("Nothing new was detected {period}."));
    } else {
        let list = sevs.iter().filter(|s| s.1 > 0).map(|(k, v)| format!("{v} {k}")).collect::<Vec<_>>().join(", ");
        parts.push(format!("{} AVT opened {} incident{}{}.", capitalize(&period), new.len(), if new.len() == 1 { "" } else { "s" }, if list.is_empty() { list } else { format!(": {list}") }));
    }
    if closed > 0 {
        parts.push(format!("{closed} incident{} closed.", if closed == 1 { " was" } else { "s were" }));
    }
    let intro = parts.join(" ");
    if let Some(first) = risks.first() {
        parts.push(format!("Top risks: {}", risks.iter().enumerate().map(|(k, r)| format!("{}. {}", k + 1, r.s("text"))).collect::<Vec<_>>().join(" ")));
        parts.push(format!("Start with number one{}.", if first.s("kind") == "incident" { format!(": open incident #{}", first.i("id")) } else { String::new() }));
    } else {
        parts.push("There is nothing urgent. A good moment to run a drill or a training scenario.".into());
    }
    let sev: Map<String, Value> = sevs.iter().map(|(k, v)| (k.to_string(), json!(v))).collect();
    Ok(json!({"text": parts.join(" "), "intro": intro, "hello": hello, "hours": hours, "since": since, "generated": t, "mood": mood.g("mood"), "label": mood.g("label"), "new": new.len(), "sev": sev, "closed": closed, "open": open.len(), "risks": risks,
        "note": "Built from AVT's records for the period. Nothing is estimated."}))
}
fn brief_cfg() -> R {
    settings("brief_cfg", json!({"on": false, "time": "08:00", "phone": false, "last": ""}))
}
fn brief_save(d: &Value) -> R {
    let mut c = brief_cfg()?;
    let t = d.str_or("time", c.s("time"));
    if !rx!(r"\A([01]\d|2[0-3]):[0-5]\d\z").is_match(&t) {
        bail!("Use a time like 08:00.");
    }
    let flag = |k: &str| if d.has(k) { d.t(k) } else { c.t(k) };
    let (on, phone) = (flag("on"), flag("phone"));
    c.merge(&json!({"on": on, "time": t, "phone": phone}));
    save("brief_cfg", &c)?;
    note("briefing.settings", &t, json!({"on": on, "phone": phone}), "ok");
    Ok(c)
}
fn brief_if_due() -> R<()> {
    let (mut c, t) = (brief_cfg()?, now());
    let today = strftime("%Y-%m-%d", t);
    if !c.t("on") || c.s("last") == today || strftime("%H:%M", t).as_str() < c.s("time") {
        return Ok(());
    }
    let b = briefing(&json!(12))?;
    c.put("last", today);
    save("brief_cfg", &c)?;
    push("briefing", &json!({"text": b.g("text"), "mood": b.g("mood")}));
    if c.t("phone") {
        notify("Maya's briefing", cut(b.s("text"), 900), "default", "sunrise");
    }
    Ok(())
}
pub fn start() {
    std::thread::spawn(|| {
        loop {
            sleep(30.0);
            let _ = brief_if_due();
        }
    });
}

// ======================================================================== 4. phone: alerts and approvals
fn ntfy() -> R {
    settings("ntfy", T.g("NTFY_DEF").clone())
}
fn ntfy_public() -> R {
    let mut c = ntfy()?;
    let on = c.t("token");
    c.put("token", on);
    Ok(c)
}
fn ntfy_save(d: &Value) -> R {
    let (mut c, mut changed) = (ntfy()?, false);
    for k in ["url", "topic", "base"] {
        if d.has(k) {
            let v = or_s(d.g(k));
            let v = cut(v.trim().trim_end_matches('/'), 300);
            if k != "topic" && !v.is_empty() && !rx!(r"\Ahttps?://[^\s/]+").is_match(v) {
                bail!("The {} must start with http:// or https://", if k == "url" { "server" } else { "phone address" });
            }
            if k == "topic" && !v.is_empty() && !rx!(r"\A[A-Za-z0-9_-]{6,64}\z").is_match(v) {
                bail!("The topic can use letters, digits, - and _ (6 to 64 characters).");
            }
            changed |= c.g(k) != v;
            c.put(k, v);
        }
    }
    if d.t("new_topic") {
        c.put("topic", format!("avt-{}", token_urlsafe(12).replace('_', "x").replace('-', "y")));
        changed = true;
    }
    if d.t("token") {
        c.put("token", vault::seal("ntfy_token", cut(&pystr(d.g("token")), 300))?);
        changed = true;
    }
    if d.t("forget_token") {
        c.put("token", "");
        changed = true;
    }
    if matches!(d.s("min_sev"), "critical" | "high" | "medium") {
        c.put("min_sev", d.s("min_sev"));
    }
    if d.has("orders") {
        c.put("orders", d.t("orders"));
    }
    if changed {
        c.merge(&json!({"state": "not_tested", "error": "", "tested": null}));
    }
    save("ntfy", &c)?;
    note("phone.alerts.settings", c.s("url"), json!({"topic_set": c.t("topic"), "token": c.t("token")}), "ok");
    ntfy_public()
}
fn latin(s: &str) -> Vec<u8> {
    plain(s).chars().map(|c| c as u8).collect()
}
fn ntfy_send(c: &Value, title: &str, body: &str, prio: &str, tag: &str) -> R<()> {
    if !c.t("topic") {
        bail!("Choose or create a topic first.");
    }
    let (url, body) = (format!("{}/{}", c.s("url").trim_end_matches('/'), c.s("topic")), latin(body));
    let mut a = Ask::post(&url, &body[..body.len().min(3800)], 10.0).head("Title", cut(&plain(title), 200)).head("Priority", prio).head("Tags", tag).head("User-Agent", "AVT").head("Content-Type", "application/x-www-form-urlencoded");
    if c.t("base") {
        a = a.head("Click", &format!("{}/m", c.s("base")));
    }
    let token = if c.t("token") { vault::unseal("ntfy_token", c.s("token"))? } else { String::new() };
    if !token.is_empty() {
        a = a.head("Authorization", &format!("Bearer {token}"));
    }
    fetch::open(a).map(|_| ())
}
fn ntfy_test() -> R {
    let mut c = ntfy()?;
    let r = ntfy_send(&c, "AVT test", "AVT can reach your phone. Critical alerts and approvals will arrive here.", "default", "white_check_mark");
    let (state, error) = r.as_ref().map_or_else(|e| ("failed", fetch::reason(e, 160)), |_| ("connected", String::new()));
    c.merge(&json!({"state": state, "error": error, "tested": now()}));
    save("ntfy", &c)?;
    note("phone.alerts.test", c.s("url"), json!({"state": state}), if r.is_ok() { "ok" } else { "failed" });
    ntfy_public()
}
/// A push message to the phone, when alerts were tested and work
fn notify(title: &str, body: &str, prio: &str, tag: &str) {
    if let Some(c) = ntfy().ok().filter(|c| c.s("state") == "connected") {
        let _ = ntfy_send(&c, title, body, prio, tag);
    }
}
pub fn on_incident(iid: i64) -> R<()> {
    let c = ntfy()?;
    if c.s("state") != "connected" {
        return Ok(());
    }
    let i = core::inc(iid)?;
    let (sev, urgent) = (i.s("sev"), i.s("sev") == "critical");
    if weight(sev) >= weight(&c.str_or("min_sev", "high")) {
        let body = format!("Incident #{} on {}. Open AVT to review it.", i.i("id"), i.or_str("asset", "an unknown device"));
        notify(&format!("{}: {}", sev.to_uppercase(), i.s("title")), &body, if urgent { "urgent" } else { "high" }, if urgent { "rotating_light" } else { "warning" });
    }
    Ok(())
}
/// A new work order waits for a person: tell the phone.
pub fn order_made(o: &Value) {
    if ntfy().is_ok_and(|c| !c.has("orders") || c.t("orders")) {
        let text = format!("Work order #{} for the {}: {}. {} step(s) wait for a person to approve.", o.i("id"), o.s("team_name"), o.s("title"), o.arr("steps").len());
        std::thread::spawn(move || notify("Approval needed", &text, "high", "raised_hand"));
    }
}
fn pair_new() -> R {
    let (who, uid) = user_name();
    let code: String = (0..8).map(|_| *choice(b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789") as char).collect();
    x!("DELETE FROM phone_pair WHERE expires<? OR used IS NOT NULL", now())?;
    x!("INSERT INTO phone_pair(code_hash,uid,uname,created,expires) VALUES(?,?,?,?,?)", sha256(&code), uid, who, now(), now() + 600.0)?;
    note("phone.pair.code", &who, json!({}), "ok");
    Ok(json!({"code": code, "expires": now() + 600.0, "base": or_s(ntfy()?.g("base")), "note": "The code works once, for 10 minutes. Open the phone address on a phone on the same network (or your own VPN) and type the code."}))
}
fn pair_claim(d: &Value, ip: &str) -> R<(String, Value)> {
    if !auth::rate(&format!("phonepair:{ip}"), 10, 300.0) {
        return Err(Ex::perm("Too many tries. Wait a few minutes."));
    }
    let code: String = or_s(d.g("code")).to_uppercase().chars().filter(|c| c.is_ascii_uppercase() || c.is_ascii_digit()).collect();
    let Some(r) = q1!("SELECT * FROM phone_pair WHERE code_hash=? AND used IS NULL AND expires>?", sha256(code), now())? else {
        note("phone.pair", ip, json!({"why": "bad or expired code"}), "denied");
        return Err(Ex::perm("That code is wrong or has expired. Make a new one in AVT, Settings, Phone."));
    };
    x!("UPDATE phone_pair SET used=? WHERE code_hash=?", now(), r.g("code_hash"))?;
    let (token, asked) = (token_urlsafe(32), d.or_str("name", "Phone"));
    let name = rx!(r"[^\w .'-]").replace_all(&asked, "");
    let name = if name.is_empty() { "Phone" } else { cut(&name, 40) };
    let id = x!("INSERT INTO phone_devices(name,uid,uname,token_hash,created,last,expires) VALUES(?,?,?,?,?,?,?)", name, r.g("uid"), r.g("uname"), sha256(&token), now(), now(), now() + 30.0 * 86400.0)?;
    note("phone.pair", name, json!({"device": id, "for_user": r.g("uname")}), "ok");
    Ok((token, json!({"ok": true, "name": name, "user": r.g("uname")})))
}
fn phones() -> R {
    let t = now();
    let l: Vec<Value> = q!("SELECT * FROM phone_devices ORDER BY id DESC")?.iter().map(|r| json!({"id": r.g("id"), "name": r.g("name"), "user": r.g("uname"), "created": r.g("created"), "last": r.g("last"), "expires": r.g("expires"), "active": !r.t("revoked") && r.f("expires") > t})).collect();
    let c = core::cfg();
    Ok(json!({"items": l, "alerts": ntfy_public()?, "host": c.host, "port": c.port}))
}
/// The paired phone a request comes from, by its cookie
fn device(h: &Req) -> R<Option<Value>> {
    let token = h.h("Cookie").split(';').filter_map(|p| p.trim().split_once('=')).find(|c| c.0 == "avt_phone").map_or("", |c| c.1);
    if token.is_empty() {
        return Ok(None);
    }
    let r = q1!("SELECT * FROM phone_devices WHERE token_hash=? AND revoked IS NULL AND expires>?", sha256(token), now())?;
    if let Some(d) = &r {
        x!("UPDATE phone_devices SET last=? WHERE id=?", now(), d.g("id"))?;
    }
    Ok(r)
}
/// The account the phone was paired by, which must still be active, and whether it may approve. Without accounts AVT is single-user.
fn phone_user(dev: &Value) -> R<(Option<Value>, bool)> {
    if !auth::enabled() {
        return Ok((None, true));
    }
    let u = auth::user(dev.s("uid"))?.filter(|u| u.s("status").eq_ignore_ascii_case("ACTIVE"));
    let can = u.as_ref().is_some_and(|u| auth::has_perm("response.approve", u));
    Ok((u, can))
}
fn feed(dev: &Value) -> R {
    let (u, can) = phone_user(dev)?;
    if u.is_none() && !can {
        return Err(Ex::perm("The account this phone belongs to is no longer active."));
    }
    let inc = q!("SELECT i.id, i.title, i.sev, i.status, i.ts, a.name asset FROM incidents i LEFT JOIN assets a ON a.id=i.asset_id WHERE i.status!='resolved' AND i.sev IN ('critical','high') ORDER BY CASE i.sev WHEN 'critical' THEN 0 ELSE 1 END, i.ts DESC LIMIT 15")?;
    let step = |s: &Value| json!({"text": s.g("text"), "choices": s.g("choices")});
    let waiting = if can { team::approvals()? } else { json!({}) };
    let orders: Vec<Value> = waiting.arr("waiting").iter().map(|o| json!({"id": o.g("id"), "oid": o.g("oid"), "title": o.g("title"), "team": o.g("team_name"), "ts": o.g("ts"), "steps": o.arr("steps").iter().map(step).collect::<Vec<_>>()})).collect();
    let m = nextgen::mood().unwrap_or(json!({"mood": "calm", "label": "All calm"}));
    Ok(json!({"device": dev.g("name"), "user": dev.g("uname"), "can_approve": can, "incidents": inc, "orders": orders, "mood": m.g("mood"), "label": m.g("label"), "now": now()}))
}
fn decide(dev: &Value, d: &Value) -> R {
    let ((u, can), id) = (phone_user(dev)?, pystr(d.g("id")));
    if !can {
        note("phone.decide", &format!("order {id}"), json!({"device": dev.g("name")}), "denied");
        return Err(Ex::perm("This phone's account may not approve work orders."));
    }
    ctx(|c| c.user = u.map(Arc::new));
    note("phone.decide", &format!("order {id}"), json!({"device": dev.g("name"), "ok": d.t("ok")}), "ok");
    let pick: Map<String, Value> = d.g("pick").as_object().into_iter().flatten().filter(|p| is_digits(p.0)).map(|(k, v)| (k.clone(), v.clone())).collect();
    twin::decide_order(&id, d.t("ok"), &pick.into())
}
pub fn is_phone(p: &str) -> bool {
    matches!(p, "/m" | "/js/m-phone.js") || p.starts_with("/api/m/")
}
/// The phone page and its API check their own device token; the login does not apply to them.
pub fn phone_routes(h: &Req, m: &str, p: &str, d: &Value) -> Routed {
    if !is_phone(p) || p == "/js/m-phone.js" {
        return Ok(None);
    }
    ctx(|c| c.user = None);
    if (m, p) == ("GET", "/m") {
        return ok(Reply::bytes(std::fs::read(db::BASE.join("web/m.html"))?, "text/html"));
    }
    if (m, p) == ("POST", "/api/m/pair") {
        let (token, out) = pair_claim(d, &h.ip)?;
        return ok(Reply::from(out).with("Set-Cookie", format!("avt_phone={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}", 30 * 86400)));
    }
    if let Some(dev) = device(h)? {
        if h.h("X-AVT-Phone") != "1" {
            return Err(Ex::perm("Refused: missing phone header."));
        }
        match (m, p) {
            ("GET", "/api/m/feed") => return ok(feed(&dev)?),
            ("POST", "/api/m/decide") => return ok(decide(&dev, d)?),
            ("POST", "/api/m/forget") => {
                x!("UPDATE phone_devices SET revoked=? WHERE id=?", now(), dev.g("id"))?;
                note("phone.revoke", dev.s("name"), json!({"by": "phone"}), "ok");
                return ok(Reply::from(json!({"ok": true})).with("Set-Cookie", "avt_phone=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"));
            }
            _ => {}
        }
    }
    if p.starts_with("/api/m/") {
        return Err(Ex::perm("This phone is not paired, or its pairing was removed. Pair it again from AVT, Settings, Phone."));
    }
    Ok(None)
}

// ======================================================================== 5. attacker dossiers
fn attackers(days: &Value) -> R {
    let since = now() - int(days)?.clamp(1, 365) as f64 * 86400.0;
    let mut all = IndexMap::<String, Value>::new();
    // false when the address is one of ours
    let mut bump = |ip: &str, ts: f64, last: f64, kind: &str, n: i64, sev: &str| {
        if !outside(ip) {
            return;
        }
        let a = all.entry(ip.into()).or_insert_with(|| json!({"ip": ip, "first": ts, "last": ts, "incidents": 0, "honeypot": 0, "sensor": 0, "sev": "low"}));
        let sev = if weight(sev) > weight(a.s("sev")) { sev.to_string() } else { a.s("sev").into() };
        a.merge(&json!({"first": a.f("first").min(ts), "last": a.f("last").max(last), kind: a.i(kind) + n, "sev": sev}));
    };
    for r in q!("SELECT ts, sev, evidence FROM incidents WHERE ts>=?", since)? {
        for ip in addresses(r.s("evidence")).collect::<IndexSet<_>>() {
            bump(ip, r.f("ts"), r.f("ts"), "incidents", 1, r.s("sev"));
        }
    }
    for r in q!("SELECT src_ip, MIN(ts) f, MAX(ts) l, COUNT(*) n FROM honey_hits WHERE ts>=? GROUP BY src_ip", since).unwrap_or_default() {
        bump(r.s("src_ip"), r.f("f"), r.f("l"), "honeypot", r.i("n"), "high");
    }
    for r in q!("SELECT src_ip, MIN(ts) f, MAX(ts) l, COUNT(*) n, MAX(CASE sev WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END) s FROM conn_events WHERE ts>=? AND src_ip!='' GROUP BY src_ip", since).unwrap_or_default() {
        bump(r.s("src_ip"), r.f("f"), r.f("l"), "sensor", r.i("n"), level(r.i("s")));
    }
    let blocked: HashSet<String> = q!("SELECT ip FROM blocklist")?.iter().map(|r| r.s("ip").into()).collect();
    let mut out: Vec<Value> = all.into_values().collect();
    for a in &mut out {
        let (pl, off) = (place(a.s("ip")), blocked.contains(a.s("ip")));
        let score = weight(a.s("sev")) * 20 + (a.i("incidents") * 6).min(30) + (a.i("honeypot") * 2).min(20) + a.i("sensor").min(10) + if off { 0 } else { 10 };
        a.merge(&json!({"blocked": off, "place": pl.g("place"), "real_place": pl.g("real"), "score": score}));
    }
    out.sort_by_key(|a| -a.i("score"));
    let total = out.len();
    out.truncate(200);
    Ok(json!({"days": days, "items": out, "total": total}))
}
fn level(n: i64) -> &'static str {
    match n {
        4 => "critical",
        3 => "high",
        2 => "medium",
        _ => "low",
    }
}
fn dossier(ip: &Value) -> R {
    let ip = or_s(ip);
    let ip = ip.trim();
    ipaddr::ip(ip).map_err(|_| Ex::value("Enter an IP address."))?;
    let like = format!("%{ip}%");
    let mut incs = q!("SELECT i.id, i.ts, i.updated, i.title, i.sev, i.status, i.mitre, i.tactic, i.evidence, a.name asset, a.id aid FROM incidents i LEFT JOIN assets a ON a.id=i.asset_id WHERE i.evidence LIKE ? ORDER BY i.ts", like)?;
    incs.retain(|r| addresses(r.s("evidence")).any(|a| a == ip));
    let logs = q!("SELECT l.ts, l.msg, a.name asset FROM logs l LEFT JOIN assets a ON a.id=l.asset_id WHERE l.msg LIKE ? ORDER BY l.id DESC LIMIT 400", like)?;
    let honey = q!("SELECT ts, service, port, detail, user, pw_mask, ua FROM honey_hits WHERE src_ip=? ORDER BY id DESC LIMIT 400", ip).unwrap_or_default();
    let sens = q!("SELECT ts, sev, sig, dst_ip, dst_port, proto FROM conn_events WHERE src_ip=? OR dst_ip=? ORDER BY id DESC LIMIT 400", ip, ip).unwrap_or_default();
    let times: Vec<f64> = incs.iter().chain(&logs).chain(&honey).chain(&sens).map(|r| r.f("ts")).collect();
    let (Some(first), Some(last)) = (least(times.iter().copied()), most(times.iter().copied())) else {
        return Ok(json!({"ip": ip, "found": false, "note": "AVT has no record of this address."}));
    };
    let mut hours = [0; 24];
    times.iter().for_each(|t| hours[hour(*t) as usize] += 1);
    let join = |l: &[Value], k: &str| l.iter().map(|r| r.s(k)).collect::<Vec<_>>().join(" ");
    let (evidence, lines) = (join(&incs, "evidence"), join(&logs, "msg"));
    let text = format!("{evidence} {lines} {} {} {}", join(&honey, "detail"), join(&honey, "ua"), join(&sens, "sig")).to_lowercase();
    static TOOLS: LazyLock<Vec<(&str, regex::Regex)>> = LazyLock::new(|| T.arr("TOOLS").iter().map(|t| (t[0].as_str().unwrap(), regex::Regex::new(t[1].as_str().unwrap()).unwrap())).collect());
    let tools: Vec<&str> = TOOLS.iter().filter(|t| t.1.is_match(&text)).map(|t| t.0).collect();
    let mut tech: Vec<Value> = vec![];
    for r in incs.iter().filter(|r| r.t("mitre")) {
        if !tech.iter().any(|t| t.g("mitre") == r.g("mitre")) {
            tech.push(json!({"mitre": r.g("mitre"), "tactic": r.g("tactic"), "first": r.g("ts")}));
        }
    }
    let tac = nextgen::tactics();
    let step = |name: &str| tac.iter().position(|t| *t == name);
    let far = tech.iter().filter_map(|t| step(t.s("tactic"))).max();
    let mut targets = IndexMap::<String, Value>::new();
    for r in incs.iter().filter(|r| r.t("asset")) {
        let t = targets.entry(r.s("asset").into()).or_insert_with(|| json!({"name": r.g("asset"), "id": r.g("aid"), "incidents": 0}));
        t.put("incidents", t.i("incidents") + 1);
    }
    for r in sens.iter().filter(|r| r.t("dst_ip") && r.s("dst_ip") != ip) {
        targets.entry(r.s("dst_ip").into()).or_insert_with(|| json!({"name": r.g("dst_ip"), "id": null, "incidents": 0}));
    }
    let (mut users, mut services) = (IndexMap::<String, i64>::new(), IndexMap::<String, i64>::new());
    for r in &honey {
        if r.t("user") {
            *users.entry(r.s("user").into()).or_default() += 1;
        }
        *services.entry(pystr(r.g("service"))).or_default() += 1;
    }
    let tried = regex::RegexBuilder::new(&format!(r"(?:for|user[= ])\s*([A-Za-z0-9_.\-]{{2,32}})\s+from\s+{}", regex::escape(ip))).case_insensitive(true).build().map_err(|e| Ex::other("error", e.to_string()))?;
    for c in tried.captures_iter(&format!("{lines} {evidence}")) {
        *users.entry(c[1].into()).or_default() += 1;
    }
    for r in sens.iter().filter(|r| r.t("dst_port")) {
        *services.entry(format!("port {}", pystr(r.g("dst_port")))).or_default() += 1;
    }
    let ranked = |m: &IndexMap<String, i64>| {
        let mut l: Vec<(String, i64)> = m.iter().map(|(k, v)| (k.clone(), *v)).collect();
        l.sort_by_key(|e| -e.1);
        l.truncate(12);
        l
    };
    let mut rep = json!({});
    for r in q!("SELECT src, ts, data FROM ioc_cache WHERE value=?", ip).unwrap_or_default() {
        if let Ok(v) = loads(r.s("data")) {
            rep.put(r.s("src"), v);
        }
    }
    let blocked = q1!("SELECT 1 FROM blocklist WHERE ip=?", ip)?.is_some();
    let worst = incs.iter().map(|r| weight(r.s("sev"))).chain(honey.first().map(|_| 3)).chain(sens.iter().map(|r| if T.g("SEVW").has(r.s("sev")) { weight(r.s("sev")) } else { 1 })).max().unwrap_or(0);
    let (open, users) = (incs.iter().filter(|r| r.s("status") != "resolved").count(), ranked(&users));
    let mut next: Vec<String> = vec![];
    if !blocked {
        next.push("Block the address (Threat Hunt has a confirm button).".into());
    }
    if open > 0 {
        next.push(format!("{open} incident(s) from this address are still open."));
    }
    if step("Initial Access").is_some_and(|i| far >= Some(i)) {
        next.push("It got past initial access: check the targeted devices for persistence and stolen accounts.".into());
    }
    if !users.is_empty() {
        next.push(format!("Reset or watch the accounts it tried: {}.", users.iter().take(5).map(|u| u.0.as_str()).collect::<Vec<_>>().join(", ")));
    }
    let pl = place(ip);
    let list: Vec<Value> = incs.iter().rev().take(30).map(|r| json!({"id": r.g("id"), "ts": r.g("ts"), "title": r.g("title"), "sev": r.g("sev"), "status": r.g("status"), "asset": r.g("asset"), "mitre": r.g("mitre")})).collect();
    Ok(json!({"ip": ip, "found": true, "place": pl.g("place"), "real_place": pl.g("real"), "first": first, "last": last, "dwell": last - first, "level": level(worst), "blocked": blocked,
        "counts": {"incidents": incs.len(), "log_lines": logs.len(), "honeypot": honey.len(), "sensor": sens.len()}, "incidents": list, "techniques": tech, "furthest": far.map(|f| tac[f]), "stage": far.map_or(0, |f| f + 1), "stages": tac.len(), "tools": tools,
        "targets": targets.into_values().take(20).collect::<Vec<_>>(), "accounts": users, "services": ranked(&services), "hours": hours, "reputation": rep, "next": next, "simulated": plus::get().t("demo") && !public(ip),
        "note": "Built only from AVT's records. Tools are recognised from names in logs and user agents; a name can be faked. Places are approximate."}))
}

// ======================================================================== 6. ATT&CK coverage (purple team)
/// "T1046 Network Service Discovery" as its id and its name
fn technique(m: &str) -> Option<(String, String)> {
    let c = rx!(r"\A(T\d{4}(?:\.\d{3})?)\s*(.*)").captures(m.trim())?;
    Some((c[1].into(), if c[2].is_empty() { "Technique".into() } else { c[2].into() }))
}
struct Detection {
    id: String,
    name: String,
    tech: String,
    tname: String,
    tactic: String,
    source: &'static str,
    fired: i64,
    blind: bool,
}
/// Every detection AVT has, with its technique and whether it ever fired
fn detections() -> R<Vec<Detection>> {
    let drift = nextgen::drift(&json!(365)).unwrap_or(json!({}));
    let blind: HashSet<&str> = drift.arr("rules").iter().filter(|r| r.s("state") == "blind").map(|r| r.s("rule")).collect();
    let counts = |sql: &str| -> R<Vec<(String, i64)>> { Ok(db::query(sql, vec![])?.iter().map(|r| (r.s("k").into(), r.i("n"))).collect()) };
    let of = |l: &[(String, i64)], id: &str| l.iter().filter(|r| r.0 == id).map(|r| r.1).sum::<i64>();
    let mut out = vec![];
    let mut add = |id: &str, name: &str, mitre: &str, tactic: &str, source, fired| {
        if let Some((tech, tname)) = technique(mitre) {
            out.push(Detection { id: id.into(), name: name.into(), tech, tname, tactic: tactic.into(), source, fired, blind: source != "Cloud" && blind.contains(id) });
        }
    };
    let fired = counts("SELECT rule k, COUNT(*) n FROM incidents GROUP BY rule")?;
    for r in core::RULES.iter() {
        add(&r.id, &r.name, &r.mitre, &r.tactic, "AVT", of(&fired, &r.id));
    }
    if let Ok(fired) = counts("SELECT sig k, COUNT(*) n FROM conn_events WHERE kind='windows' GROUP BY sig") {
        for r in winpack::rules() {
            add(r.s("id"), r.s("name"), r.s("mitre"), r.s("tactic"), "Windows pack", fired.iter().filter(|f| f.0.contains(r.s("name"))).map(|f| f.1).sum());
        }
    }
    if let Ok(fired) = counts(r"SELECT kind k, COUNT(*) n FROM conn_events WHERE kind LIKE 'aws\_%' ESCAPE '\' OR kind LIKE 'az\_%' ESCAPE '\' GROUP BY kind") {
        for r in cloud::rule_list() {
            let f = |i: usize| r[i].as_str().unwrap_or("");
            add(f(0), f(1), f(2), f(3), "Cloud", of(&fired, f(0)));
        }
    }
    Ok(out)
}
/// Is t the technique p, or one of its sub-techniques?
fn within(t: &str, p: &str) -> bool {
    t.strip_prefix(p).is_some_and(|r| r.is_empty() || r.starts_with('.'))
}
fn percent(n: i64, of: i64) -> i64 {
    if of > 0 { round0(100.0 * n as f64 / of as f64) } else { 0 }
}
fn coverage() -> R {
    let (rules, tests) = (detections()?, purple_tests()?);
    let good = tests.iter().filter(|t| matches!(t.s("result"), "detected" | "partly detected"));
    let passed: HashSet<String> = good.flat_map(|t| t.arr("fired")).filter_map(|id| technique(&core::rule(id.as_str()?).ok()?.mitre)).map(|t| t.0).collect();
    let catalog: Vec<(&str, Vec<(&str, &str)>)> = T.arr("CATALOG").iter().map(|c| (c[0].as_str().unwrap(), c[1].as_array().unwrap().iter().map(|t| (t[0].as_str().unwrap(), t[1].as_str().unwrap())).collect())).collect();
    let known: HashSet<&str> = catalog.iter().flat_map(|c| &c.1).map(|t| t.0).collect();
    let (mut matrix, mut tot) = (vec![], [0; 3]);
    for (tactic, list) in &catalog {
        let more: BTreeMap<&str, &str> = rules.iter().filter(|r| r.tactic == *tactic && !known.contains(r.tech.as_str())).map(|r| (r.tech.as_str(), r.tname.as_str())).collect();
        let (mut cells, mut n) = (vec![], [0; 3]);
        for (t, name) in list.iter().copied().chain(more) {
            let rs: Vec<&Detection> = rules.iter().filter(|r| within(&r.tech, t) || within(t, &r.tech)).collect();
            // a broader parent rule covers it, but only its own rules prove it
            let proven = rs.iter().any(|r| within(&r.tech, t) && r.fired > 0) || passed.iter().any(|p| within(p, t));
            let state = if rs.is_empty() { "gap" } else if proven { "proven" } else if rs.iter().all(|r| r.blind) { "blind" } else { "rule" };
            n = [n[0] + 1, n[1] + !rs.is_empty() as i64, n[2] + (state == "proven") as i64];
            cells.push(json!({"id": t, "name": name, "state": state, "rules": rs.iter().take(6).map(|r| json!({"id": r.id, "name": r.name, "source": r.source, "fired": r.fired})).collect::<Vec<_>>()}));
        }
        (0..3).for_each(|k| tot[k] += n[k]);
        matrix.push(json!({"tactic": tactic, "cells": cells, "total": n[0], "covered": n[1], "proven": n[2], "pct": percent(n[1], n[0])}));
    }
    let atlas: Vec<Value> = core::RULES.iter().filter(|r| r.mitre.contains("ATLAS")).map(|r| json!({"id": r.id, "name": r.name})).collect();
    let runnable: Vec<Value> = T.g("PURPLE").as_object().unwrap().iter().filter_map(|(k, v)| Some(json!({"id": k, "name": core::scenario(k).ok()?[0], "rules": v}))).collect();
    Ok(json!({"matrix": matrix, "totals": {"techniques": tot[0], "covered": tot[1], "proven": tot[2], "pct": percent(tot[1], tot[0]), "proven_pct": percent(tot[2], tot[0])}, "rules": rules.len(), "atlas": atlas, "tests": &tests[..tests.len().min(20)], "runnable": runnable,
        "note": "Common ATT&CK Enterprise techniques (a subset), each shown under one tactic, plus every technique an AVT rule maps to. 'Proven' means a rule for it has fired at least once (including drills and sample data) or passed a purple-team test here."}))
}
fn purple_tests() -> R<Vec<Value>> {
    let mut l = q!("SELECT * FROM purple_tests ORDER BY id DESC LIMIT 50")?;
    for r in &mut l {
        let (expected, fired) = (loads(r.s("expected"))?, loads(&r.or_str("fired", "[]"))?);
        r.merge(&json!({"expected": expected, "fired": fired}));
    }
    Ok(l)
}
fn purple_run(scenario: &str) -> R {
    let expected = T.g("PURPLE").g(scenario);
    if expected.is_null() || core::scenario(scenario).is_err() {
        bail!("Pick one of the purple-team tests.");
    }
    let start = now();
    sec::drill(scenario, &Value::Null, "fast")?;
    let id = x!("INSERT INTO purple_tests(ts,scenario,expected,fired,result,by) VALUES(?,?,?,?,?,?)", start, scenario, dumps(expected), "[]", "running", user_name().0)?;
    note("purple.run", scenario, json!({"test": id}), "ok");
    std::thread::spawn(move || -> R<()> {
        let want: BTreeSet<&str> = expected.as_array().into_iter().flatten().filter_map(|r| r.as_str()).collect();
        let (mut got, end) = (BTreeSet::<&str>::new(), now() + 75.0);
        while now() < end && got != want {
            sleep(1.5);
            let seen = q!("SELECT rule FROM incidents WHERE ts>=? OR updated>=?", start - 1.0, start - 1.0)?;
            got = want.iter().copied().filter(|w| seen.iter().any(|r| r.s("rule") == *w)).collect();
        }
        let result = if got == want { "detected" } else if got.is_empty() { "missed" } else { "partly detected" };
        x!("UPDATE purple_tests SET fired=?, result=?, done=? WHERE id=?", dumps(&json!(got)), result, now(), id)?;
        push("purple", &json!({"id": id, "result": result}));
        Ok(())
    });
    Ok(json!({"id": id, "scenario": scenario, "expected": expected, "result": "running", "note": "The drill sends simulated attack lines to a sample or chosen device. AVT checks for 75 seconds whether every expected rule fires."}))
}

// ======================================================================== routes
pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x"]) || s.len() < 3 {
        return Ok(None);
    }
    let arg = s.get(3).map_or(Value::Null, |a| json!(a));
    let a = arg.as_str().unwrap_or("");
    let or = |k: &str, other: &Value| if d.t(k) { d.g(k).clone() } else { other.clone() };
    ok(match (s[2], m, a) {
        ("replay", "GET", _) => replay(&or("id", &arg))?,
        ("ctf", "GET", "") => training::list()?,
        ("ctf", "GET", _) => training::get(&arg)?,
        ("ctf", _, "start") => training::begin(d.s("scenario"))?,
        ("ctf", _, _) if !a.is_empty() && s.get(4) == Some(&"answer") => training::answer(&arg, d.s("q"), d.g("answer"), d.t("hint"))?,
        ("ctf", _, _) if !a.is_empty() && s.get(4) == Some(&"giveup") => training::give_up(&arg)?,
        ("incpdf", "GET", _) => {
            let iid = int(if a.is_empty() { d.g("id") } else { &arg })?;
            return ok(Reply::bytes(report_pdf(iid)?, "application/pdf").with("Content-Disposition", format!("attachment; filename=\"AVT-incident-{iid}.pdf\"")));
        }
        ("briefing", "GET", _) => {
            let mut b = briefing(&or("hours", &json!(12)))?;
            b.put("cfg", brief_cfg()?);
            b
        }
        ("briefing", ..) => brief_save(d)?,
        ("phone", "GET", _) => phones()?,
        ("phone", _, "pair") => pair_new()?,
        ("phone", _, "revoke") => {
            let id = int(d.g("id"))?;
            x!("UPDATE phone_devices SET revoked=? WHERE id=?", now(), id)?;
            note("phone.revoke", &format!("device {id}"), json!({}), "ok");
            phones()?
        }
        ("phone", _, "alerts") => ntfy_save(d)?,
        ("phone", _, "test") => ntfy_test()?,
        ("attackers", "GET", _) => attackers(&or("days", &json!(30)))?,
        ("dossier", "GET", _) => dossier(&or("ip", &arg))?,
        ("coverage", "GET", _) => coverage()?,
        ("purple", "GET", _) => json!({"items": purple_tests()?}),
        ("purple", ..) => purple_run(d.s("scenario"))?,
        _ => return Ok(None),
    })
}
