//! avt_ui.py: data for the overview, Threat intelligence and Reports pages, the map of where attacks came from, and the
//! page's own files. Everything is read from AVT's own database.
use crate::http::{Reply, Routed, ok};
use crate::os::is_device;
use crate::py::*;
use crate::{bail, core, db, evidence, geo, ipaddr, net, ops, origin, plus, q, q1, qn, rx, sec};
use indexmap::IndexMap;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, Mutex};

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/ui.json")).unwrap());
pub const SEV: [&str; 4] = ["critical", "high", "medium", "low"];
pub fn rank(sev: &str) -> usize {
    SEV.iter().position(|s| *s == sev).unwrap_or(4)
}
fn series(rows: Vec<Value>, since: f64, step: f64, n: usize) -> Vec<i64> {
    let mut out = vec![0; n];
    for r in rows {
        let b = ((r.f("ts") - since) / step).floor();
        if b >= 0.0 && b < n as f64 {
            out[b as usize] += 1;
        }
    }
    out
}
fn window(hours: &Value) -> R<i64> {
    Ok(match if truthy(hours) { int(hours)? } else { 24 } {
        h @ (1 | 6 | 168) => h,
        _ => 24,
    })
}
fn timeline(hours: &Value) -> R {
    let hours = window(hours)?;
    let n = if hours <= 24 { 24 } else { 28 };
    let (span, t) = (hours as f64 * 3600.0, now());
    let (step, since) = (span / n as f64, t - span);
    let mut lines = json!({"crit": vec![0; n], "warn": vec![0; n], "other": vec![0; n]});
    for r in q!("SELECT CAST((ts-?)/? AS INTEGER) b, sev, COUNT(*) n FROM logs WHERE ts>=? GROUP BY b, sev", since, step, since)? {
        let b = r.i("b");
        if (0..n as i64).contains(&b) {
            let l = &mut lines[match r.s("sev") {
                k @ ("crit" | "warn") => k,
                _ => "other",
            }][b as usize];
            *l = (l.as_i64().unwrap() + r.i("n")).into();
        }
    }
    let inc = q!("SELECT ts, sev, title FROM incidents WHERE ts>=? ORDER BY ts", since)?;
    Ok(json!({"hours": hours, "start": since, "step": step, "n": n, "logs": lines, "incidents": inc[..inc.len().min(200)]}))
}
type Cache = HashMap<String, (f64, Arc<Value>)>;
/// The overview is the same for every viewer; many open dashboards share one result per 2 seconds.
fn overview_cached(hours: &Value) -> R {
    static OVC: LazyLock<Mutex<Cache>> = LazyLock::new(Default::default);
    let (k, t) = (pystr(hours), now());
    if let Some((_, v)) = OVC.lock().unwrap().get(&k).filter(|c| t - c.0 < 2.0) {
        return Ok((**v).clone());
    }
    let v = overview(hours)?;
    OVC.lock().unwrap().insert(k, (t, Arc::new(v.clone())));
    Ok(v)
}
fn sev_counts(rows: Vec<Value>) -> Value {
    let mut c = json!({"critical": 0, "high": 0, "medium": 0, "low": 0});
    for r in rows {
        c.put(r.s("sev"), r.g("n").clone());
    }
    c
}
fn overview(hours: &Value) -> R {
    let (t, st, s) = (now(), core::stats()?, plus::get());
    let (day, prev, hour, h, demo) = (t - 86400.0, t - 2.0 * 86400.0, t - 3600.0, window(hours)?, s.t("demo"));
    let sev = sev_counts(q!("SELECT sev, COUNT(*) n FROM incidents WHERE status!='resolved' GROUP BY sev")?);
    let threats = qn!("SELECT COUNT(*) n FROM incidents WHERE ts>=?", day)?;
    let threats_prev = qn!("SELECT COUNT(*) n FROM incidents WHERE ts>=? AND ts<?", prev, day)?;
    let m = q!("SELECT ts, cpu, mem, disk, devs, incs FROM metrics WHERE ts>=? ORDER BY ts", day)?;
    let m2: Vec<&Value> = m.iter().step_by((m.len() / 24).max(1)).collect();
    let m2 = &m2[m2.len().saturating_sub(24)..];
    let ag = ops::agents()?;
    let mut recent = q!("SELECT i.id,i.title,i.sev,i.status,i.ts,a.name device FROM incidents i LEFT JOIN assets a ON a.id=i.asset_id ORDER BY i.ts DESC LIMIT 6")?;
    let cfg = net::get();
    let sites = cfg.arr("sites").iter().filter(|s| !s.is_object() || s.t("block")).count();
    // detection performance from drills
    let dr = sec::drills()?;
    let det: Vec<f64> = dr.arr("items").iter().filter_map(|d| d.g("detect").as_f64()).collect();
    let ev = || -> R { Ok(json!({"items": qn!("SELECT COUNT(*) n FROM evidence")?, "ledger_ok": evidence::ledger_check()?.g("ok")})) };
    // topology: devices grouped by type
    let mut types: IndexMap<String, Value> = IndexMap::new();
    for a in q!("SELECT a.id,a.name,a.type,a.status,a.managed,(SELECT COUNT(*) FROM incidents i WHERE i.asset_id=a.id AND i.status!='resolved') inc FROM assets a")? {
        let ty = a.or_str("type", "Other");
        let g = types.entry(ty.clone()).or_insert_with(|| json!({"type": ty, "n": 0, "online": 0, "unknown": 0, "incidents": 0, "names": []}));
        for (k, v) in [("n", true), ("online", a.s("status") == "online"), ("unknown", a.g("managed") == 0), ("incidents", a.i("inc") > 0)] {
            g.put(k, g.i(k) + v as i64);
        }
        if g.arr("names").len() < 6 {
            g["names"].as_array_mut().unwrap().push(a.g("name").clone());
        }
    }
    let mut types: Vec<Value> = types.into_values().collect();
    types.sort_by_key(|g| -g.i("n"));
    types.truncate(9);
    let sev_h = sev_counts(q!("SELECT sev, COUNT(*) n FROM incidents WHERE ts>=? GROUP BY sev", t - h as f64 * 3600.0)?);
    for i in &mut recent {
        let l = series(q!("SELECT ts FROM logs WHERE ts>=? AND asset_id=(SELECT asset_id FROM incidents WHERE id=?)", hour, i.g("id"))?, hour, 300.0, 12);
        i.put("spark", l);
    }
    // A change is only shown against a real baseline: devices need a sample from the same time yesterday, threats need samples
    // for at least 80% of the day before, and neither may cross the moment the demo campus was switched on or off.
    let flip = if s.t("demo_changed") { float(s.g("demo_changed"))? } else { 0.0 };
    let near = q1!("SELECT ts, devs FROM metrics WHERE ts BETWEEN ? AND ? ORDER BY ABS(ts-?) LIMIT 1", day - 1800.0, day + 1800.0, day)?;
    let online_base = near.filter(|n| !n.g("devs").is_null() && n.f("ts") > flip).map_or(Value::Null, |n| n.g("devs").clone());
    let cover = qn!("SELECT COUNT(*) n FROM metrics WHERE ts>=? AND ts<?", prev, day)? as f64 * 30.0 / 86400.0;
    let base_ok = cover >= 0.8 && prev > flip;
    let why = if cover < 0.8 { Some("AVT has not recorded a full day before the last 24 hours yet") } else if prev <= flip { Some("sample data was switched on or off within the comparison period") } else { None };
    let last = m.last().unwrap_or(&Value::Null);
    let score = if st.t("open") { (100 - st.i("threat")).max(0) } else { 100 };
    let zero = |k: &str| m2.iter().map(|m| if m.t(k) { m.g(k).clone() } else { json!(0) }).collect::<Vec<_>>();
    Ok(json!({"now": t, "demo": demo, "org": or_s(s.g("org")), "version": plus::VERSION, "hours": h,
        "posture": {"score": score, "how": "100 minus AVT's threat score. The threat score adds 35 per open critical incident, 20 per high, 10 per medium, 4 per low, plus 5, up to 100."},
        "sev_range": sev_h, "map": attack_map(h, demo)?, "ti_map": ti_map(demo)?,
        "online_prev": online_base, "baseline": {"online": !online_base.is_null(), "threats": base_ok, "coverage": if cover >= 1.0 { json!(1) } else { json!(round(cover, 2)) }, "why": why},
        "activity": series(q!("SELECT ts FROM logs WHERE ts>=?", hour)?, hour, 300.0, 12),
        "kpi": {"open": st.g("open"), "critical": st.g("critical"), "devices": st.g("assets"), "online": st.g("online"), "unknown": st.g("unmanaged"), "isolated": st.g("isolated"), "threats": threats, "threats_prev": base_ok.then_some(threats_prev), "agents": ag.g("active"), "agents_total": ag.arr("items").len()},
        "spark": {"incidents": series(q!("SELECT ts FROM incidents WHERE ts>=?", day)?, day, 3600.0, 24), "online": zero("devs"), "open": zero("incs")},
        "sev": sev, "timeline": timeline(hours)?, "recent": recent,
        "ti": {"blocked_ips": qn!("SELECT COUNT(*) n FROM blocklist")?, "blocked_sites": sites, "lookups": plus::intel_all().len(), "feeds": 0, "note": "No outside threat-intelligence feed is connected. These numbers are what AVT itself blocked and looked up."},
        "detection": {"drills": dr.arr("items").len(), "detected": det.len(), "mttd": (!det.is_empty()).then(|| round(det.iter().sum::<f64>() / det.len() as f64, 1)), "accuracy": null, "false_positive": null, "lab": "not_built"},
        "verification": {"state": "not_built", "note": "The independent verification agent is the next planned phase."},
        "evidence": ev().unwrap_or(json!({"items": 0, "ledger_ok": null})),
        "health": {"cpu": last.g("cpu"), "mem": last.g("mem"), "disk": last.g("disk"), "at": last.g("ts"), "engine": net::engine()},
        "topology": types}))
}

// ------------------------------------------------------------------ map of where attacks came from
fn documentation(a: IpAddr) -> bool {
    matches!(a, IpAddr::V4(v) if matches!(v.octets(), [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _]))
}
pub fn is_doc(ip: &str) -> bool {
    ipaddr::ip(ip).is_ok_and(documentation)
}
/// Is this an outside address, or one of the documentation ranges the demo traffic uses?
pub fn public_or_doc(ip: &str) -> bool {
    ipaddr::ip(ip).is_ok_and(|a| documentation(a) || !(ipaddr::is_private(a) || a.is_loopback() || ipaddr::is_link_local(a) || a.is_multicast() || ipaddr::is_reserved(a)))
}
/// The addresses named in a text, each once
pub fn ips_once(t: &str) -> Vec<&str> {
    let mut l: Vec<&str> = vec![];
    for m in rx!(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b").find_iter(t) {
        if !l.contains(&m.as_str()) {
            l.push(m.as_str());
        }
    }
    l
}
fn listed(parts: [&Value; 3]) -> String {
    parts.into_iter().filter(|p| truthy(p)).map(pystr).collect::<Vec<_>>().join(", ")
}
/// Where an address is. Real location only from a lookup AVT already made or the offline database; demo addresses get a
/// clearly simulated place.
pub fn locate(ip: &str, demo: bool) -> Option<Value> {
    let mut g = plus::intel_cached(ip).g("geo").clone();
    if g.g("lat").is_null() {
        g = geo::offline(ip).unwrap_or(g);
    }
    if !g.g("lat").is_null() {
        let place = listed([g.g("city"), g.g("regionName"), g.g("country")]);
        return Some(json!({"lat": g.g("lat"), "lon": g.g("lon"), "city": g.g("city"), "region": g.g("regionName"), "country": g.g("country"), "cc": g.g("country_code"),
            "place": format!("{} (approximate)", if place.is_empty() { "Unknown place" } else { &place }), "real": true, "source": g.str_or("provider_label", "")}));
    }
    if !demo || !public_or_doc(ip) {
        return None;
    }
    let c = T.arr("DEMO_CITIES");
    let n = sha256(ip).chars().fold(0, |n, d| (n * 16 + d.to_digit(16).unwrap() as usize) % c.len()); // the whole hash as one number, modulo the list's length
    let c = &c[n];
    Some(json!({"lat": c[3], "lon": c[4], "city": c[0], "region": if truthy(&c[1]) { c[1].clone() } else { Value::Null }, "country": c[2], "place": format!("{} (simulated)", listed([&c[0], &c[1], &c[2]])), "real": false}))
}
fn home(demo: bool) -> Value {
    let cfg = net::get();
    let w = cfg.g("weather");
    if !w.g("lat").is_null() {
        return json!({"lat": w.g("lat"), "lon": w.g("lon"), "label": if w.t("label") { pystr(w.g("label")) } else { w.or_str("city", "AVT") }});
    }
    if demo { T.g("DEMO_HOME").clone() } else { Value::Null }
}
fn attack_map(hours: i64, demo: bool) -> R {
    let (mut pts, mut unl): (IndexMap<String, Value>, i64) = Default::default();
    for i in q!("SELECT id, title, sev, evidence, ts, rule FROM incidents WHERE ts>=? ORDER BY ts DESC LIMIT 300", now() - hours as f64 * 3600.0)? {
        for ip in ips_once(i.s("evidence")).into_iter().filter(|ip| public_or_doc(ip)) {
            let Some(mut loc) = locate(ip, demo) else {
                unl += 1;
                continue;
            };
            let key = format!("{:?}", (round(loc.f("lat"), 1), round(loc.f("lon"), 1)));
            let p = pts.entry(key).or_insert_with(|| {
                loc.merge(&json!({"ips": [], "incidents": [], "sev": i.g("sev")}));
                loc
            });
            if !p.arr("ips").iter().any(|v| v == ip) {
                p["ips"].as_array_mut().unwrap().push(ip.into());
            }
            if !p.arr("incidents").iter().any(|v| v.g("id") == i.g("id")) {
                let kind = core::rule(i.s("rule")).map_or(i.s("rule").to_string(), |r| r.name.clone());
                p["incidents"].as_array_mut().unwrap().push(json!({"id": i.g("id"), "title": i.g("title"), "sev": i.g("sev"), "kind": kind, "ts": i.g("ts")}));
            }
            if rank(i.s("sev")) < rank(p.s("sev")) {
                p.put("sev", i.g("sev").clone());
            }
        }
    }
    let mut points: Vec<Value> = pts.into_values().take(60).collect();
    origin::enhance_points(&mut points);
    Ok(json!({"home": home(demo), "points": points, "unlocated": unl}))
}
fn ti_map(demo: bool) -> R<Vec<Value>> {
    let mut ips: indexmap::IndexSet<String> = q!("SELECT ip FROM blocklist LIMIT 300")?.iter().map(|r| r.s("ip").to_string()).collect();
    ips.extend(plus::intel_all().into_iter().map(|i| i.0));
    Ok(ips.iter().filter(|ip| public_or_doc(ip)).filter_map(|ip| locate(ip, demo).map(|mut l| {
        l.put("ip", ip.as_str());
        l
    })).take(120).collect())
}

// ------------------------------------------------------------------ the page's own files
fn file(dir: &str, name: &str, good: &regex::Regex, types: &Value, age: &str) -> R<Reply> {
    let f = db::BASE.join("web").join(dir).join(name);
    let ext = f.extension().map_or(String::new(), |e| e.to_string_lossy().into_owned());
    let kind = if dir == "assets" { types.s(&format!(".{ext}")) } else if ext == dir { types.s(dir) } else { "" };
    if !good.is_match(name) || kind.is_empty() || is_device(name) || !f.is_file() {
        bail!("not found");
    }
    Ok(Reply::bytes(std::fs::read(f)?, kind).with("Cache-Control", age))
}
fn threat_intel() -> R {
    let hits = q!("SELECT rule, COUNT(*) n FROM incidents GROUP BY rule")?;
    let rules: Vec<Value> = core::RULES.iter().map(|r| json!({"id": r.id, "name": r.name, "mitre": r.mitre, "tactic": r.tactic, "sev": r.sev, "fired": hits.iter().find(|h| h.s("rule") == r.id).map_or(0, |h| h.i("n"))})).collect();
    let mut l: Vec<Value> = plus::intel_all().into_iter().map(|i| i.1).collect();
    l.sort_by(|a, b| b.f("at").total_cmp(&a.f("at")));
    let lookups: Vec<Value> = l.iter().take(40).map(|d| json!({"ip": d.g("ip"), "scope": d.g("scope"), "verdict": d.str_or("verdict", ""), "country": d.g("geo").g("country"), "isp": d.g("geo").g("isp"), "at": d.g("at")})).collect();
    let feeds: Vec<Value> = [("AbuseIPDB", "Planned adapter; needs a free API key."), ("VirusTotal", "Planned adapter; needs an API key."), ("AlienVault OTX", "Planned adapter; needs an API key.")].iter().map(|(n, h)| json!({"name": n, "state": "not connected", "how": h})).collect();
    Ok(json!({"rules": rules, "blocked": q!("SELECT ip, ts FROM blocklist ORDER BY ts DESC LIMIT 100")?, "lookups": lookups, "feeds": feeds}))
}
fn reports() -> R {
    let mut l = q!("SELECT i.id,i.title,i.sev,i.status,i.ts,a.name device FROM incidents i LEFT JOIN assets a ON a.id=i.asset_id ORDER BY i.ts DESC LIMIT 100")?;
    for r in &mut l {
        let n = qn!("SELECT COUNT(*) n FROM evidence WHERE incident_id=?", r.g("id"))?;
        r.put("evidence", n);
    }
    Ok(json!({"incidents": l}))
}

pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if m != "GET" {
        return Ok(None);
    }
    match s {
        ["assets", name] => return ok(file("assets", name, rx!(r"\A[\w.-]+\z"), T.g("ATYPES"), "private, max-age=86400")?),
        [dir @ ("js" | "css"), name] => return ok(file(dir, name, rx!(r"\A[A-Za-z0-9][A-Za-z0-9.-]{0,60}\z"), T.g("CODE"), "private, max-age=3600")?),
        ["api", "x", _, ..] => {}
        _ => return Ok(None),
    }
    ok(match s[2] {
        "overview" => overview_cached(if d.t("hours") { d.g("hours") } else { &Value::Null })?,
        "timeline" => timeline(&s.get(3).map_or(Value::Null, |h| json!(h)))?,
        "ti" => threat_intel()?,
        "worldmap" => T.g("WORLD").clone(),
        "reports" => reports()?,
        _ => return Ok(None),
    })
}
