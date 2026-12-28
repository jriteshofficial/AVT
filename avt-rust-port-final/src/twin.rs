//! avt_twin.py: attack graph, exposure scores, threat prediction, explainable investigation, digital twin simulations,
//! emergency stop and the AI guardian. Everything here is computed from what AVT has recorded. Predictions are rule-based
//! estimates; simulations run on a copy of the graph and never touch the network.
use crate::core::{self, act_label, find_asset, ips_in};
use crate::http::{Routed, ok, push};
use crate::py::*;
use crate::{bail, net, plus, q, q1, qn, rx, sec, team, x};
use indexmap::IndexMap;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/twin.json")).unwrap());

pub fn init() -> R<()> {
    crate::db::script("CREATE TABLE IF NOT EXISTS twin_snap(id INTEGER PRIMARY KEY, ts REAL, label TEXT, nodes INTEGER, edges INTEGER, risk REAL, data TEXT);
CREATE TABLE IF NOT EXISTS twin_scn(id INTEGER PRIMARY KEY, ts REAL, name TEXT, kind TEXT, params TEXT);
CREATE TABLE IF NOT EXISTS twin_run(id INTEGER PRIMARY KEY, ts REAL, scn_id INTEGER, snap_id INTEGER, risk_before REAL, risk_after REAL, result TEXT);
CREATE TABLE IF NOT EXISTS agent_audit(id INTEGER PRIMARY KEY, ts REAL, agent TEXT, tool TEXT, input TEXT, outcome TEXT, flagged INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS agent_audit_i ON agent_audit(ts);
CREATE INDEX IF NOT EXISTS twin_run_i ON twin_run(ts);")
}
fn kv(k: &str) -> R {
    q1!("SELECT v FROM settings WHERE k=?", format!("twin_{k}"))?.map_or(Ok(Value::Null), |r| loads(r.s("v")))
}
fn kv_set(k: &str, v: &Value) -> R<()> {
    x!("INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)", format!("twin_{k}"), dumps(v)).map(drop)
}
fn crit(v: &str) -> f64 {
    T.g("CRIT").g(v).as_f64().unwrap_or(0.65)
}

// ------------------------------------------------------------------ the graph, built from recorded data
pub struct Graph {
    ts: f64,
    hours: i64,
    pub nodes: IndexMap<String, Value>,
    pub edges: Vec<Value>,
    incidents: Vec<Value>,
    logn: IndexMap<i64, i64>,
}
fn node(g: &mut Graph, id: &str, kind: &str, name: &str, more: Value) {
    let mut v = json!({"id": id, "kind": kind, "name": name});
    v.merge(&more);
    g.nodes.insert(id.into(), v);
}
fn edge(g: &mut Graph, a: &str, b: &str, kind: &str, why: &str) {
    g.edges.push(json!({"a": a, "b": b, "kind": kind, "why": why}));
}
pub fn build(hours: i64) -> R<Graph> {
    let t = now();
    let since = t - hours as f64 * 3600.0;
    let assets = q!("SELECT * FROM assets")?;
    let by_ip: HashMap<&str, i64> = assets.iter().filter(|a| a.t("ip")).map(|a| (a.s("ip"), a.i("id"))).collect();
    let known: HashSet<i64> = assets.iter().map(|a| a.i("id")).collect();
    let mut ports: HashMap<i64, Vec<i64>> = HashMap::new();
    for r in q!("SELECT * FROM ports ORDER BY port")? {
        ports.entry(r.i("asset_id")).or_default().push(r.i("port"));
    }
    let logn = q!("SELECT asset_id, COUNT(*) n FROM logs WHERE ts>=? AND sev IN ('warn','crit') GROUP BY asset_id", since)?.iter().map(|r| (r.i("asset_id"), r.i("n"))).collect();
    let mut incidents = q!("SELECT * FROM incidents WHERE status!='resolved' ORDER BY ts")?;
    for i in &mut incidents {
        let ev = loads_or(i.s("evidence"), json!([]));
        i.put("evidence", ev);
    }
    let mut g = Graph { ts: t, hours, nodes: IndexMap::new(), edges: vec![], incidents, logn };
    node(&mut g, "core", "core", "Core network", json!({}));
    for a in &assets {
        let d = if a.t("dept") { a.s("dept") } else { "No department" };
        let (seg, id) = (format!("d:{d}"), format!("a:{}", a.i("id")));
        if !g.nodes.contains_key(&seg) {
            node(&mut g, &seg, "segment", d, json!({}));
            edge(&mut g, &seg, "core", "routes", "departments reach each other through the core network (assumed)");
        }
        node(&mut g, &id, "asset", a.s("name"), json!({"asset_id": a.g("id"), "type": a.g("type"), "dept": d, "ip": a.g("ip"), "criticality": a.g("criticality"), "status": a.g("status"), "managed": a.t("managed"), "ports": ports.get(&a.i("id")).cloned().unwrap_or_default()}));
        edge(&mut g, &id, &seg, "in_segment", "device is in this department");
    }
    // observed communication: a log line about one device that names another device's address
    let mut seen = HashSet::new();
    for r in q!("SELECT id, asset_id, msg FROM logs WHERE ts>=? ORDER BY id DESC LIMIT 4000", since)? {
        let a = r.i("asset_id");
        for ip in ips_in(r.s("msg")) {
            if let Some(&b) = by_ip.get(ip).filter(|b| **b != a && known.contains(&a)) {
                if seen.insert((a, b)) {
                    edge(&mut g, &format!("a:{a}"), &format!("a:{b}"), "talked_to", &format!("log line #{} names {ip}", r.i("id")));
                }
            }
        }
    }
    for w in q!("SELECT user, mac, ip, ap FROM wifi WHERE online=1")? {
        let u = format!("u:{}", w.s("user"));
        if !g.nodes.contains_key(&u) {
            node(&mut g, &u, "user", w.s("user"), json!({}));
        }
        if w.t("ap") {
            let p = format!("p:{}", w.s("ap"));
            if !g.nodes.contains_key(&p) {
                node(&mut g, &p, "ap", w.s("ap"), json!({}));
                edge(&mut g, &p, "core", "routes", "access point uplink (assumed)");
            }
            edge(&mut g, &u, &p, "connected", &format!("Wi-Fi session of {}", w.s("user")));
        }
        if let Some(a) = by_ip.get(w.s("ip")) {
            edge(&mut g, &u, &format!("a:{a}"), "uses", "Wi-Fi session has this device's address");
        }
    }
    for i in g.incidents.clone().iter().filter(|i| known.contains(&i.i("asset_id"))) {
        let (n, id) = (i.i("id"), format!("i:{}", i.i("id")));
        node(&mut g, &id, "incident", i.s("title"), json!({"incident_id": n, "sev": i.g("sev"), "tactic": i.g("tactic"), "mitre": i.g("mitre"), "status": i.g("status"), "ts": i.g("ts")}));
        edge(&mut g, &id, &format!("a:{}", i.i("asset_id")), "affects", &format!("incident #{n}"));
        let ev = core::joined(i, "evidence");
        for ip in ips_in(&ev).into_iter().collect::<BTreeSet<_>>() {
            if !by_ip.contains_key(ip) {
                let x = format!("x:{ip}");
                if !g.nodes.contains_key(&x) {
                    node(&mut g, &x, "indicator", ip, json!({"blocked": q1!("SELECT 1 FROM blocklist WHERE ip=?", ip)?.is_some()}));
                }
                edge(&mut g, &x, &id, "seen_in", &format!("address in the evidence of incident #{n}"));
            }
        }
    }
    for h in q!("SELECT id,name,state FROM hub WHERE enabled=1").unwrap_or_default() {
        let id = format!("h:{}", h.i("id"));
        node(&mut g, &id, "system", h.s("name"), json!({"state": h.g("state")}));
        edge(&mut g, &id, "core", "depends", "connected system watched by AVT");
    }
    score(&mut g);
    Ok(g)
}
/// Exposure 0-100 per device, with the evidence for every point.
fn score(g: &mut Graph) {
    let mut by: HashMap<i64, Vec<&Value>> = HashMap::new();
    for i in &g.incidents {
        by.entry(i.i("asset_id")).or_default().push(i);
    }
    for n in g.nodes.values_mut().filter(|n| n.s("kind") == "asset") {
        let mut f = vec![];
        let mut e = 0;
        let mut add = |k: &str, p: i64, ev: String| {
            e += p;
            f.push(json!({"k": k, "points": p, "evidence": ev}));
        };
        for i in by.get(&n.i("asset_id")).into_iter().flatten() {
            add("Open incident", T.g("SEVP").g(i.s("sev")).as_i64().unwrap_or(10), format!("incident #{}: {} ({})", i.i("id"), i.s("title"), i.s("sev")));
        }
        let c = g.logn.get(&n.i("asset_id")).copied().unwrap_or(0);
        if c > 0 {
            add("Warnings in the logs", c.min(15), format!("{c} warning or critical log line(s) in the last {} hours", g.hours));
        }
        for p in n.arr("ports") {
            if let Some(r) = T.g("RISKY").g(&p.to_string()).as_array() {
                add("Risky open service", r[1].as_i64().unwrap(), format!("port {p} ({}) answered the last port check", pystr(&r[0])));
            }
        }
        if !n.t("managed") {
            add("Unknown device", 15, "the device is not in the managed inventory".into());
        }
        if rx!(i r"iot|camera|printer|sensor|tv|projector").is_match(n.s("type")) {
            add("Device type", 6, format!("{} devices are rarely patched", n.s("type")));
        }
        let mut e = e.min(100);
        if n.s("status") == "quarantined" {
            e = round0(e as f64 * 0.3);
            f.push(json!({"k": "Isolated", "points": 0, "evidence": "the device is isolated, so exposure counts for 30%"}));
        }
        let risk = round(e as f64 * crit(n.s("criticality")), 1);
        n.merge(&json!({"exposure": e, "factors": f, "risk": risk}));
    }
}
type Boost = HashMap<String, i64>;
type Near = IndexMap<usize, IndexMap<usize, f64>>;

/// Who can reach whom. cut = node ids taken out (isolated devices) or 'd:X' segments blocked from the core.
fn reach(g: &Graph, cut: &[String]) -> Near {
    let gone = |id: &str| cut.iter().any(|c| c == id);
    let mut nb = Near::new();
    let mut seg: IndexMap<&str, Vec<usize>> = IndexMap::new();
    for (i, (id, n)) in g.nodes.iter().enumerate() {
        if n.s("kind") == "asset" && !gone(id) && n.s("status") != "quarantined" {
            seg.entry(n.s("dept")).or_default().push(i);
        }
    }
    let mut add = |a: usize, b: usize, w: f64| {
        if a != b {
            let v = nb.entry(a).or_default().entry(b).or_insert(0.0);
            *v = v.max(w);
        }
    };
    for l in seg.values() {
        l.iter().for_each(|a| l.iter().for_each(|b| add(*a, *b, 0.5)));
    }
    let depts: Vec<&str> = seg.keys().copied().filter(|d| !gone(&format!("d:{d}"))).collect();
    for d1 in &depts {
        for d2 in depts.iter().filter(|d| *d != d1) {
            seg[*d1].iter().for_each(|a| seg[*d2].iter().for_each(|b| add(*a, *b, 0.12)));
        }
    }
    for e in g.edges.iter().filter(|e| e.s("kind") == "talked_to") {
        let (Some((ia, a, na)), Some((ib, b, nb))) = (g.nodes.get_full(e.s("a")), g.nodes.get_full(e.s("b"))) else { continue };
        let split = na.s("dept") != nb.s("dept") && (gone(&format!("d:{}", na.s("dept"))) || gone(&format!("d:{}", nb.s("dept"))));
        if na.s("status") != "quarantined" && nb.s("status") != "quarantined" && !split && !gone(a) && !gone(b) {
            add(ia, ib, 0.7);
            add(ib, ia, 0.7);
        }
    }
    nb
}
/// Deterministic propagation: chance each device is reached within a few steps if the origin is compromised.
pub fn spread(g: &Graph, origin: &str, cut: &[String], boost: &Boost) -> Vec<Value> {
    let nb = reach(g, cut);
    let Some(o) = g.nodes.get_index_of(origin) else { return vec![] };
    let mut p: IndexMap<usize, f64> = IndexMap::new();
    if !cut.iter().any(|c| c == origin) {
        p.insert(o, 1.0);
    }
    let mut path: HashMap<usize, Vec<usize>> = HashMap::from([(o, vec![o])]);
    let exposure: Vec<f64> = g.nodes.iter().map(|(id, n)| boost.get(id).map_or(n.f("exposure"), |b| *b as f64)).collect();
    for _ in 0..3 {
        let mut new = p.clone();
        for (a, pa) in &p {
            for (b, w) in nb.get(a).into_iter().flatten() {
                let step = pa * w * (0.25 + 0.75 * exposure[*b] / 100.0);
                let cur = new.get(b).copied().unwrap_or(0.0);
                let val = 1.0 - (1.0 - cur) * (1.0 - step);
                if val > cur + 1e-9 {
                    if step > 0.02 && !path.contains_key(b) {
                        let mut l = path.get(a).cloned().unwrap_or_else(|| vec![*a]);
                        l.push(*b);
                        path.insert(*b, l);
                    }
                    new.insert(*b, val);
                }
            }
        }
        p = new;
    }
    let mut out: Vec<Value> = p.iter().filter(|(k, v)| **k != o && **v >= 0.03).map(|(k, v)| {
        let (id, n) = g.nodes.get_index(*k).unwrap();
        json!({"id": id, "name": n.g("name"), "dept": n.g("dept"), "criticality": n.g("criticality"), "likelihood": round(*v, 3), "path": path.get(k).into_iter().flatten().map(|i| g.nodes[*i].g("name")).collect::<Vec<_>>()})
    }).collect();
    out.sort_by(|a, b| b.f("likelihood").total_cmp(&a.f("likelihood")));
    out
}
fn likely(r: &[Value], serious: bool) -> impl Iterator<Item = &Value> {
    r.iter().filter(move |i| i.f("likelihood") >= 0.15 && (!serious || matches!(i.s("criticality"), "critical" | "high")))
}
fn reached(r: &[Value], n: usize) -> Value {
    json!({"reached": r[..r.len().min(n)], "expected": if r.is_empty() { json!(0) } else { json!(round(r.iter().map(|i| i.f("likelihood")).sum(), 2)) }, "critical": likely(r, true).map(|i| i.g("name")).collect::<Vec<_>>(), "departments": likely(r, false).map(|i| i.s("dept")).collect::<BTreeSet<_>>()})
}
pub fn blast(g: &Graph, aid: i64) -> R {
    let o = format!("a:{aid}");
    let n = g.nodes.get(&o).ok_or_else(|| Ex::value("That device does not exist."))?;
    let mut v = json!({"origin": n.g("name")});
    v.merge(&reached(&spread(g, &o, &[], &Boost::new()), 40));
    v.put("assumptions", T.g("ASSUME").clone());
    Ok(v)
}
/// One number for before/after comparisons: device risk plus expected spread from every open incident.
fn total_risk(g: &Graph, cut: &[String], boost: &Boost) -> f64 {
    let base: f64 = g.nodes.iter().filter(|(id, n)| n.s("kind") == "asset" && !cut.contains(id)).map(|(id, n)| boost.get(id).map_or(n.f("exposure"), |b| *b as f64) * crit(n.s("criticality"))).sum();
    let mut sp = 0.0;
    let mut memo: HashMap<String, f64> = HashMap::new();
    for i in &g.incidents {
        let o = format!("a:{}", i.i("asset_id"));
        if g.nodes.contains_key(&o) && !cut.contains(&o) {
            sp += *memo.entry(o.clone()).or_insert_with(|| spread(g, &o, cut, boost).iter().map(|r| r.f("likelihood") * 60.0 * crit(r.s("criticality"))).sum());
        }
    }
    round(base + sp, 1)
}

// ------------------------------------------------------------------ prediction
/// Behaviour patterns worth a look: credential abuse and lateral movement indicators.
fn findings(g: &Graph) -> R<Vec<Value>> {
    let mut out = vec![];
    for r in q!("SELECT user, COUNT(DISTINCT mac) m, COUNT(DISTINCT ap) aps, GROUP_CONCAT(DISTINCT ap) names FROM wifi WHERE online=1 GROUP BY user HAVING m>1")? {
        out.push(json!({"kind": "credential", "sev": "warn", "title": format!("{} is online from {} devices at once", r.s("user"), r.i("m")), "evidence": [format!("Wi-Fi sessions open on: {}", pystr(r.g("names")))], "alt": "The user may own several devices (phone and laptop).", "confidence": if r.i("m") == 2 { 0.35 } else { 0.55 }, "uncertainty": 0.25}));
    }
    let mut fan: IndexMap<&str, Vec<&Value>> = IndexMap::new();
    for e in g.edges.iter().filter(|e| e.s("kind") == "talked_to") {
        fan.entry(e.s("a")).or_default().push(e.g("why"));
    }
    for (a, l) in fan.iter().filter(|(_, l)| l.len() >= 3) {
        out.push(json!({"kind": "lateral", "sev": "warn", "title": format!("{} appears in logs with {} other internal devices", g.nodes[*a].s("name"), l.len()), "evidence": l[..l.len().min(5)], "alt": "A server, scanner or management tool normally talks to many devices.", "confidence": (0.3 + 0.08 * l.len() as f64).min(0.7), "uncertainty": 0.2}));
    }
    Ok(out)
}
pub fn predict(hours: i64) -> R {
    let (g, t, none) = (build(hours)?, now(), Boost::new());
    let mut preds = vec![];
    for i in &g.incidents {
        let o = format!("a:{}", i.i("asset_id"));
        let Some(src) = g.nodes.get(&o) else { continue };
        let sp = spread(&g, &o, &[], &none);
        let twins: Vec<i64> = g.incidents.iter().filter(|j| j.i("asset_id") == i.i("asset_id")).map(|j| j.i("id")).collect();
        for step in T.g("NEXT").arr(i.s("tactic")).iter().take(3) {
            let (tactic, tech, looks) = (step[0].as_str().unwrap(), &step[1], step[2].as_str().unwrap());
            let ports: Vec<i64> = step[3].as_array().unwrap().iter().filter_map(|p| p.as_i64()).collect();
            let lateral = matches!(tactic, "Lateral Movement" | "Impact") && !sp.is_empty();
            let mut ev = vec![format!("incident #{}: {} ({}, {})", i.i("id"), i.s("title"), i.s("tactic"), i.s("mitre"))];
            ev.extend(i.arr("evidence").iter().take(2).map(|e| cut(&pystr(e), 160).to_string()));
            let (mut conf, mut why) = (0.35, vec![format!("{tactic} commonly follows {} in MITRE ATT&CK", i.s("tactic"))]);
            if twins.len() > 1 {
                conf += 0.15;
                why.push(format!("{} open incidents on the same device", twins.len()));
                ev.push(format!("other incidents on this device: {}", twins.iter().filter(|j| **j != i.i("id")).map(|j| format!("#{j}")).collect::<Vec<_>>().join(", ")));
            }
            let mut target = Value::Null;
            if lateral {
                let open = |r: &Value| -> Vec<i64> { g.nodes[r.s("id")].arr("ports").iter().filter_map(|p| p.as_i64()).filter(|p| ports.contains(p)).collect() };
                let w = |r: &Value| r.f("likelihood") * if open(r).is_empty() { 1.0 } else { 1.3 };
                let b = plus::first_max(&sp, |a, b| w(a) > w(b)).unwrap();
                let tn = &g.nodes[b.s("id")];
                target = json!({"id": tn.g("asset_id"), "name": tn.g("name"), "dept": tn.g("dept"), "path": b.g("path"), "reach": b.g("likelihood")});
                conf = conf * 0.6 + b.f("likelihood") * 0.5;
                let hit = open(b).iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ");
                if !hit.is_empty() {
                    conf += 0.1;
                    why.push(format!("{} has port {hit} open", tn.s("name")));
                    ev.push(format!("port check of {}: {hit} open", tn.s("name")));
                }
                if g.edges.iter().any(|e| e.s("kind") == "talked_to" && ((e.s("a") == o && e.g("b") == b.g("id")) || (e.s("b") == o && e.g("a") == b.g("id")))) {
                    conf += 0.15;
                    why.push("the two devices were seen talking".into());
                }
            }
            if src.s("status") == "quarantined" {
                conf -= 0.25;
                why.push(format!("{} is isolated, which makes this much less likely", src.s("name")));
            }
            if t - i.f("ts") > 6.0 * 3600.0 {
                conf -= 0.08;
                why.push("the incident is more than 6 hours old with no follow-up seen".into());
            }
            let conf = conf.clamp(0.05, 0.85);
            let unc = round((0.3 - 0.04 * ev.len() as f64).max(0.1), 2);
            let who = if target.is_null() { src } else { &target };
            let watch = format!("Watch the logs of {} for {looks}.", who.s("name"));
            preds.push(json!({"incident": i.g("id"), "source": {"id": src.g("asset_id"), "name": src.g("name"), "dept": src.g("dept")}, "tactic": tactic, "technique": tech, "looks_like": looks, "target": target,
                "confidence": round(conf, 2), "low": if conf > unc { json!(round(conf - unc, 2)) } else { json!(0) }, "high": if conf + unc < 1.0 { json!(round(conf + unc, 2)) } else { json!(1) }, "why": why, "evidence": ev, "assumptions": T.arr("ASSUME")[if lateral { 0 } else { 1 }..], "watch": watch}));
        }
    }
    preds.sort_by(|a, b| b.f("confidence").total_cmp(&a.f("confidence")));
    let mut assets: Vec<&Value> = g.nodes.values().filter(|n| n.s("kind") == "asset").collect();
    assets.sort_by(|a, b| b.f("risk").total_cmp(&a.f("risk")));
    let exposure: Vec<Value> = assets.iter().take(60).map(|n| json!({"id": n.g("asset_id"), "name": n.g("name"), "dept": n.g("dept"), "type": n.g("type"), "criticality": n.g("criticality"), "status": n.g("status"), "exposure": n.g("exposure"), "risk": n.g("risk"), "factors": n.g("factors")})).collect();
    let note = if preds.is_empty() { "No open incidents, so there is nothing to predict from. The exposure list shows where a problem would most likely start." } else { "Predictions describe what could plausibly happen next. They are not certain, and an empty list does not mean the network is safe." };
    Ok(json!({"ts": g.ts, "hours": hours, "predictions": preds[..preds.len().min(20)], "findings": findings(&g)?, "exposure": exposure, "risk": total_risk(&g, &[], &none), "note": note}))
}
fn graph(hours: i64) -> R {
    let g = build(hours)?;
    let counts: Map<String, Value> = ["asset", "segment", "user", "ap", "incident", "indicator", "system"].iter().map(|k| (k.to_string(), g.nodes.values().filter(|n| n.s("kind") == *k).count().into())).collect();
    let nodes: Vec<Value> = g.nodes.into_values().map(|mut n| {
        n.as_object_mut().unwrap().shift_remove("factors");
        n
    }).collect();
    Ok(json!({"ts": g.ts, "nodes": nodes, "edges": g.edges, "assumptions": T.g("ASSUME"), "counts": counts}))
}

// ------------------------------------------------------------------ explainable investigation
pub fn analyze(iid: i64) -> R {
    let i = core::inc(iid)?;
    let a = find_asset(i.g("asset_id"))?.unwrap_or(json!({}));
    let (g, rule) = (build(24)?, core::rule(i.s("rule")).ok());
    let logs = q!("SELECT id,ts,src,sev,msg FROM logs WHERE asset_id=? AND ts BETWEEN ? AND ? ORDER BY ts LIMIT 80", i.g("asset_id"), i.f("ts") - 1800.0, i.f("updated") + 1800.0)?;
    let is_hit = |l: &Value| rule.and_then(|r| r.re.as_ref()).is_some_and(|r| r.is_match(l.s("msg")));
    let hits: Vec<&Value> = logs.iter().filter(|l| is_hit(l)).collect();
    let mut chain: Vec<Value> = q!("SELECT id,ts,tactic,mitre,title,status FROM incidents WHERE asset_id=? ORDER BY ts", i.g("asset_id"))?;
    let rank = |c: &Value| T.arr("CHAIN").iter().position(|t| t == c.g("tactic")).unwrap_or(99);
    chain.sort_by(|a, b| (rank(a), a.f("ts")).partial_cmp(&(rank(b), b.f("ts"))).unwrap());
    let conf = 0.45 + (0.06 * hits.len() as f64).min(0.25) + if chain.len() > 1 { 0.1 } else { 0.0 } + if i.s("sev") == "critical" && !hits.is_empty() { 0.1 } else { 0.0 };
    let mut unc = vec![];
    if hits.is_empty() {
        unc.push("No stored log line matches the detection pattern any more (logs may have been trimmed), so the conclusion rests on the saved evidence only.");
    }
    if a.has("managed") && !a.t("managed") {
        unc.push("The device is not in the inventory, so its owner and normal behaviour are unknown.");
    }
    if logs.len() < 3 {
        unc.push("Very few log lines exist for this device around the incident.");
    }
    unc.push("AVT sees log lines and network presence only. It cannot see inside the device.");
    let aid = i.i("asset_id");
    let b = if g.nodes.contains_key(&format!("a:{aid}")) { blast(&g, aid)? } else { Value::Null };
    let name = pystr(i.g("asset"));
    let rule_name = rule.map_or(i.s("rule"), |r| &r.name);
    let evidence: Vec<Value> = i.arr("evidence").iter().take(10).enumerate().map(|(n, e)| json!({"ref": format!("saved evidence {}", n + 1), "text": cut(&pystr(e), 300)}))
        .chain(hits.iter().take(10).map(|l| json!({"ref": format!("log #{}", l.i("id")), "ts": l.g("ts"), "text": cut(l.s("msg"), 300)}))).collect();
    let timeline: Vec<Value> = logs[logs.len().saturating_sub(40)..].iter().map(|l| json!({"ref": format!("log #{}", l.i("id")), "ts": l.g("ts"), "sev": l.g("sev"), "src": l.g("src"), "text": cut(l.s("msg"), 200), "match": is_hit(l)})).collect();
    let why = if i.t("why") { i.s("why").to_string() } else { format!("The detection rule '{rule_name}' matched log lines from this device.") };
    let acts: Vec<Value> = i.arr("acts").iter().map(|a| json!({"action": a, "label": act_label(a.as_str().unwrap_or(""))})).collect();
    Ok(json!({"incident": {"id": i.g("id"), "title": i.g("title"), "sev": i.g("sev"), "status": i.g("status"), "ts": i.g("ts"), "phase": i.g("phase")},
        "summary": format!("{} on {name} ({}), first seen {}. Status: {}.", i.s("title"), a.or_str("dept", "no department"), strftime("%Y-%m-%d %H:%M", i.f("ts")), i.s("status")),
        "hypothesis": why, "mitre": {"technique": i.g("mitre"), "tactic": i.g("tactic")},
        "affected": [{"id": a.g("id"), "name": i.g("asset"), "ip": a.g("ip"), "dept": a.g("dept"), "criticality": a.g("criticality"), "status": a.g("status")}], "evidence": evidence, "timeline": timeline,
        "chain": &chain, "confidence": round(conf.min(0.9), 2), "confidence_why": format!("{} matching log line(s), {} saved evidence line(s), {} incident(s) on this device.", hits.len(), i.arr("evidence").len(), chain.len()),
        "alternatives": [T.g("ALT").str_or(i.s("rule"), "A legitimate but unusual activity by the device owner or IT.")], "uncertainties": unc,
        "next_steps": ["Ask the device owner whether the activity was expected.", format!("Review the full logs of {name} around the time of the incident (Time machine)."), "Check the devices listed under blast radius for the same pattern."],
        "containment": acts, "blast": b, "done": i.g("actions")}))
}

// ------------------------------------------------------------------ digital twin
pub fn snapshot(label: &str) -> R<i64> {
    let g = build(24)?;
    let incs: Vec<Value> = g.incidents.iter().map(|i| json!({"id": i.g("id"), "asset_id": i.g("asset_id"), "tactic": i.g("tactic"), "sev": i.g("sev"), "title": i.g("title")})).collect();
    let nodes: Map<String, Value> = g.nodes.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let logn: Map<String, Value> = g.logn.iter().map(|(k, v)| (k.to_string(), (*v).into())).collect();
    let data = json!({"nodes": nodes, "edges": g.edges, "incidents": incs, "logn": logn, "hours": g.hours, "ts": g.ts});
    let label = cut(label, 60);
    let sid = x!("INSERT INTO twin_snap(ts,label,nodes,edges,risk,data) VALUES(?,?,?,?,?,?)", now(), if label.is_empty() { "Snapshot" } else { label }, g.nodes.len(), g.edges.len(), total_risk(&g, &[], &Boost::new()), dumps(&data))?;
    for r in q!("SELECT id FROM twin_snap ORDER BY id DESC LIMIT -1 OFFSET 40")? {
        if q1!("SELECT 1 FROM twin_run WHERE snap_id=?", r.g("id"))?.is_none() {
            x!("DELETE FROM twin_snap WHERE id=?", r.g("id"))?;
        }
    }
    Ok(sid)
}
fn load_snap(sid: i64) -> R<Graph> {
    let r = q1!("SELECT * FROM twin_snap WHERE id=?", sid)?.ok_or_else(|| Ex::value("That snapshot no longer exists."))?;
    let g = loads(r.s("data"))?;
    let map = |k: &str| g.g(k).as_object().cloned().unwrap_or_default();
    Ok(Graph { ts: g.f("ts"), hours: g.i("hours"), nodes: map("nodes").into_iter().collect(), edges: g.arr("edges").to_vec(), incidents: g.arr("incidents").to_vec(), logn: map("logn").iter().map(|(k, v)| (k.parse().unwrap_or(0), v.as_i64().unwrap_or(0))).collect() })
}
pub fn is_kind(k: &str) -> bool {
    T.g("KINDS").has(k)
}
pub fn scenario_save(d: &Value) -> R {
    let kind = d.s("kind");
    if !is_kind(kind) {
        bail!("Choose one of the listed scenario types.");
    }
    let what = T.g("KINDS").s(kind);
    let (params, auto) = if kind == "segment" {
        let dept = d.str_or("dept", "");
        let dept = cut(&dept, 60);
        if dept.is_empty() {
            bail!("Choose a department.");
        }
        (json!({"dept": dept}), what.replace("this department", dept))
    } else {
        let id = int(d.need("asset_id")?)?;
        let a = core::asset(id)?.ok_or_else(|| Ex::value("Choose a device."))?;
        (json!({"asset_id": id}), what.replace("this device", a.s("name")))
    };
    let name = d.str_or("name", "");
    let name = Some(cut(name.trim(), 80)).filter(|n| !n.is_empty()).unwrap_or(&auto);
    let id = x!("INSERT INTO twin_scn(ts,name,kind,params) VALUES(?,?,?,?)", now(), name, kind, dumps(&params))?;
    Ok(json!({"id": id, "name": name, "kind": kind, "params": params}))
}
fn scenarios() -> R {
    let mut items = q!("SELECT * FROM twin_scn ORDER BY id DESC LIMIT 60")?;
    for r in &mut items {
        let p = loads(r.s("params"))?;
        r.put("params", p);
    }
    Ok(json!({"kinds": T.g("KINDS"), "items": items}))
}
fn fixable(n: &Value) -> impl Iterator<Item = &Value> {
    n.arr("factors").iter().filter(|f| matches!(f.s("k"), "Risky open service" | "Open incident" | "Warnings in the logs"))
}
pub fn simulate(scn: &Value, snap: &Value) -> R {
    let s = q1!("SELECT * FROM twin_scn WHERE id=?", int(scn)?)?.ok_or_else(|| Ex::value("That scenario no longer exists."))?;
    let pr = loads(s.s("params"))?;
    let sid = if truthy(snap) { int(snap)? } else { snapshot(&format!("Before: {}", s.s("name")))? };
    let mut g = load_snap(sid)?;
    let none = Boost::new();
    let before = total_risk(&g, &[], &none);
    let (step, after, out);
    if s.s("kind") == "segment" {
        let dept = pr.s("dept");
        if !g.nodes.contains_key(&format!("d:{dept}")) {
            bail!("The snapshot has no department called {dept}.");
        }
        step = format!("Removed the link between {dept} and the core network in the copy.");
        let hit: Vec<&Value> = g.nodes.values().filter(|n| n.s("kind") == "asset" && n.s("dept") == dept).map(|n| n.g("name")).collect();
        after = total_risk(&g, &[format!("d:{dept}")], &none);
        out = json!({"lose_access": hit[..hit.len().min(40)], "note": format!("{} device(s) in {dept} would lose contact with other departments. Whether they keep internet access depends on how the cut is made.", hit.len())});
    } else {
        let o = format!("a:{}", pr.i("asset_id"));
        let n = g.nodes.get(&o).cloned().ok_or_else(|| Ex::value("That device is not in the snapshot. Take a new snapshot."))?;
        let name = n.s("name");
        match s.s("kind") {
            "compromise" => {
                let sp = spread(&g, &o, &[], &none);
                step = format!("Marked {name} as compromised in the copy and let it spread for 3 steps.");
                after = round(before + sp.iter().map(|r| r.f("likelihood") * 60.0 * crit(r.s("criticality"))).sum::<f64>() + (100.0 - n.f("exposure")) * crit(n.s("criticality")), 1);
                out = reached(&sp, 30);
            }
            "isolate" => {
                step = format!("Removed {name} from the copy of the network.");
                after = total_risk(&g, &[o.clone()], &none);
                let users: Vec<&str> = g.edges.iter().filter(|e| e.s("kind") == "uses" && e.s("b") == o).map(|e| &e.s("a")[2..]).collect();
                let who = if users.is_empty() { String::new() } else { format!(" for {}", users.join(", ")) };
                out = json!({"lose_access": [name], "users": users, "note": format!("{name} would be offline{who}. It is a {}-importance {}.", n.s("criticality"), n.or_str("type", "device"))});
            }
            _ => {
                let left = (n.i("exposure") - fixable(&n).map(|f| f.i("points")).sum::<i64>()).max(0);
                g.incidents.retain(|i| i.g("asset_id") != pr.g("asset_id"));
                step = format!("In the copy: closed the risky services on {name} and resolved its incidents.");
                after = total_risk(&g, &[], &Boost::from([(o.clone(), left)]));
                out = json!({"exposure_before": n.g("exposure"), "exposure_after": left, "removed": fixable(&n).collect::<Vec<_>>()});
            }
        }
    }
    let change = if before != 0.0 { round((after - before) / before * 100.0, 1) } else { 0.0 };
    let mut res = json!({"scenario": {"id": s.g("id"), "name": s.g("name"), "kind": s.g("kind")}, "snapshot": sid, "simulated": true, "risk_before": before, "risk_after": after, "change_pct": change, "steps": [step], "outcome": out, "assumptions": T.g("ASSUME"),
        "label": "Simulated on a copy of the recorded network. Nothing on the real network was changed and this result is not verified."});
    let id = x!("INSERT INTO twin_run(ts,scn_id,snap_id,risk_before,risk_after,result) VALUES(?,?,?,?,?,?)", now(), s.g("id"), sid, before, after, dumps(&res))?;
    res.put("id", id);
    push("twin", &json!({"run": id, "name": s.g("name")}));
    Ok(res)
}
fn runs(limit: i64, offset: i64) -> R {
    let mut items = vec![];
    for r in q!("SELECT * FROM twin_run ORDER BY id DESC LIMIT ? OFFSET ?", limit, offset)? {
        let mut v = json!({"id": r.g("id"), "ts": r.g("ts")});
        v.merge(&loads(r.s("result"))?);
        items.push(v);
    }
    Ok(json!({"total": qn!("SELECT COUNT(*) n FROM twin_run")?, "items": items}))
}

// ------------------------------------------------------------------ emergency stop
pub fn estop() -> Value {
    kv("estop").ok().filter(|v| !v.is_null()).unwrap_or(json!({"on": false, "ts": 0, "by": ""}))
}
pub fn estop_set(on: bool, by: &str) -> R {
    let v = json!({"on": on, "ts": now(), "by": cut(by, 40)});
    kv_set("estop", &v)?;
    if let Ok(h) = plus::host_asset() {
        let _ = core::add_log(h.i("id"), "soar", if on { "crit" } else { "ok" }, &format!("EMERGENCY STOP switched {}", if on { "ON: AVT will not execute any response action" } else { "off: response actions are allowed again" }));
    }
    push("estop", &v);
    Ok(v)
}
fn stopped() -> R<()> {
    if estop().t("on") {
        bail!("Emergency stop is on. AVT will not execute response actions until an admin switches it off (top bar, Emergency stop).");
    }
    Ok(())
}
/// core.action with the emergency stop; callers use auth::action.
pub fn action(iid: i64, act: &str, detail: &str) -> R {
    if T.arr("BLOCKED").iter().any(|b| b == act) {
        stopped()?;
    }
    let r = core::action0(iid, act, detail)?;
    audit("Response engine", act, &format!("incident #{iid}"), "executed", 0);
    Ok(r)
}
pub fn decide_order(oid: &str, yes: bool, pick: &Value) -> R {
    if yes {
        stopped()?;
    }
    let r = team::decide0(oid, yes, pick)?;
    if let Ok(Some(o)) = int_str(oid).and_then(|i| q1!("SELECT title,team FROM orders WHERE id=?", i)) {
        audit(o.s("team"), "work_order", o.s("title"), if yes { "approved and run" } else { "rejected" }, 0);
    }
    Ok(r)
}
pub fn decide_proposal(pid: i64, yes: bool) -> R {
    if yes {
        stopped()?;
    }
    net::decide0(pid, yes)
}
pub fn heal_run() -> R {
    stopped()?;
    sec::heal_run0()
}
pub fn autopilot(iid: i64) -> R<()> {
    if estop().t("on") { Ok(()) } else { plus::autopilot0(iid) }
}

// ------------------------------------------------------------------ AI guardian
pub fn audit(agent: &str, tool: &str, input: &str, outcome: &str, flagged: i64) {
    let _ = x!("INSERT INTO agent_audit(ts,agent,tool,input,outcome,flagged) VALUES(?,?,?,?,?,?)", now(), agent, tool, cut(input, 300), cut(outcome, 200), flagged);
    if now() as i64 % 50 == 0 {
        let _ = x!("DELETE FROM agent_audit WHERE ts<?", now() - 30.0 * 86400.0);
    }
}
pub fn guardian() -> R {
    let since = now() - 86400.0;
    let stats: HashMap<String, Value> = q!("SELECT agent, COUNT(*) n, SUM(flagged) f, MAX(ts) last FROM agent_audit WHERE ts>=? GROUP BY agent", since)?.into_iter().map(|r| (r.s("agent").to_string(), r)).collect();
    let none = json!({"n": 0, "f": 0, "last": null});
    let a: Vec<Value> = T.g("PERMS").as_object().unwrap().iter().map(|(name, p)| {
        let s = stats.get(name).unwrap_or(&none);
        let f = s.i("f");
        json!({"name": name, "may": p.g("may"), "never": p.g("never"), "calls": s.g("n"), "flagged": f, "last": s.g("last"), "risk": (f * 25).min(100), "trust": if f > 0 { "needs review" } else { "ok" }})
    }).collect();
    let n = net::get();
    let mut leaves = vec![];
    if n.g("ai").t("key") {
        leaves.push(format!("AI questions go to {}", n.g("ai").or_str("provider", "auto")));
    }
    if crate::live::status().is_ok_and(|s| s.t("ready")) {
        leaves.push("Voice goes to OpenAI Realtime".into());
    }
    if leaves.is_empty() {
        leaves.push("Nothing leaves this computer: no AI or voice key is saved.".into());
    }
    let sum = |k: &str| a.iter().map(|x| x.i(k)).sum::<i64>();
    Ok(json!({"agents": &a, "estop": estop(), "injections": qn!("SELECT COUNT(*) n FROM incidents WHERE rule='inject' AND ts>=?", since)?, "flagged": sum("flagged"), "calls": sum("calls"), "data_leaves": leaves, "recent": q!("SELECT * FROM agent_audit ORDER BY id DESC LIMIT 40")?}))
}

// ------------------------------------------------------------------ assistant
/// The assistant as the dashboard reaches it (T.voice).
pub fn voice(text: &str, lang: &str, history: &Value) -> R {
    let low = text.to_lowercase();
    let t = format!(" {} ", rx!(r"[^a-z0-9 ]").replace_all(&low, " "));
    let flagged = !core::sanitize(text).1.is_empty() as i64;
    let quick = || -> R<Option<Value>> {
        if rx!(r" (predict|prediction|what (could|might|will) happen|next attack|threat forecast) ").is_match(&t) {
            let p = predict(24)?;
            let top: Vec<String> = p.arr("predictions").iter().take(2).map(|i| format!("With about {} percent confidence, {} could follow on {}, because {}.", round0(i.f("confidence") * 100.0), i.s("tactic").to_lowercase(), (if i.t("target") { i.g("target") } else { i.g("source") }).s("name"), pystr(&i.arr("why")[0]))).collect();
            let say = if top.is_empty() { p.s("note").to_string() } else { format!("{} These are estimates, not certainties.", top.join(" ")) };
            return Ok(Some(json!({"kind": "nav", "page": "tp", "say": say})));
        }
        if rx!(r" (most exposed|riskiest|highest risk|weakest|exposure) ").is_match(&t) {
            let p = predict(24)?;
            let e: Vec<String> = p.arr("exposure").iter().filter(|i| i.i("exposure") > 0).take(3).map(|i| format!("{} at {} out of 100", i.s("name"), i.i("exposure"))).collect();
            let say = if e.is_empty() { "No device has any exposure points right now.".into() } else { format!("The most exposed devices are {}.", e.join(", ")) };
            return Ok(Some(json!({"kind": "nav", "page": "tp", "say": say})));
        }
        if t.contains(" emergency stop ") && rx!(r" (on|activate|enable|engage|now) ").is_match(&t) && !t.contains(" off ") {
            estop_set(true, "voice")?;
            return Ok(Some(json!({"kind": "answer", "say": format!("Emergency stop is on, {}. I will not execute any response action until you switch it off.", team::boss())})));
        }
        Ok(None)
    };
    let r = match quick() {
        Ok(Some(r)) => r,
        Ok(None) => crate::hub::voice(text, lang, history)?,
        Err(e) => json!({"kind": "answer", "say": format!("I could not work that out: {e}")}),
    };
    audit("Assistant", "avt_command", text, r.s("kind"), flagged);
    Ok(r)
}

// ------------------------------------------------------------------ routes: /api/v1
fn page(d: &Value, default: i64) -> R<(i64, i64)> {
    let n = |k: &str, v: i64| if d.has(k) { int(d.g(k)) } else { Ok(v) };
    match (n("limit", default), n("offset", 0)) {
        (Ok(l), Ok(o)) => Ok((l.clamp(1, 200), o.max(0))),
        _ => bail!("limit and offset must be numbers."),
    }
}
fn paged(table: &str, order: &str, lim: i64, off: i64) -> R {
    Ok(json!({"total": qn!(&format!("SELECT COUNT(*) n FROM {table}"))?, "limit": lim, "offset": off, "items": q!(&format!("SELECT * FROM {table} ORDER BY id {order} LIMIT ? OFFSET ?"), lim, off)?}))
}
pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "v1"]) || s.len() < 3 {
        return Ok(None);
    }
    let r = s[2..].join("/");
    let hours = || if d.t("hours") { int(d.g("hours")) } else { Ok(24) };
    ok(match (m, r.as_str()) {
        ("GET", "network/topology") => graph(hours()?)?,
        ("GET", "assets") => {
            let (lim, off) = page(d, 50)?;
            let p = predict(24)?;
            let e: HashMap<i64, &Value> = p.arr("exposure").iter().map(|i| (i.i("id"), i)).collect();
            let mut v = paged("assets", "", lim, off)?;
            for a in v["items"].as_array_mut().unwrap() {
                let x = e.get(&a.i("id")).copied().unwrap_or(&Value::Null);
                a.merge(&json!({"exposure": x.g("exposure"), "risk": x.g("risk")}));
            }
            v
        }
        ("GET", "incidents") => {
            let (lim, off) = page(d, 50)?;
            let items = q!("SELECT id FROM incidents ORDER BY id DESC LIMIT ? OFFSET ?", lim, off)?.iter().map(|i| core::inc(i.i("id"))).collect::<R<Vec<_>>>()?;
            json!({"total": qn!("SELECT COUNT(*) n FROM incidents")?, "limit": lim, "offset": off, "items": items})
        }
        (_, "ai/predict") if matches!(m, "GET" | "POST") => predict(hours()?)?,
        ("GET", _) if s[2..].starts_with(&["ai", "analyze"]) && s.len() == 5 => analyze(int_str(s[4])?)?,
        ("GET", _) if s[2..].starts_with(&["network", "blast"]) && s.len() == 5 => blast(&build(24)?, int_str(s[4])?)?,
        ("GET", "ai/agents") => guardian()?,
        ("GET", "ai/agents/runs") => {
            let (lim, off) = page(d, 50)?;
            paged("agent_audit", "DESC", lim, off)?
        }
        ("GET", "twin/snapshots") => json!({"items": q!("SELECT id,ts,label,nodes,edges,risk FROM twin_snap ORDER BY id DESC LIMIT 40")?}),
        ("GET", "twin/scenarios") => scenarios()?,
        ("GET", "twin/simulations") => {
            let (lim, off) = page(d, 30)?;
            runs(lim, off)?
        }
        ("GET", "response/proposals") => json!({"orders": [], "proposals": q!("SELECT * FROM proposals ORDER BY id DESC LIMIT 50")?, "estop": estop()}),
        ("GET", "response/estop") => estop(),
        ("GET", "audit") => {
            let (lim, off) = page(d, 50)?;
            paged("audit", "DESC", lim, off)?
        }
        ("POST", "ai/analyze") => analyze(int(d.g("incident_id"))?)?,
        ("POST", "twin/snapshots") => json!({"id": snapshot(&d.str_or("label", "Manual snapshot"))?}),
        ("POST", "twin/scenarios") => scenario_save(d)?,
        ("POST", "twin/simulations") => simulate(d.g("scenario_id"), d.g("snapshot_id"))?,
        ("POST", "response/estop") => estop_set(d.t("on"), "dashboard")?,
        _ => return Ok(None),
    })
}
/// The assistant is called Maya unless the admin chose another name.
pub fn install() -> R<()> {
    if !truthy(&kv("maya")?) {
        if matches!(plus::get().s("mascot_name"), "Jugnu" | "") {
            plus::save(&json!({"mascot_name": "Maya"}))?;
        }
        kv_set("maya", &json!(true))?;
    }
    Ok(())
}
