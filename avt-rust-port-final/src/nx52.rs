//! avt_nx52.py: sectors, AI model manager, telemetry silence watch, Topology Lab (live map, replay of recorded traffic and
//! saved sandbox designs) and Nmap XML import.
use crate::core::{self, sanitize};
use crate::fetch::{self, Ask};
use crate::http::{Routed, ok, push};
use crate::py::*;
use crate::{auth, bail, connect, db, live, net, nextgen, plus, q, q1, qn, rx, ui, voice, x};
use indexmap::{IndexMap, IndexSet};
use regex::Regex;
use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/nx52.json")).unwrap());
static NOT_CHAT: LazyLock<Regex> = LazyLock::new(|| re_of(T.g("NOT_CHAT")));

pub fn init() -> R<()> {
    db::script("CREATE TABLE IF NOT EXISTS topo_designs(id INTEGER PRIMARY KEY, owner TEXT, name TEXT, data TEXT, updated REAL)")
}

// ------------------------------------------------------------------ sectors
pub fn is_sector(s: &str) -> bool {
    T.g("SECTORS").has(s)
}
fn sector() -> String {
    let s = plus::get().or_str("sector", "general");
    if is_sector(&s) { s } else { "general".into() }
}
/// The assistant's instructions also name the organisation's sector and what matters most there.
pub fn with_sector(system: &str) -> String {
    if !system.contains("AVT Assistant") && !system.contains("assistant of the AVT") {
        return system.into();
    }
    let s = T.g("SECTORS").g(&sector());
    format!("{system}\nThis organisation's sector: {}. Its critical services are {}; weigh the impact on them before recommending shutdowns or isolation.", pystr(&s[0]), pystr(&s[1]))
}

// ------------------------------------------------------------------ AI model manager
fn get_json(url: &str, headers: &[(&str, &str)], timeout: f64) -> R {
    let mut a = Ask::get(url, timeout).head("User-Agent", "AVT").head("Accept", "application/json");
    a.max = 4_000_000;
    for (k, v) in headers {
        a = a.head(k, v);
    }
    loads(&fetch::open(a)?.text())
}
fn list_error(e: Ex) -> Ex {
    let why = match &e.http {
        Some(h) => match h.0 {
            401 => "the provider refused the key".into(),
            403 => "the key may not list models".into(),
            404 => "this address has no model list".into(),
            c => format!("the provider answered HTTP {c}"),
        },
        None if e.is_value() => return e,
        None if matches!(e.name, "KeyError" | "TypeError" | "AttributeError") => format!("unexpected answer ({})", e.name),
        None => "the provider could not be reached".into(),
    };
    Ex::value(format!("Could not load the model list: {why}."))
}
/// The models the saved AI connection can use, asked from the provider itself.
fn ai_models() -> R {
    let (s, p) = (net::get(), net::provider());
    let a = s.g("ai");
    let (key, base) = (a.s("key"), a.s("url").trim_end_matches('/'));
    if p == "offline" {
        bail!("Choose a provider and save its key first. Built-in answers need no model.");
    }
    let ask = || -> R<Vec<Value>> {
        let mut items = vec![];
        if p == "anthropic" {
            let key = if key.is_empty() { db::env("ANTHROPIC_API_KEY").unwrap_or_default() } else { key.into() };
            if key.is_empty() {
                bail!("Paste and save your Anthropic key first.");
            }
            let mut after = String::new();
            for _ in 0..5 {
                let more = if after.is_empty() { String::new() } else { format!("&after_id={after}") };
                let j = get_json(&format!("https://api.anthropic.com/v1/models?limit=100{more}"), &[("x-api-key", &key), ("anthropic-version", "2023-06-01")], 15.0)?;
                items.extend(j.arr("data").iter().filter(|m| m.t("id")).map(|m| json!({"id": m.g("id"), "name": if m.t("display_name") { m.g("display_name") } else { m.g("id") }, "created": m.str_or("created_at", "")})));
                if !j.t("has_more") {
                    break;
                }
                after = or_s(j.g("last_id"));
            }
        } else if p == "ollama" {
            let j = get_json(&format!("{}/api/tags", if base.is_empty() { "http://127.0.0.1:11434" } else { base }), &[], 5.0)?;
            items.extend(j.arr("models").iter().filter(|m| m.t("name")).map(|m| json!({"id": m.g("name"), "name": m.g("name"), "size": m.g("size"), "tags": m.g("details").str_or("parameter_size", "")})));
        } else {
            let bearer = format!("Bearer {key}");
            let h = [("Authorization", &*bearer)];
            let j = get_json(&format!("{}/models", if base.is_empty() { "https://api.openai.com/v1" } else { base }), if key.is_empty() { &[] } else { &h }, 15.0)?;
            for m in if j.has("data") { j.arr("data") } else { j.arr("models") } {
                let id = if !m.is_object() { pystr(m) } else if m.t("id") { pystr(m.g("id")) } else { or_s(m.g("name")) };
                let id = id.split_once("models/").map_or(&*id, |s| s.1);
                if !id.is_empty() {
                    items.push(json!({"id": id, "name": if m.t("display_name") { m.g("display_name").clone() } else { id.into() }}));
                }
            }
            if items.iter().any(|i| !NOT_CHAT.is_match(i.s("id"))) {
                items.retain(|i| !NOT_CHAT.is_match(i.s("id")));
            }
        }
        Ok(items)
    };
    let mut items = ask().map_err(list_error)?;
    items.sort_by(|a, b| a.s("id").cmp(b.s("id")));
    let note = if items.is_empty() { "The provider returned no models.".into() } else { format!("{} model(s) from the provider. Pick one, then press Test connection.", items.len()) };
    items.truncate(400);
    Ok(json!({"section": "ai", "provider": net::engine(), "source": "live", "current": or_s(a.g("model")), "items": items, "note": note}))
}
fn setting(k: &str) -> R {
    Ok(q1!("SELECT v FROM settings WHERE k=?", k)?.map_or(json!({}), |r| loads_or(r.s("v"), json!({}))))
}
fn put_setting(k: &str, v: &Value) -> R<()> {
    x!("INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)", k, dumps(v)).map(|_| ())
}
fn signature() -> Value {
    let s = net::get();
    json!([net::engine(), or_s(s.g("ai").g("url")), or_s(s.g("ai").g("model"))])
}
pub fn ai_state() -> R {
    let (s, v, sig) = (net::get(), setting("ai_verified")?, signature());
    let (a, same) = (s.g("ai"), v.g("sig") == &sig);
    let ok = same && v.t("ok");
    let default = match net::provider().as_str() {
        "anthropic" => "claude-sonnet-5-5",
        "ollama" => "llama3.1",
        "openai" => "gpt-4o-mini",
        _ => "",
    };
    Ok(json!({"provider": net::engine(), "url": or_s(a.g("url")), "model": or_s(a.g("model")), "default_model": default, "key_set": a.t("key"), "verified": ok, "verified_at": if ok { v.g("at") } else { &Value::Null },
        "last_test": if truthy(&v) { json!({"ok": v.g("ok"), "at": v.g("at"), "reply": v.str_or("reply", ""), "same": same}) } else { Value::Null }}))
}
fn ai_test() -> R {
    let sig = signature();
    let mut res = match nextgen::llm("Reply with exactly: OK", "Say OK") {
        Ok(r) => json!({"ok": true, "engine": net::engine(), "reply": cut(&r, 120)}),
        Err(e) if e.name == "LookupError" => json!({"ok": false, "engine": "offline", "reply": "No AI provider is configured; built-in answers are used."}),
        Err(e) => json!({"ok": false, "engine": net::engine(), "reply": net::err(&e)}),
    };
    put_setting("ai_verified", &json!({"sig": sig, "ok": res.g("ok"), "at": now(), "reply": cut(res.s("reply"), 200)}))?;
    let s = net::get();
    let model = if s.g("ai").t("model") { s.g("ai").g("model").clone() } else { ai_state()?.g("default_model").clone() };
    res.put("model", model);
    Ok(res)
}
fn rt_models() -> R {
    let c = live::cfg()?;
    if !c.t("key") {
        bail!("Save an OpenAI key for real-time conversation first.");
    }
    // unlike the list above, an answer that is not JSON is reported as an unexpected answer here
    let j = get_json(&format!("{}/v1/models", live::base()), &[("Authorization", &format!("Bearer {}", c.s("key")))], 15.0).map_err(|e| if e.is_value() { Ex::value("Could not load the model list: unexpected answer (JSONDecodeError).") } else { list_error(e) })?;
    let ids: BTreeSet<&str> = j.arr("data").iter().map(|m| m.s("id")).filter(|i| i.contains("realtime")).collect();
    Ok(json!({"section": "realtime", "source": "live", "current": c.str_or("model", ""), "items": ids.iter().map(|i| json!({"id": i, "name": i})).collect::<Vec<_>>(),
        "note": if ids.is_empty() { "This key lists no real-time models.".into() } else { format!("{} real-time model(s) on this key.", ids.len()) }}))
}
fn models_state() -> R {
    let v = voice::cfg().0;
    let (f, mode, kind) = (voice::fit(v.clone()), v.s("mode"), v.s("kind"));
    let default = match kind {
        "elevenlabs" if mode == "api" => "eleven_multilingual_v2",
        "openai" if mode == "api" => "gpt-4o-mini-tts",
        _ => "",
    };
    let service = match mode {
        "api" => kind,
        "browser" => "browser",
        _ => "off",
    };
    let rt = live::cfg().map_or(Value::Null, |c| json!({"on": c.t("on"), "model": c.str_or("model", ""), "voice": c.str_or("voice", ""), "key_set": c.t("key")}));
    Ok(json!({"ai": ai_state()?, "voice": {"mode": mode, "service": service, "model": or_s(f.g("model")), "voice": or_s(f.g("voice")), "default_model": default, "key_set": v.t("key")}, "realtime": rt}))
}

// ------------------------------------------------------------------ telemetry silence watch
fn sil_cfg() -> R {
    let (mut c, d) = (T.g("SIL_DEF").clone(), setting("silence")?);
    for k in ["on", "min_minutes", "factor"] {
        if d.has(k) {
            c.put(k, d.g(k).clone());
        }
    }
    Ok(c)
}
fn sil_save(d: &Value) -> R {
    let mut c = sil_cfg()?;
    if d.has("on") {
        c.put("on", d.t("on"));
    }
    if d.has("min_minutes") {
        c.put("min_minutes", int(d.g("min_minutes"))?.clamp(5, 1440));
    }
    if d.has("factor") {
        c.put("factor", int(d.g("factor"))?.clamp(2, 50));
    }
    put_setting("silence", &c)?;
    let _ = auth::audit("settings.silence_watch", "silence", "ok", c);
    silence()
}
struct Source {
    id: String,
    name: Value,
    kind: &'static str,
    ts: Vec<f64>,
}
/// Every source that sends AVT security data on its own, with its recent arrival times
fn sources() -> R<Vec<Source>> {
    let (week, mut out) = (now() - 7.0 * 86400.0, vec![]);
    let times = |l: Vec<Value>| l.iter().map(|r| r.f("ts")).collect();
    let mut connectors = || -> R<()> {
        // MISP is fetched on a schedule, so it is not a stream
        for c in q!("SELECT id, name, kind FROM connectors WHERE enabled=1 AND verified_at IS NOT NULL")?.iter().filter(|c| c.s("kind") != "misp") {
            let ts = times(q!("SELECT ts FROM conn_events WHERE cid=? AND ts>=? ORDER BY ts DESC LIMIT 400", c.g("id"), week)?);
            out.push(Source { id: format!("conn:{}", c.i("id")), name: c.g("name").clone(), kind: "connector", ts });
        }
        Ok(())
    };
    let _ = connectors();
    for r in q!("SELECT a.id, a.name, MAX(l.ts) m FROM logs l JOIN assets a ON a.id=l.asset_id WHERE l.src IN ('syslog','ingest') AND l.ts>=? GROUP BY a.id", week)? {
        let ts = times(q!("SELECT ts FROM logs WHERE asset_id=? AND src IN ('syslog','ingest') ORDER BY id DESC LIMIT 400", r.g("id"))?);
        out.push(Source { id: format!("log:{}", r.i("id")), name: r.g("name").clone(), kind: "log sender", ts });
    }
    Ok(out)
}
fn median(mut l: Vec<f64>) -> f64 {
    l.sort_by(f64::total_cmp);
    let n = l.len();
    match n {
        0 => 0.0,
        _ if n % 2 == 1 => l[n / 2],
        _ => (l[n / 2 - 1] + l[n / 2]) / 2.0,
    }
}
pub fn silence() -> R {
    let (c, t, mut out) = (sil_cfg()?, now(), vec![]);
    for s in sources()? {
        let mut ts = s.ts;
        ts.sort_by(f64::total_cmp);
        let last = ts.last().copied();
        let mut o = json!({"id": s.id, "name": s.name, "kind": s.kind, "state": "learning", "events": ts.len(), "last": last});
        match last.filter(|_| ts.len() >= 10) {
            None => o.put("note", "Needs at least 10 events before AVT knows its rhythm."),
            Some(last) => {
                let typ = median(ts.windows(2).filter(|w| w[1] > w[0]).map(|w| w[1] - w[0]).collect());
                let (limit, quiet) = ((c.f("min_minutes") * 60.0).max(typ * c.f("factor")), t - last);
                o.merge(&json!({"state": if quiet > limit { "quiet" } else { "flowing" }, "typical_gap": round(typ, 1), "limit": round0(limit), "quiet_for": round0(quiet)}));
            }
        }
        out.push(o);
    }
    let quiet: Vec<&Value> = out.iter().filter(|s| s.s("state") == "quiet").collect();
    Ok(json!({"cfg": c, "sources": out, "quiet": quiet, "note": "A source is quiet when nothing arrived for longer than the larger of the minimum and its usual gap times the factor."}))
}
fn sil_check(seen: &mut HashMap<String, Value>) -> R<()> {
    if !sil_cfg()?.t("on") {
        return Ok(());
    }
    for s in silence()?.arr("quiet") {
        let (id, last) = (s.s("id"), s.g("last"));
        if seen.get(id) == Some(last) {
            continue;
        }
        seen.insert(id.into(), last.clone());
        let (kind, n) = id.split_once(':').unwrap();
        let n: i64 = n.parse().unwrap();
        let a = if kind == "log" { core::asset(n)?.ok_or_else(Ex::index)? } else { connect::sensor(&connect::fresh(n)?)? };
        let (name, r) = (s.s("name"), core::rule("silence")?);
        let ev = vec![
            format!("{name} ({}) sent nothing for {} minutes.", s.s("kind"), round0(s.f("quiet_for") / 60.0)),
            format!("Its usual gap is {} seconds; the limit is {} minutes.", round0(s.f("typical_gap")), round0(s.f("limit") / 60.0)),
            format!("Last event at {}.", strftime("%Y-%m-%d %H:%M:%S", s.f("last"))),
        ];
        connect::open("silence", &format!("silence:{id}"), &format!("{name} went quiet"), "medium", &a, ev, &r.mitre, &r.tactic)?;
    }
    Ok(())
}
pub fn start() {
    let every = db::env("AVT_SILENCE_EVERY").and_then(|e| e.trim().parse::<i64>().ok()).filter(|e| *e != 0).unwrap_or(60).max(1); // operator/test setting
    std::thread::spawn(move || {
        let mut seen = HashMap::new();
        loop {
            sleep(every as f64);
            let _ = sil_check(&mut seen);
        }
    });
}

// ------------------------------------------------------------------ Topology Lab: live view and recorded traffic
fn topo_live(hours: &Value) -> R {
    let since = now() - float(hours)?.clamp(1.0, 168.0) * 3600.0;
    let assets = q!("SELECT id, name, type, ip, dept, building, status, last_seen, source, criticality FROM assets ORDER BY id LIMIT 600")?;
    let byip: HashMap<&str, i64> = assets.iter().filter(|a| a.t("ip")).map(|a| (a.s("ip"), a.i("id"))).collect();
    let inc: HashMap<i64, i64> = q!("SELECT asset_id, COUNT(*) n FROM incidents WHERE status!='resolved' GROUP BY asset_id")?.iter().map(|r| (r.i("asset_id"), r.i("n"))).collect();
    let state = |s: &str| match s {
        "quarantined" => "isolated",
        "offline" => "offline",
        _ => "online",
    };
    let mut nodes: Vec<Value> = assets.iter().map(|a| json!({"id": format!("a{}", a.i("id")), "aid": a.g("id"), "label": a.g("name"), "type": a.g("type"), "ip": a.g("ip"), "zone": a.or_str("dept", "Unassigned"), "site": or_s(a.g("building")),
        "state": state(a.s("status")), "sample": a.s("source") == "demo", "incidents": inc.get(&a.i("id")).unwrap_or(&0), "crit": a.g("criticality")})).collect();
    struct Flow {
        n: i64,
        ports: BTreeSet<String>,
        last: f64,
        bad: bool,
    }
    let mut flows: IndexMap<(String, String), Flow> = IndexMap::new();
    let place = |ip: &str| byip.get(ip).map_or_else(|| format!("ip:{ip}"), |id| format!("a{id}"));
    for r in q!("SELECT src_ip, dst_ip, dst_port, proto, COUNT(*) n, MAX(ts) last, MAX(CASE WHEN incident IS NOT NULL THEN 1 ELSE 0 END) bad FROM conn_events WHERE ts>=? AND src_ip!='' AND dst_ip!='' GROUP BY src_ip, dst_ip, dst_port, proto ORDER BY n DESC LIMIT 2000", since).unwrap_or_default() {
        let (s, d) = (place(r.s("src_ip")), place(r.s("dst_ip")));
        let f = flows.entry(if s <= d { (s, d) } else { (d, s) }).or_insert(Flow { n: 0, ports: BTreeSet::new(), last: 0.0, bad: false });
        f.n += r.i("n");
        f.last = f.last.max(r.f("last"));
        f.bad |= r.t("bad");
        if r.t("dst_port") {
            f.ports.insert(format!("{}/{}", or_s(r.g("proto")), pystr(r.g("dst_port"))).trim_matches('/').into());
        }
    }
    let ext: IndexSet<&str> = flows.keys().flat_map(|(a, b)| [a, b]).filter_map(|k| k.strip_prefix("ip:")).collect();
    let demo = plus::get().t("demo");
    for ip in ext.iter().take(80) {
        let loc = if ui::public_or_doc(ip) { ui::locate(ip, demo) } else { None };
        let outside = loc.is_some() || !["10.", "192.168.", "172."].iter().any(|p| ip.starts_with(p));
        nodes.push(json!({"id": format!("ip:{ip}"), "label": ip, "type": if outside { "External" } else { "Unknown device" }, "ip": ip, "zone": "Outside", "site": "", "state": "seen", "place": loc.map(|l| l.g("place").clone()), "incidents": 0}));
    }
    let links: Vec<Value> = flows.iter().filter(|((a, b), _)| a != b).take(1500).map(|((a, b), f)| json!({"a": a, "b": b, "kind": "flow", "n": f.n, "ports": f.ports.iter().take(8).collect::<Vec<_>>(), "last": f.last, "bad": f.bad})).collect();
    let zones: BTreeSet<&str> = nodes.iter().map(|n| n.s("zone")).collect();
    let zones: Vec<String> = zones.into_iter().map(String::from).collect();
    Ok(json!({"nodes": nodes, "links": links, "zones": zones, "hours": hours,
        "note": "Devices come from the inventory. Lines are flows that a sensor (Suricata, Zeek, webhook) actually recorded; devices without recorded flows are grouped by zone, which is not a cable."}))
}
fn topo_replay(minutes: &Value) -> R {
    let since = now() - float(minutes)?.clamp(1.0, 1440.0) * 60.0;
    let assets = q!("SELECT id, ip FROM assets WHERE ip!=''")?;
    let ids: HashMap<&str, i64> = assets.iter().map(|r| (r.s("ip"), r.i("id"))).collect();
    let place = |ip: &str| ids.get(ip).map_or_else(|| format!("ip:{ip}"), |id| format!("a{id}"));
    let rows = q!("SELECT ts, kind, sev, src_ip, dst_ip, src_port, dst_port, proto, sig, msg, incident FROM conn_events WHERE ts>=? AND src_ip!='' AND dst_ip!='' ORDER BY ts LIMIT ?", since, 400).unwrap_or_default();
    let what = |r: &Value| cut(["sig", "msg", "kind"].iter().map(|k| r.s(k)).find(|v| !v.is_empty()).unwrap_or(""), 160).to_string();
    let out: Vec<Value> = rows.iter().map(|r| json!({"ts": r.g("ts"), "kind": r.g("kind"), "sev": r.g("sev"), "src": place(r.s("src_ip")), "dst": place(r.s("dst_ip")), "src_ip": r.g("src_ip"), "dst_ip": r.g("dst_ip"), "port": r.g("dst_port"), "proto": r.g("proto"), "what": what(r), "incident": r.g("incident")})).collect();
    Ok(json!({"events": out, "minutes": minutes, "recorded": true, "note": "A replay of events that were really recorded, in the order they happened. Nothing is sent on the network."}))
}

// ------------------------------------------------------------------ Topology Lab: saved sandbox designs
pub fn owner() -> String {
    auth::cur().map(|u| u.or_str("uid", "local")).unwrap_or("local".into())
}
fn clean_design(d: &Value) -> R {
    let lists = d.g("nodes").as_array().zip(d.g("links").as_array()).filter(|(n, l)| n.len() <= 300 && l.len() <= 600);
    let Some((nodes, links)) = lists else { bail!("A design holds up to 300 devices and 600 cables.") };
    let text = |v: &Value, k: &str, default: &str, n: usize| cut(&v.str_or(k, default), n).to_string();
    let some = |v: &Value, k: &str, n: usize| v.arr(k).iter().take(n).filter(|i| i.is_object()).cloned().collect::<Vec<_>>();
    let (mut ids, mut outn) = (IndexSet::new(), vec![]);
    for n in nodes {
        if !n.is_object() || !T.arr("DEV").contains(n.g("t")) {
            bail!("Unknown device type in the design.");
        }
        let id = text(n, "id", "", 16);
        if !rx!(r"\A[a-z0-9]+\z").is_match(&id) || !ids.insert(id.clone()) {
            bail!("Device ids must be unique.");
        }
        let mut ifs = vec![];
        for f in some(n, "ifs", 24) {
            ifs.push(json!({"n": text(&f, "n", "", 12), "ip": text(&f, "ip", "", 43), "m": if f.t("m") { int(f.g("m"))?.clamp(0, 32) } else { 24 }}));
        }
        let rules: Vec<Value> = some(n, "rules", 50).iter().map(|r| json!({"act": if r.s("act") == "deny" { "deny" } else { "allow" }, "proto": text(r, "proto", "any", 5), "port": text(r, "port", "any", 11), "src": text(r, "src", "any", 43), "dst": text(r, "dst", "any", 43)})).collect();
        let routes: Vec<Value> = some(n, "routes", 30).iter().map(|r| json!({"net": text(r, "net", "", 43), "via": text(r, "via", "", 43)})).collect();
        let open: Vec<i64> = n.arr("open").iter().take(30).map(pystr).filter(|p| is_digits(p)).filter_map(|p| p.parse().ok()).filter(|p| (1..65536).contains(p)).collect();
        let at = |k: &str| -> R<f64> { Ok(if n.has(k) { float(n.g(k))? } else { 0.0 }.rem_euclid(100000.0)) };
        outn.push(json!({"id": id, "t": n.g("t"), "name": text(n, "name", "", 40), "x": at("x")?, "y": at("y")?, "gw": text(n, "gw", "", 43), "ifs": ifs, "rules": rules, "routes": routes, "open": open}));
    }
    let mut outl = vec![];
    for l in links {
        if !ids.contains(l.s("a")) || !ids.contains(l.s("b")) || l.s("a") == l.s("b") {
            bail!("A cable must join two different devices of the design.");
        }
        outl.push(json!({"a": l.g("a"), "b": l.g("b"), "ai": text(l, "ai", "", 12), "bi": text(l, "bi", "", 12), "down": l.t("down")}));
    }
    Ok(json!({"nodes": outn, "links": outl}))
}
fn designs() -> R {
    let l = q!("SELECT * FROM topo_designs WHERE owner=? ORDER BY updated DESC", owner())?;
    Ok(json!({"items": l.iter().map(|r| json!({"id": r.g("id"), "name": r.g("name"), "updated": r.g("updated"), "devices": loads_or(r.s("data"), json!({})).arr("nodes").len()})).collect::<Vec<_>>()}))
}
fn design_get(id: i64) -> R {
    let r = q1!("SELECT * FROM topo_designs WHERE id=? AND owner=?", id, owner())?.ok_or_else(|| Ex::value("That design does not exist."))?;
    Ok(json!({"id": r.g("id"), "name": r.g("name"), "updated": r.g("updated"), "data": loads(r.s("data"))?}))
}
fn design_save(d: &Value) -> R {
    let data = clean_design(if d.t("data") { d.g("data") } else { &Value::Null })?;
    let (name, raw) = (d.str_or("name", ""), dumps(&data));
    let name = cut(name.trim(), 60);
    let name = if name.is_empty() { "Untitled design" } else { name };
    if raw.len() > 400_000 {
        bail!("The design is too large.");
    }
    if d.t("id") {
        let id = int(d.g("id"))?;
        design_get(id)?;
        x!("UPDATE topo_designs SET name=?, data=?, updated=? WHERE id=?", name, raw, now(), id)?;
        return design_get(id);
    }
    if qn!("SELECT COUNT(*) n FROM topo_designs WHERE owner=?", owner())? >= 50 {
        bail!("You can keep up to 50 designs. Delete one first.");
    }
    design_get(x!("INSERT INTO topo_designs(owner,name,data,updated) VALUES(?,?,?,?)", owner(), name, raw, now())?)
}

// ------------------------------------------------------------------ Nmap XML import (devices you already scanned yourself)
fn nmap_import(t: &str) -> R {
    if t.chars().count() > 5_000_000 {
        bail!("The file is larger than 5 MB.");
    }
    if rx!(i r"<!ENTITY|<!DOCTYPE[^>]*\[").is_match(t) {
        bail!("The file defines its own entities, which AVT does not accept.");
    }
    let t = rx!(i r"<!DOCTYPE[^>\[]*>").replace(t, ""); // Nmap writes <!DOCTYPE nmaprun>; it carries nothing AVT needs
    let doc = roxmltree::Document::parse(&t).map_err(|_| Ex::value("This is not a valid Nmap XML file (nmap -oX)."))?;
    let root = doc.root_element();
    if !root.has_tag_name("nmaprun") {
        bail!("This is not Nmap XML output (it must start with <nmaprun>).");
    }
    type Node<'a> = roxmltree::Node<'a, 'a>;
    fn all<'a>(n: Node<'a>, tag: &'static str) -> impl Iterator<Item = Node<'a>> {
        n.children().filter(move |c| c.has_tag_name(tag))
    }
    let (mut added, mut updated, mut ports) = (0, 0, 0);
    for h in all(root, "host") {
        if all(h, "status").next().is_some_and(|s| s.attribute("state") != Some("up")) {
            continue;
        }
        let addr = |kinds: &[&str]| all(h, "address").find(|a| kinds.contains(&a.attribute("addrtype").unwrap_or("")));
        let ip = addr(&["ipv4", "ipv6"]).and_then(|a| a.attribute("addr")).unwrap_or("");
        let mac = addr(&["mac"]).and_then(|a| a.attribute("addr")).unwrap_or("");
        let vendor = all(h, "address").filter(|a| a.attribute("addrtype") == Some("mac")).find_map(|a| a.attribute("vendor").filter(|v| !v.is_empty())).unwrap_or("");
        if ip.is_empty() {
            continue;
        }
        let name = all(h, "hostnames").flat_map(|n| all(n, "hostname")).next().and_then(|n| n.attribute("name")).filter(|n| !n.is_empty()).unwrap_or(ip);
        let op: Vec<Node> = all(h, "ports").flat_map(|n| all(n, "port")).filter(|p| all(*p, "state").next().is_some_and(|s| s.attribute("state") == Some("open"))).collect();
        let os = all(h, "os").flat_map(|n| all(n, "osmatch")).next().and_then(|n| n.attribute("name")).unwrap_or("");
        let typ = if op.iter().any(|p| matches!(p.attribute("portid"), Some("22" | "80" | "443" | "3306" | "5432" | "1433" | "445"))) { "Server" } else { "Other" };
        let id = match q1!("SELECT id FROM assets WHERE ip=?", ip)? {
            Some(a) => {
                updated += 1;
                x!("UPDATE assets SET last_seen=? WHERE id=?", now(), a.g("id"))?;
                a.i("id")
            }
            None => {
                let id = core::add_asset(&json!({"name": cut(name, 80), "type": typ, "building": "", "room": "", "dept": "Imported", "ip": ip, "owner": "", "criticality": "medium"}))?.i("id");
                x!("UPDATE assets SET source='nmap', managed=0 WHERE id=?", id)?;
                added += 1;
                id
            }
        };
        let or_none = |a: Option<&str>| a.unwrap_or("None").to_string();
        let port = |p: &Node| format!("{}/{} {}", or_none(p.attribute("protocol")), or_none(p.attribute("portid")), all(*p, "service").next().map_or(String::new(), |s| or_none(s.attribute("name")))).trim().to_string();
        let desc = op.iter().take(40).map(port).collect::<Vec<_>>().join(", ");
        let part = |s: &str, v: &str| if v.is_empty() { String::new() } else { format!("{s}{v}") };
        let mac = if mac.is_empty() { String::new() } else { format!("; MAC {mac}{}", if vendor.is_empty() { String::new() } else { format!(" ({vendor})") }) };
        let msg = sanitize(&format!("Nmap import: {} open port(s){}{}{mac}", op.len(), part(": ", &desc), part("; OS guess ", os))).0;
        core::add_log(id, "nmap", "info", cut(&msg, 900))?;
        ports += op.len();
    }
    let _ = auth::audit("assets.nmap_import", "nmap", "ok", json!({"added": added, "updated": updated, "ports": ports}));
    push("asset", &json!({"reload": true}));
    Ok(json!({"added": added, "updated": updated, "open_ports": ports, "note": format!("{added} new device(s), {updated} already known, {ports} open port(s) recorded.")}))
}

pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x"]) || s.len() < 3 {
        return Ok(None);
    }
    let arg = s.get(3).copied().unwrap_or("");
    let or = |k: &str, n: i64| if d.t(k) { d.g(k).clone() } else { json!(n) };
    ok(match (m, s[2], arg) {
        ("GET", "sectors", _) => json!({"current": sector(), "items": T.g("SECTORS").as_object().unwrap().iter().map(|(k, v)| json!({"id": k, "label": v[0], "critical": v[1]})).collect::<Vec<_>>()}),
        ("GET", "models", "") => models_state()?,
        ("GET", "models", "ai") => ai_models()?,
        ("GET", "models", "realtime") => rt_models()?,
        ("POST", "models", "aitest") | ("POST", "aitest", _) => ai_test()?,
        ("GET", "silence", _) => silence()?,
        (_, "silence", _) => sil_save(d)?,
        ("GET", "topo", "live") => topo_live(&or("hours", 24))?,
        ("GET", "topo", "replay") => topo_replay(&or("minutes", 15))?,
        ("GET", "topo", "designs") => designs()?,
        ("GET", "topo", id) if is_digits(id) => design_get(int_str(id)?)?,
        ("POST", "topo", "designs") if d.t("delete") => {
            x!("DELETE FROM topo_designs WHERE id=? AND owner=?", int(d.g("delete"))?, owner())?;
            designs()?
        }
        ("POST", "topo", "designs") => design_save(d)?,
        ("POST", "nmap", _) => nmap_import(&or_s(d.g("xml")))?,
        _ => return Ok(None),
    })
}
