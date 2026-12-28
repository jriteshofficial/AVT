//! avt_nx5.py: per-user preferences (cursor, avatar, motion), the network map built only from AVT's own data, and the
//! device inspector's actions: a reachability probe and a trust tag.
use crate::core;
use crate::http::{Routed, ok, push};
use crate::py::*;
use crate::{auth, bail, db, ipaddr, net, plus, q, q1, rx, ui, x};
use indexmap::IndexMap;
use regex::Regex;
use std::collections::HashMap;
use std::net::{SocketAddr, TcpStream};
use std::sync::LazyLock;
use std::time::Duration;

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/nx5.json")).unwrap());
static PHOTO: LazyLock<Regex> = LazyLock::new(|| re_of(T.g("PHOTO")));

pub fn init() -> R<()> {
    db::script("CREATE TABLE IF NOT EXISTS user_prefs(uid TEXT PRIMARY KEY, v TEXT, ts REAL)")?;
    if !db::has_column("assets", "trust") {
        x!("ALTER TABLE assets ADD COLUMN trust TEXT DEFAULT ''")?;
    }
    Ok(())
}
/// The signed-in account, or one local profile in single-user mode
fn uid() -> String {
    auth::cur().map_or("local".into(), |u| pystr(u.g("uid")))
}
fn merge(base: &Value, d: &Value) -> Value {
    let mut out = base.clone();
    for (k, v) in d.as_object().into_iter().flatten().filter(|(k, _)| base.has(k)) {
        let v = if base.g(k).is_object() && v.is_object() { merge(base.g(k), v) } else { v.clone() };
        out.put(k, v);
    }
    out
}
fn prefs_get() -> R {
    let mut saved = q1!("SELECT v FROM user_prefs WHERE uid=?", uid())?.map_or(json!({}), |r| loads_or(r.s("v"), json!({})));
    if saved.g("cursor").is_object() && saved.g("cursor").g("v") != 2 {
        saved["cursor"].as_object_mut().unwrap().shift_remove("on"); // 5.0.0 turned it on for everyone; back to off
    }
    Ok(merge(T.g("DEF_PREFS"), &saved))
}
/// Validate every field; unknown keys are ignored. The photo is stored as a static image only.
fn prefs_save(d: &Value) -> R {
    let mut p = prefs_get()?;
    let one_of = |v: &Value, list: &str, why: &str| if T.arr(list).contains(v) { Ok(v.clone()) } else { Err(Ex::value(why)) };
    let percent = |v: &Value| -> R<i64> { Ok(int(v)?.clamp(0, 100)) };
    let (c, a, m) = (d.g("cursor"), d.g("avatar"), d.g("motion"));
    if c.is_object() {
        let o = &mut p["cursor"];
        if c.has("on") {
            o.put("on", c.t("on"));
            o.put("v", 2);
        }
        if c.has("style") {
            o.put("style", one_of(c.g("style"), "CURSORS", "unknown cursor style")?);
        }
        if c.has("intensity") {
            o.put("intensity", percent(c.g("intensity"))?);
        }
    }
    if a.is_object() {
        let o = &mut p["avatar"];
        if a.has("kind") {
            if !matches!(a.s("kind"), "preset" | "custom" | "photo") {
                bail!("unknown avatar kind");
            }
            o.put("kind", a.s("kind"));
        }
        if a.has("preset") {
            o.put("preset", one_of(a.g("preset"), "PRESETS", "unknown avatar preset")?);
        }
        let cu = a.g("custom");
        if cu.is_object() {
            for (k, list) in [("frame", "FRAMES"), ("core", "CORES"), ("aura", "AURAS")] {
                if cu.has(k) {
                    o["custom"].put(k, one_of(cu.g(k), list, &format!("unknown {k}"))?);
                }
            }
            if cu.has("accent") {
                let c = pystr(cu.g("accent"));
                if !rx!(r"\A#[0-9a-fA-F]{6}\z").is_match(&c) {
                    bail!("accent must be a colour like #8fa4ff");
                }
                o["custom"].put("accent", c.to_lowercase());
            }
        }
        if a.has("photo") {
            let ph = or_s(a.g("photo"));
            let whole = |ph: &str| PHOTO.find(ph).is_some_and(|m| m.start() == 0 && m.end() == ph.len());
            if !ph.is_empty() && (ph.len() > 400000 || !whole(&ph)) {
                bail!("the photo must be a PNG, JPEG or WebP under about 300 KB after cropping");
            }
            if ph.is_empty() && o.s("kind") == "photo" {
                o.put("kind", "preset");
            }
            o.put("photo", ph);
        }
        if o.s("kind") == "photo" && !o.t("photo") {
            bail!("upload a photo first");
        }
        if a.has("anim") {
            o.put("anim", one_of(a.g("anim"), "ANIMS", "unknown animation style")?);
        }
        if a.has("intensity") {
            o.put("intensity", percent(a.g("intensity"))?);
        }
    }
    if m.has("reduce") {
        p["motion"].put("reduce", m.t("reduce"));
    }
    x!("INSERT OR REPLACE INTO user_prefs(uid,v,ts) VALUES(?,?,?)", uid(), dumps(&p), now())?;
    Ok(p)
}

// ------------------------------------------------------------------ network map
fn state(a: &Value, t: f64) -> (&'static str, String) {
    let seen = a.f("last_seen");
    match a.s("status") {
        "quarantined" => ("isolated", "isolated by AVT".into()),
        "offline" => ("offline", if seen != 0.0 { "last presence check failed" } else { "marked offline" }.into()),
        _ if seen == 0.0 => ("online", "inventory status (not presence-checked)".into()),
        _ if t - seen < T.f("IDLE_AFTER") => ("online", "answered a presence check".into()),
        _ => ("idle", format!("no sighting for {} min", ((t - seen) / 60.0).floor() as i64)),
    }
}
fn netmap(hours: i64) -> R {
    let t = now();
    let since = t - hours.clamp(1, 168) as f64 * 3600.0;
    let mut inc: HashMap<i64, (i64, &str)> = HashMap::new();
    for r in q!("SELECT asset_id, COUNT(*) n, MAX(CASE sev WHEN 'critical' THEN 3 WHEN 'high' THEN 2 WHEN 'medium' THEN 1 ELSE 0 END) s FROM incidents WHERE status!='resolved' GROUP BY asset_id")? {
        inc.insert(r.i("asset_id"), (r.i("n"), ["low", "medium", "high", "critical"][r.i("s") as usize]));
    }
    let mut soft: HashMap<i64, Value> = HashMap::new();
    if db::has_table("asset_software") {
        for r in q!("SELECT asset_id, vendor FROM asset_software")? {
            soft.entry(r.i("asset_id")).or_insert(r.g("vendor").clone());
        }
    }
    let v = net::netinfo();
    let gw = json!({"ip": or_s(v.g("gateway")), "host": v.or_str("hostname", "this computer"), "my_ip": or_s(v.g("ip"))});
    let (mut zones, mut devices): (IndexMap<String, Value>, Vec<Value>) = Default::default();
    for a in q!("SELECT id,name,type,building,room,dept,ip,mac,owner,criticality,status,managed,source,last_seen,created,trust FROM assets")? {
        let z = [a.s("dept").trim(), a.s("building").trim()].into_iter().find(|z| !z.is_empty()).unwrap_or("Unassigned");
        let z = if matches!(z, "-" | "Unknown") { "Unassigned" } else { z };
        let ((st, why), id, mac) = (state(&a, t), a.i("id"), a.s("mac"));
        let (n, sev) = inc.get(&id).map_or((0, None), |i| (i.0, Some(i.1)));
        let private = mac.chars().nth(1).is_some_and(|c| "26aeAE".contains(c));
        let vendor = soft.get(&id).filter(|v| truthy(v)).cloned().unwrap_or_else(|| if private { "randomised (private) address" } else { "" }.into());
        devices.push(json!({"id": id, "name": a.g("name"), "type": a.g("type"), "zone": z, "building": a.g("building"), "ip": a.g("ip"), "mac": mac, "vendor": vendor, "owner": a.g("owner"),
            "crit": a.g("criticality"), "state": st, "state_why": why, "last_seen": if a.t("last_seen") { a.g("last_seen") } else { &Value::Null }, "joined": a.g("created"), "managed": a.t("managed"),
            "source": a.or_str("source", "manual"), "sample": a.s("source") == "demo", "trust": or_s(a.g("trust")), "incidents": n, "inc_sev": sev, "new": a.t("created") && a.f("created") >= since}));
        let zone = zones.entry(z.into()).or_insert_with(|| json!({"id": format!("z:{z}"), "name": z, "devices": 0, "online": 0, "flagged": 0}));
        for (k, on) in [("devices", true), ("online", st == "online"), ("flagged", n > 0 || a.s("trust") == "flagged")] {
            zone.put(k, zone.i(k) + on as i64);
        }
    }
    let has_wifi = db::has_table("wifi");
    // Wi-Fi users online, grouped by access point (from RADIUS accounting or the sample generator)
    let wifi = if has_wifi { q!("SELECT user, ip, mac, ap, start, last FROM wifi WHERE online=1 ORDER BY last DESC LIMIT 300")? } else { vec![] };
    // drift: joins, leaves and state changes in the window, from the presence log and the inventory
    let mut drift: Vec<Value> = q!("SELECT l.ts, l.asset_id, l.msg FROM logs l WHERE l.src='presence' AND l.ts>=? ORDER BY l.ts DESC LIMIT 60", since)?.iter().map(|r| {
        let msg = r.s("msg");
        let kind = if msg.ends_with(" is now online") { "back online" } else if msg.ends_with(" is now offline") { "went offline" } else { "changed" };
        json!({"ts": r.g("ts"), "id": r.g("asset_id"), "kind": kind, "text": msg})
    }).collect();
    drift.extend(devices.iter().filter(|d| d.t("new")).map(|d| json!({"ts": d.g("joined"), "id": d.g("id"), "kind": "joined", "text": format!("{} joined the inventory ({})", pystr(d.g("name")), d.s("source"))})));
    if has_wifi {
        for r in q!("SELECT user, ap, start, stop FROM wifi WHERE (start>=? OR (stop IS NOT NULL AND stop>=?)) ORDER BY COALESCE(stop,start) DESC LIMIT 40", since, since)? {
            let (user, ap) = (pystr(r.g("user")), r.or_str("ap", "Wi-Fi"));
            if r.t("stop") && r.f("stop") >= since {
                drift.push(json!({"ts": r.g("stop"), "id": null, "kind": "left Wi-Fi", "text": format!("{user} left {ap}")}));
            } else if r.f("start") >= since {
                drift.push(json!({"ts": r.g("start"), "id": null, "kind": "joined Wi-Fi", "text": format!("{user} joined {ap}")}));
            }
        }
    }
    drift.sort_by(|a, b| b.f("ts").total_cmp(&a.f("ts")));
    drift.truncate(60);
    // threat sources: outside addresses named in incident evidence in the window, plus addresses AVT blocked
    let mut src: IndexMap<String, Value> = IndexMap::new();
    for i in q!("SELECT id, sev, evidence, asset_id FROM incidents WHERE ts>=? ORDER BY ts DESC LIMIT 300", since)? {
        for ip in ui::ips_once(i.s("evidence")).into_iter().filter(|ip| ui::public_or_doc(ip)) {
            let r = src.entry(ip.into()).or_insert_with(|| json!({"ip": ip, "incidents": [], "targets": [], "sev": i.g("sev"), "blocked": false}));
            for (k, v) in [("incidents", i.g("id")), ("targets", i.g("asset_id"))] {
                if truthy(v) && !r.arr(k).contains(v) {
                    r[k].as_array_mut().unwrap().push(v.clone());
                }
            }
            if ui::rank(i.s("sev")) < ui::rank(r.s("sev")) {
                r.put("sev", i.g("sev").clone());
            }
        }
    }
    for r in q!("SELECT ip FROM blocklist LIMIT 200")? {
        let ip = r.s("ip");
        match src.get_mut(ip) {
            Some(s) => s.put("blocked", true),
            None if ui::public_or_doc(ip) => drop(src.insert(ip.into(), json!({"ip": ip, "incidents": [], "targets": [], "sev": "low", "blocked": true}))),
            None => {}
        }
    }
    let mut zones: Vec<Value> = zones.into_values().collect();
    zones.sort_by(|a, b| b.i("devices").cmp(&a.i("devices")).then_with(|| a.s("name").cmp(b.s("name"))));
    Ok(json!({"at": t, "hours": hours, "gateway": gw, "zones": zones, "devices": devices, "wifi": wifi, "drift": drift, "sources": src.into_values().take(40).collect::<Vec<_>>(), "sample": plus::get().t("demo"),
        "accuracy": "Positions are logical: device, zone, gateway and AVT. AVT does not know rooms, GPS or Bluetooth positions, so none are shown. Online, idle and offline come from presence checks where AVT runs them; other devices show their inventory status and say so."}))
}

// ------------------------------------------------------------------ device inspector
fn tcp_open(a: SocketAddr) -> bool {
    TcpStream::connect_timeout(&a, Duration::from_millis(600)).is_ok()
}
/// Reachability check of one registered device on this network. Sample devices are refused: their addresses are not real.
fn probe(aid: i64) -> R {
    let a = q1!("SELECT id,name,ip,source FROM assets WHERE id=?", aid)?.ok_or_else(|| Ex::value("unknown device"))?;
    if a.s("source") == "demo" {
        return Ok(json!({"ok": false, "sample": true, "note": "This is a sample device. Its address is not real, so a probe would test nothing."}));
    }
    let ip = ipaddr::ip(a.s("ip").trim()).map_err(|_| Ex::value("this device has no valid IP address"))?;
    if !(ipaddr::is_private(ip) || ip.is_loopback() || ipaddr::is_link_local(ip)) {
        bail!("AVT only probes devices on your own network (private addresses)");
    }
    let (t0, addr) = (now(), ip.to_string());
    let out = plus::ping(&addr);
    let icmp = out.contains("ttl=");
    let rtt = rx!(r"time[=<]\s*([\d.]+)\s*ms").captures(&out).and_then(|m| m[1].parse::<f64>().ok());
    let ports = [22u16, 53, 80, 443, 445, 3389];
    let on = plus::parallel(&ports, 6, |p| tcp_open((ip, *p).into()));
    let open: Vec<u16> = ports.iter().zip(on).filter(|(_, on)| *on).map(|(p, _)| *p).collect();
    let rdns = plus::rdns(&addr, 30.0).unwrap_or_default();
    let up = icmp || !open.is_empty();
    if up {
        x!("UPDATE assets SET last_seen=? WHERE id=?", now(), a.g("id"))?;
    }
    let list = open.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ");
    let tcp = if open.is_empty() { "none of the checked TCP ports open".into() } else { format!("open TCP ports: {list}") };
    let note = format!("{} from this computer ({}; {tcp}). A firewall can hide a device that is online.", if up { "Reachable" } else { "No answer" }, if icmp { "ICMP echo" } else { "no ICMP echo" });
    let res = json!({"ok": true, "reachable": up, "icmp": icmp, "rtt_ms": rtt, "open_ports": open, "checked_ports": ports, "rdns": cut(&rdns, 120), "ms": round0((now() - t0) * 1000.0), "note": note});
    let _ = auth::audit("device.probe", &format!("{} {addr}", a.s("name")), "ok", json!({"reachable": up, "ports": open}));
    core::add_log(a.i("id"), "probe", "info", &format!("Reachability probe: {}", if up { "reachable" } else { "no answer" }))?;
    Ok(res)
}
fn trust(aid: i64, tag: &str) -> R {
    if !matches!(tag, "" | "trusted" | "flagged") {
        bail!("tag must be trusted, flagged or empty");
    }
    let r = q1!("SELECT id,name FROM assets WHERE id=?", aid)?.ok_or_else(|| Ex::value("unknown device"))?;
    let shown = if tag.is_empty() { "none" } else { tag };
    x!("UPDATE assets SET trust=? WHERE id=?", tag, aid)?;
    let _ = auth::audit("device.trust", r.s("name"), "ok", json!({"tag": shown}));
    core::add_log(aid, "inventory", "info", &format!("Trust tag set to {shown}"))?;
    push("asset", &core::asset(aid)?.unwrap_or(Value::Null));
    Ok(json!({"id": aid, "trust": tag}))
}

pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x"]) || s.len() < 3 {
        return Ok(None);
    }
    let id = if s.len() == 4 && is_digits(s[3]) { Some(int_str(s[3])?) } else { None };
    ok(match (m, s[2], id) {
        ("GET", "prefs", _) => prefs_get()?,
        ("POST", "prefs", _) => prefs_save(d)?,
        ("GET", "netmap", _) => {
            let h = d.str_or("hours", "24");
            netmap(if is_digits(&h) { int_str(&h)? } else { 24 })?
        }
        ("POST", "probe", Some(id)) => probe(id)?,
        ("POST", "trust", Some(id)) => trust(id, &d.str_or("tag", ""))?,
        _ => return Ok(None),
    })
}
