//! avt_x.py: voice commands with confirmation, wake-word training, real system logs, weather, clock format, exam mode,
//! daily data limit, quiet hours. (Named xm because x! is the database macro.)
use crate::core::{self, add_log0 as add_log, fire, ips_in, playbook};
use crate::fetch::{self, Ask};
use crate::http::{Routed, ok, push};
use crate::os::{MAC, WIN, is_admin};
use crate::py::*;
use crate::team::{Job, job, propose};
use crate::{bail, db, net, plus, q, q1, rx, sec, voice as vc};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{LazyLock, Mutex};

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/x.json")).unwrap());

// ------------------------------------------------------------------ settings
pub fn save_into(s: &mut Value, d: &Value) -> R<()> {
    let ds = d.g("display");
    if matches!(ds.s("clock"), "12" | "24") {
        s["display"].put("clock", ds.s("clock"));
    }
    if matches!(ds.s("unit"), "C" | "F") {
        s["display"].put("unit", ds.s("unit"));
    }
    let m = d.g("me");
    if m.has("aliases") {
        let mut out: Vec<String> = vec![];
        for v in m.arr("aliases").iter().take(12) {
            let a = pystr(v).to_lowercase();
            let a = rx!(r"[^a-z0-9 ]").replace_all(&a, "");
            let a = cut(a.trim(), 30).to_string();
            if a.len() >= 2 && !out.contains(&a) {
                out.push(a);
            }
        }
        s["me"].put("aliases", out);
    }
    let c = d.g("campus");
    if c.has("quota_mb") {
        s["campus"].put("quota_mb", if c.t("quota_mb") { int(c.g("quota_mb"))?.clamp(0, 1000000) } else { 0 });
    }
    if c.has("quiet_on") {
        s["campus"].put("quiet_on", c.t("quiet_on"));
    }
    for k in ["quiet_from", "quiet_to"] {
        if c.has(k) {
            s["campus"].put(k, int(c.g(k))?.clamp(0, 23));
        }
    }
    let w = d.g("weather");
    if w.has("on") {
        s["weather"].put("on", w.t("on"));
    }
    Ok(())
}
pub fn public0() -> Value {
    let (mut d, s) = (sec::public0(), net::get());
    for sec in ["ai", "voice"] {
        d[sec].put("hint", tail(&vc::clean_key(s.g(sec).s("key")), 4));
        d[sec].put("key", "");
    }
    d
}
fn clock12() -> bool {
    net::get().g("display").s("clock") == "12"
}
/// A date and time in the clock format the user chose
pub fn tf(t: f64) -> String {
    strftime(if clock12() { "%a %d %b, %I:%M:%S %p" } else { "%a %d %b, %H:%M:%S" }, t)
}

// ------------------------------------------------------------------ weather (Open-Meteo, no key)
static WX: Mutex<(f64, Value)> = Mutex::new((0.0, Value::Null));

fn get(url: &str) -> R {
    fetch::open(Ask::get(url, 6.0).head("User-Agent", "AVT/1.3"))?.json()
}
fn set_city(city: &str) -> R {
    let city = cut(city.trim(), 60);
    let forget = || *WX.lock().unwrap() = (0.0, Value::Null);
    if city.is_empty() {
        net::update(|s| s["weather"].merge(&json!({"on": false, "city": "", "lat": null, "lon": null, "label": ""})))?;
        forget();
        return Ok(json!({"ok": true, "label": ""}));
    }
    let base = db::env("AVT_GEOCODE_URL").unwrap_or_else(|| T.s("GURL").into());
    let r = get(&format!("{base}?name={}&count=1", quote(city, "/"))).map_err(|e| Ex::value(format!("The weather service could not be reached: {}", net::err(&e))))?;
    let Some(g) = r.arr("results").first() else { bail!("No place called {city} was found. Try a bigger city nearby.") };
    let label = ["name", "admin1", "country_code"].iter().map(|k| or_s(g.g(k))).filter(|v| !v.is_empty()).collect::<Vec<_>>().join(", ");
    let (lat, lon) = (g.need("latitude")?.clone(), g.need("longitude")?.clone());
    net::update(|s| s["weather"].merge(&json!({"on": true, "city": city, "lat": lat, "lon": lon, "label": label})))?;
    forget();
    Ok(json!({"ok": true, "label": label}))
}
pub fn weather() -> Value {
    let s = net::get();
    let w = s.g("weather");
    if !w.t("on") || w.g("lat").is_null() {
        return json!({"on": false});
    }
    let mut c = WX.lock().unwrap();
    if now() - c.0 > 900.0 || c.1.is_null() {
        c.0 = now();
        let base = db::env("AVT_WEATHER_URL").unwrap_or_else(|| T.s("WURL").into());
        let u = format!("{base}?latitude={}&longitude={}&current=temperature_2m,relative_humidity_2m,weather_code,wind_speed_10m", w.g("lat"), w.g("lon"));
        let read = || -> R {
            let r = get(&u)?;
            let n = r.need("current")?;
            let t = n.need("temperature_2m")?;
            let code = if n.has("weather_code") { int(n.g("weather_code"))? } else { -1 };
            Ok(json!({"on": true, "label": w.g("label"), "c": t, "f": round(float(t)? * 9.0 / 5.0 + 32.0, 1), "text": T.g("WMO").str_or(&code.to_string(), "unknown"), "wind": n.g("wind_speed_10m"), "humidity": n.g("relative_humidity_2m"), "at": now()}))
        };
        c.1 = read().unwrap_or_else(|e| json!({"on": true, "label": w.g("label"), "error": format!("weather service did not answer: {}", cut(&net::err(&e), 80))}));
    }
    c.1.clone()
}

// ------------------------------------------------------------------ campus rules: exam mode, daily data limit, quiet hours
fn exam_set(d: &Value) -> R {
    if d.t("stop") {
        net::update(|s| s["campus"]["exam"].put("until", 0))?;
    } else {
        let mins = if d.t("minutes") { int(d.g("minutes"))?.clamp(1, 600) } else { 60 };
        let mut allow = vec![];
        for a in d.arr("allow").iter().take(30).map(pystr).filter(|a| !a.trim().is_empty()) {
            allow.push(net::norm_domain(&a)?);
        }
        let dept = or_s(d.g("dept"));
        let dept = cut(dept.trim(), 60);
        let e = json!({"until": now() + mins as f64 * 60.0, "dept": dept, "allow": allow});
        net::set(|s| s["campus"]["exam"].merge(&e));
        add_log(net::wifi_asset()?.i("id"), "policy", "ok", &format!("Focus mode started for {} for {mins} min; {} website(s) stay reachable", if dept.is_empty() { "all Wi-Fi users" } else { dept }, allow.len()))?;
        net::store()?;
    }
    push("avt", &json!({"changed": true}));
    campus()
}
pub fn campus() -> R {
    let s = net::get();
    let (c, e) = (s.g("campus"), s.g("campus").g("exam"));
    let mut depts: Vec<Value> = q!("SELECT DISTINCT dept FROM netusers WHERE dept!=''")?.iter().map(|r| r.g("dept").clone()).collect();
    depts.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    Ok(json!({"quota_mb": c.g("quota_mb"), "quiet_on": c.g("quiet_on"), "quiet_from": c.g("quiet_from"), "quiet_to": c.g("quiet_to"), "exam": {"active": e.f("until") > now(), "until": e.g("until"), "dept": e.g("dept"), "allow": e.g("allow")}, "depts": depts}))
}
/// What the website filter does with a lookup: exam mode first, then the normal rules.
pub fn dns_decide(ip: &str, name: &str) -> R<&'static str> {
    let s = net::get();
    let e = s.g("campus").g("exam");
    if e.f("until") > now() {
        let low = name.to_lowercase();
        let n = low.trim_end_matches('.');
        let open = e.arr("allow").iter().filter_map(|a| a.as_str()).any(|a| n == a || n.strip_suffix(a).is_some_and(|r| r.ends_with('.')));
        if let Some(u) = q1!("SELECT w.user, COALESCE(u.dept,'') AS dept FROM wifi w LEFT JOIN netusers u ON u.user=w.user WHERE w.online=1 AND w.ip=? ORDER BY w.id DESC LIMIT 1", ip)? {
            if (!e.t("dept") || u.s("dept") == e.s("dept")) && !open {
                let mut d = net::DNS.lock().unwrap();
                d.queries += 1;
                d.blocked += 1;
                drop(d);
                net::dnslog_add(ip, u.s("user"), name, "exam");
                return Ok("block");
            }
        }
    }
    net::dns_decide0(ip, name)
}
fn quota_check() -> R<()> {
    static SEEN: LazyLock<Mutex<HashSet<(String, String)>>> = LazyLock::new(Default::default);
    let mb = net::get().g("campus").i("quota_mb");
    if mb == 0 {
        return Ok(());
    }
    let day = strftime("%Y-%m-%d", now());
    for u in net::wifi_state()?.arr("users") {
        if u.i("today") > mb * 1048576 && SEEN.lock().unwrap().insert((u.s("user").into(), day.clone())) {
            let msg = format!("{} used {} today, over the daily limit of {mb} MB", u.s("user"), net::fmt_b(u.f("today")));
            let a = net::wifi_asset()?;
            add_log(a.i("id"), "policy", "warn", &msg)?;
            fire("quota", &a, &msg)?;
        }
    }
    Ok(())
}
fn quiet_now() -> bool {
    let s = net::get();
    let c = s.g("campus");
    let (h, a, b) = (hour(now()) as i64, c.i("quiet_from"), c.i("quiet_to"));
    c.t("quiet_on") && if a < b { (a..b).contains(&h) } else { h >= a || h < b }
}
/// core.ingest as every sender reaches it: RADIUS accounting, the log line itself, then the quiet-hours rule.
pub fn ingest(ident: &Value, msg: &str, sev: &Value, src: &str) -> R {
    let a = net::ingest(ident, msg, sev, src)?;
    if T.arr("QUIET_TYPES").contains(a.g("type")) && quiet_now() && rx!(i r"logged on|session started|login success|accepted password|badge accepted").is_match(msg) {
        let _ = fire("afterhours", &a, cut(msg, 200));
    }
    Ok(a)
}

// ------------------------------------------------------------------ real logs from this computer
#[derive(Default)]
struct Os {
    seen: HashSet<String>,
    order: VecDeque<String>,
    base: bool,
    note: &'static str,
}
static OS: LazyLock<Mutex<Os>> = LazyLock::new(|| Mutex::new(Os { note: "off", ..Default::default() }));

fn parse_unix(text: &str) -> Vec<(String, &'static str, String)> {
    text.lines().filter(|l| l.chars().count() > 20 && !l.starts_with("--")).map(|l| {
        let sev = if rx!(i r"fail|error|denied|invalid|refused").is_match(l) { "warn" } else { "info" };
        (l.to_string(), sev, cut(&rx!(r"^\S+\s+\S+\s+").replace(l, ""), 300).to_string())
    }).collect()
}
/// `wevtutil qe LOG /f:text`: (a key to know the event again, how serious it is, the message)
fn parse_wevt(text: &str, log: &str) -> Vec<(String, &'static str, String)> {
    let mut out = vec![];
    for e in format!("\n{text}").split("\nEvent[").skip(1) {
        let f = |k: &str| e.lines().find_map(|l| l.trim_start().strip_prefix(k)?.strip_prefix(':')).unwrap_or("").trim();
        let (id, date, from) = (f("Event ID"), f("Date"), f("Source"));
        if id.is_empty() || date.is_empty() {
            continue;
        }
        let who = rx!(r"Account Name:\s*(\S+)").captures_iter(e).last().map_or("?".into(), |m| m[1].to_string());
        let ip = rx!(r"Source Network Address:\s*([\d.]+)").captures(e).map(|m| m[1].to_string());
        let (msg, sev) = match (id, ip) {
            ("4625", ip) => (format!("Failed login for {who} from {} (Windows Security event 4625)", ip.unwrap_or("local".into())), "warn"),
            ("4624", Some(ip)) => (format!("login success for {who} from {ip} (Windows Security event 4624)"), "info"),
            ("4624" | "4634" | "4672", _) => continue,
            _ => {
                let what = e.split_once("Description:").map_or(String::new(), |d| d.1.split_whitespace().collect::<Vec<_>>().join(" "));
                let bad = rx!(i r"error|critical|warning|failure").is_match(f("Level"));
                (format!("[{log}] {from} event {id}: {}", cut(&what, 220)), if bad { "warn" } else { "info" })
            }
        };
        out.push((format!("{log}|{date}|{id}|{from}"), sev, msg));
    }
    out
}
fn windows_logs() -> Vec<(String, &'static str, String)> {
    let logs = ["System", "Application"].into_iter().chain(is_admin().then_some("Security"));
    logs.flat_map(|l| parse_wevt(&plus::run(&["wevtutil", "qe", l, "/c:15", "/rd:true", "/f:text"], 10.0), l)).collect()
}
fn unix_logs() -> Vec<(String, &'static str, String)> {
    let mut t = plus::run(&["journalctl", "-n", "40", "-o", "short-iso", "--no-pager"], 8.0);
    if t.is_empty() {
        for f in ["/var/log/auth.log", "/var/log/syslog", "/var/log/messages"] {
            if let Ok(b) = std::fs::read(f) {
                let s = String::from_utf8_lossy(&b).into_owned();
                t += &tail(&s, 6000).lines().skip(1).collect::<Vec<_>>().join("\n");
                t.push('\n');
            }
        }
    }
    parse_unix(&t)
}
fn oslogs() -> R<()> {
    let mut o = OS.lock().unwrap();
    if !net::get().g("perms2").t("oslogs") {
        (o.note, o.base) = ("off", false);
        return Ok(());
    }
    if MAC {
        o.note = "not available on macOS yet";
        return Ok(());
    }
    let items = if WIN { windows_logs() } else { unix_logs() };
    o.note = match (WIN, is_admin()) {
        (true, true) => "reading Windows event logs",
        (true, false) => "reading Windows event logs (start as administrator to include login events)",
        _ if items.is_empty() => "no readable system log found on this computer",
        _ => "reading this computer's system journal",
    };
    let mut fresh = vec![];
    for i in items {
        if o.seen.insert(i.0.clone()) {
            o.order.push_back(i.0.clone());
            if o.order.len() > 4000 {
                let old = o.order.pop_front().unwrap();
                o.seen.remove(&old);
            }
            fresh.push(i);
        }
    }
    if !o.base {
        o.base = true; // the first pass only records what already exists
        return Ok(());
    }
    drop(o);
    let h = plus::host_asset()?;
    for (_, sev, msg) in fresh.iter().rev().take(40) {
        ingest(h.g("id"), msg, &json!(sev), "oslog")?;
    }
    Ok(())
}
fn host_watch() -> R<()> {
    static ALERT: LazyLock<Mutex<HashMap<&str, f64>>> = LazyLock::new(Default::default);
    let all = plus::hist();
    let h = &all[all.len().saturating_sub(15)..];
    let once = |key: &'static str, every: f64, msg: String| -> R<()> {
        {
            let mut a = ALERT.lock().unwrap();
            if now() - a.get(key).copied().unwrap_or(0.0) <= every {
                return Ok(());
            }
            a.insert(key, now());
        }
        add_log(plus::host_asset()?.i("id"), "host", "warn", &msg)
    };
    if let Some(l) = h.last() {
        if h.len() >= 15 && h.iter().all(|m| m.f("cpu") > 92.0) {
            once("cpu", 300.0, format!("Processor above 92% for 30 seconds (now {}%)", pystr(l.g("cpu"))))?;
        }
        if l.f("mem") > 93.0 {
            once("mem", 600.0, format!("Memory almost full: {}% in use", pystr(l.g("mem"))))?;
        }
        if l.f("disk") > 92.0 {
            once("disk", 3600.0, format!("Disk almost full: {}% used", pystr(l.g("disk"))))?;
        }
    }
    quota_check()
}

// ------------------------------------------------------------------ voice commands with confirmation
pub fn norm(s: &str) -> String {
    s.to_lowercase().chars().filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit()).collect()
}
/// The option whose label fits a spoken name best: the same, the only one that contains it, or a close match.
pub fn pick(name: &str, options: &[(String, String)]) -> Option<(String, String)> {
    let n = norm(name);
    if n.is_empty() {
        return None;
    }
    if let Some(o) = options.iter().find(|o| norm(&o.0) == n) {
        return Some(o.clone());
    }
    let sub: Vec<_> = options.iter().filter(|o| { let l = norm(&o.0); l.contains(&n) || (l.len() > 3 && n.contains(&l)) }).collect();
    if sub.len() == 1 {
        return Some(sub[0].clone());
    }
    let labels: Vec<String> = options.iter().map(|o| norm(&o.0)).collect();
    let m = crate::difflib::close_match(&n, &labels, 0.74)?;
    options.iter().find(|o| norm(&o.0) == m).cloned()
}
fn spoken(t: &str) -> String {
    let t = rx!(r"\s+(dot|point)\s+").replace_all(t, ".").into_owned();
    rx!(r"\s+").replace_all(&t, " ").trim().into()
}
fn table(k: &str, hay: &str) -> Option<String> {
    T.arr(k).iter().find(|p| hay.contains(p[0].as_str().unwrap())).map(|p| p[1].as_str().unwrap().to_string())
}
/// The original X.voice: understands an English sentence. ops::voice adds other languages, team::voice the conversation.
pub fn voice0(text: &str) -> R {
    let (s, n) = (plus::get(), net::get());
    let raw = cut(text, 300);
    let mut names = vec![s.s("mascot_name").to_lowercase()];
    names.extend(n.g("me").arr("aliases").iter().map(pystr));
    names.sort_by_key(|n| std::cmp::Reverse(n.chars().count()));
    let mut t = format!(" {} ", rx!(r"[?!,]").replace_all(&raw.to_lowercase(), " "));
    for n in &names {
        t = t.replace(&format!(" {n} "), " ");
    }
    let t = rx!(r"\b(please|can you|could you|would you|hey|hello|hi|ok|okay|now|for me)\b").replace_all(&t, " ").into_owned();
    let t = rx!(r"\s+").replace_all(&t, " ").trim_matches([' ', '.']).to_string();
    let ans = |s: &str| Ok(json!({"kind": "answer", "say": s}));
    let act = |s: &str, act: &str, arg: Value| {
        let mut v = json!({"kind": "answer", "say": s, "do": act});
        if !arg.is_null() {
            v.put("arg", arg);
        }
        Ok(v)
    };
    let assistant = || -> R { Ok(json!({"kind": "answer", "say": crate::nextgen::assistant(raw)?.g("answer")})) };
    if t.is_empty() {
        return assistant();
    }
    if matches!(t.as_str(), "yes" | "confirm" | "do it" | "go ahead" | "no" | "cancel" | "stop") {
        return ans("Nothing is waiting for your confirmation.");
    }
    let mut users: Vec<(String, String)> = q!("SELECT user FROM netusers")?.iter().map(|r| (r.s("user").into(), r.s("user").into())).collect();
    users.extend(q!("SELECT user,name FROM netusers WHERE name!=''")?.iter().map(|r| (r.s("name").to_string(), r.s("user").to_string())));
    let either = |m: &regex::Captures| m.get(1).or(m.get(2)).map_or(String::new(), |g| g.as_str().to_string());
    let console = |c: String| -> Job { job(move || sec::command(&c)) };

    for (re, allow) in [
        (rx!(r"\A(?:block|deny|stop|cut|disable) (?:the )?(?:internet|access|wi-?fi)?\s*(?:for|of|to)?\s*(?:the )?user (.+)|\A(?:block|deny|stop|cut|disable) (?:the )?(?:internet|access) (?:for|of|to) (.+)"), false),
        (rx!(r"\A(?:allow|unblock|restore|enable|give) (?:the )?(?:internet|access|wi-?fi)?\s*(?:for|of|to|back to)?\s*(?:the )?user (.+)|\A(?:allow|unblock|restore|enable) (?:the )?(?:internet|access) (?:for|of|to) (.+)"), true),
    ] {
        let Some(m) = re.captures(&t) else { continue };
        let who = either(&m);
        let Some((_, u)) = pick(&who, &users) else { return ans(&format!("I could not find a Wi-Fi user called {who}.")) };
        let ask = format!("{} internet for {u}?", if allow { "Allow" } else { "Block" });
        return propose(&ask, job(move || {
            net::set_access("user", &u, allow)?;
            Ok(format!("{u} is {}.", if allow { "allowed again" } else { "blocked" }))
        }));
    }
    if let Some(m) = rx!(r"\A(unblock|allow|block) (?:the )?(?:website|site|domain) (.+)").captures(&t) {
        let Ok(d) = net::norm_domain(&spoken(&m[2]).replace(' ', "")) else { return ans(&format!("I did not catch a valid website name in '{}'. Say it like: block website example dot com.", &m[2])) };
        let block = &m[1] == "block";
        return propose(&format!("{} the website {d}?", if block { "Block" } else { "Unblock" }), console(format!("{} {d}", if block { "blocksite" } else { "unblocksite" })));
    }
    if let Some(m) = rx!(r"\A(unblock|block) (?:the )?(?:ip|address|attacker) (?:address )?(.+)").captures(&t) {
        let sp = spoken(&m[2]).replace(' ', "");
        let Some(ip) = ips_in(&sp).first().map(|s| s.to_string()) else { return ans("I did not catch a valid IP address.") };
        return propose(&format!("{} the address {ip}?", capitalize(&m[1])), console(format!("{} {ip}", &m[1])));
    }
    if let Some(m) = rx!(r"\A(isolate|quarantine|restore|release) (?:the )?(?:device |computer |server )?(.+)").captures(&t) {
        let devs: Vec<(String, String)> = q!("SELECT id,name FROM assets")?.iter().map(|r| (r.s("name").into(), r.i("id").to_string())).collect();
        let verb = if matches!(&m[1], "isolate" | "quarantine") { "isolate" } else { "restore" };
        let Some((name, id)) = pick(&m[2], &devs) else { return ans(&format!("I could not find a device called {}.", &m[2])) };
        return propose(&format!("{} {name}?", capitalize(verb)), console(format!("{verb} {id}")));
    }
    if rx!(r"\b(heal|clean|fix|make .*safe|secure)\b.*\b(system|network|server|everything)\b").is_match(&t) || matches!(t.as_str(), "heal" | "server safe" | "system clean") {
        let n = sec::heal_plan()?.iter().filter(|s| s.t("auto")).count();
        return propose(&format!("Run {n} automatic fix{} to heal the system?", if n != 1 { "es" } else { "" }), job(|| {
            let r = crate::twin::heal_run()?;
            Ok(format!("{} fixes applied, {} items need your decision, {} incidents still open.", r.arr("done").len(), r.arr("manual").len(), r.i("open")))
        }));
    }
    if let Some(m) = rx!(r"\A(?:run|start|launch|simulate|begin) (?:a |an |the )?(.+?)(?: attack)?(?: drill| simulation| test)?$").captures(&t) {
        if !t.contains("exam") {
            if let Some(key) = table("DRILL", &m[1]) {
                return propose(&format!("Launch the drill '{}'? It creates simulated alerts.", pystr(&core::scenario(&key)?[0])), job(move || {
                    let r = sec::drill(&key, &Value::Null, "normal")?;
                    Ok(format!("Drill launched against {}.", if r.t("target") { r.s("target") } else { "the network" }))
                }));
            }
        }
    }
    if rx!(r"\b(scan|find|discover|detect)\b.*\b(network|devices)\b").is_match(&t) {
        return propose("Scan this network for devices?", job(|| {
            let r = plus::discover(false)?;
            Ok(format!("{} neighbours seen, {} new.", r.i("found"), r.i("new")))
        }));
    }
    if let Some(m) = rx!(r"\A(?:resolve|close) incident (?:number )?(\d+)").captures(&t) {
        return propose(&format!("Mark incident {} as resolved?", &m[1]), console(format!("resolve {}", &m[1])));
    }
    if let Some(m) = rx!(r"\A(?:read|explain|describe|tell me about|what is) incident (?:number )?(\d+)").captures(&t) {
        let Ok(i) = int_str(&m[1]).and_then(core::inc) else { return ans(&format!("There is no incident {}.", &m[1])) };
        let name = pystr(i.g("asset"));
        let first = playbook(i.s("rule")).arr("now").first().and_then(|s| s.as_str()).ok_or_else(Ex::index)?;
        return act(&format!("Incident {}: {} on {name}, {}, {}. {} First step: {}.", i.i("id"), i.s("title"), i.s("sev"), i.s("status"), i.s("why"), core::fill(first, &name)), "openInc", i.g("id").clone());
    }
    let depts = || -> R<Vec<String>> { Ok(campus()?.arr("depts").iter().map(pystr).collect()) };
    let same = |v: Vec<String>| -> Vec<(String, String)> { v.into_iter().map(|d| (d.clone(), d)).collect() };
    if let Some(m) = rx!(r"\A(?:start|begin|turn on|enable) (?:exam|focus) mode(?: (?:for|in) (.+?))?(?: for (\d+) (minute|hour)s?)?$").captures(&t) {
        let who = m.get(1).map_or("", |g| g.as_str());
        let mut dep = String::new();
        if !matches!(who, "" | "everyone" | "all" | "all users") {
            let Some((_, d)) = pick(who, &same(depts()?)) else { return ans(&format!("I could not find a department called {who}.")) };
            dep = d;
        }
        let mins = m.get(2).map_or(Ok(60), |g| int_str(g.as_str()))? * if m.get(3).is_some_and(|g| g.as_str() == "hour") { 60 } else { 1 };
        let ask = format!("Start focus mode for {} for {mins} minutes? Their devices will only reach the allowed websites.", if dep.is_empty() { "all Wi-Fi users" } else { &dep });
        return propose(&ask, job(move || {
            exam_set(&json!({"dept": dep, "minutes": mins, "allow": net::get().g("campus").g("exam").g("allow")}))?;
            Ok("Exam mode is on.".into())
        }));
    }
    if rx!(r"\A(stop|end|turn off|disable) (?:exam|focus) mode").is_match(&t) {
        return propose("Stop focus mode now?", job(|| {
            exam_set(&json!({"stop": true}))?;
            Ok("Focus mode is off.".into())
        }));
    }
    if rx!(r"\Alock( the)?( screen| dashboard)?$").is_match(&t) {
        return act("Locking the screen.", "lock", Value::Null);
    }
    if rx!(r"\b(mute|be quiet|stop talking|sound off|voice off|silence)\b").is_match(&t) {
        return act("", "soundoff", Value::Null);
    }
    if rx!(r"\b(stop listening|microphone off|mic off)\b").is_match(&t) {
        return act("I have stopped listening.", "micoff", Value::Null);
    }
    if let Some(m) = rx!(r"\b(?:theme|mode|look)\b.*\b(obsidian|nova|night|day|light|dark|comfort)\b|\b(obsidian|nova|night|day|light|dark|comfort) (?:theme|mode)\b").captures(&t) {
        let th = match either(&m).as_str() {
            "day" | "light" => "day",
            "comfort" => "comfort",
            _ => "obsidian",
        };
        return act("Theme changed.", "theme", th.into());
    }
    if let Some(m) = rx!(r"\A(?:open|show|go to|switch to|take me to|display) (?:me )?(?:the )?(?:department|dept) (.+)").captures(&t) {
        let mut l: Vec<String> = vec![];
        for d in net::healthmap()?.arr("depts").iter().map(|d| pystr(d.g("dept"))).chain(depts()?) {
            if !l.contains(&d) {
                l.push(d);
            }
        }
        let Some((_, d)) = pick(&m[1], &same(l)) else { return ans(&format!("I could not find a department called {}.", &m[1])) };
        return act(&format!("Opening department {d}."), "dept", d.as_str().into());
    }
    if let Some(m) = rx!(r"\A(?:open|show|go to|switch to|take me to|display) (?:me )?(?:the )?(?:user|wi-?fi user) (.+)").captures(&t) {
        let Some((_, u)) = pick(&m[1], &users) else { return ans(&format!("I could not find a Wi-Fi user called {}.", &m[1])) };
        return act(&format!("Opening {u}."), "user", u.as_str().into());
    }
    if let Some(m) = rx!(r"\A(?:open|show|go to|switch to|take me to|display) (?:me )?(?:the )?(.+?)(?: page| menu| tab| screen)?$").captures(&t) {
        if let Some(pg) = table("NAV", &m[1]) {
            return Ok(json!({"kind": "nav", "page": pg, "say": format!("Opening {}.", m[1].trim())}));
        }
        if rx!(r"situation|attack|problem|what is wrong").is_match(&m[1]) {
            return act("Here is the situation.", "situation", Value::Null);
        }
    }
    if rx!(r"\bwhat(?:'s| is) the time\b|\bwhat time\b").is_match(&t) {
        return ans(&format!("It is {}.", strftime(if clock12() { "%I:%M %p" } else { "%H:%M" }, now())));
    }
    if rx!(r"\b(date|what day)\b").is_match(&t) && t.split_whitespace().count() <= 6 {
        return ans(&format!("Today is {}.", strftime("%A, %d %B %Y", now())));
    }
    if t.contains("weather") {
        let w = weather();
        if !w.t("on") {
            return ans("Weather is not set up. Add your city in Settings, Time and weather.");
        }
        if w.t("error") {
            return ans(&format!("I could not get the weather: {}", w.s("error")));
        }
        let f = n.g("display").s("unit") == "F";
        return ans(&format!("In {} it is {} degrees {}, {}, wind {} kilometres per hour.", w.s("label"), pystr(w.g(if f { "f" } else { "c" })), if f { "Fahrenheit" } else { "Celsius" }, w.s("text"), pystr(w.g("wind"))));
    }
    assistant()
}

pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x"]) || s.len() < 3 {
        return Ok(None);
    }
    ok(match (m, s[2]) {
        ("GET", "weather") => weather(),
        ("GET", "campus") => campus()?,
        ("GET", "oslog") => json!({"note": OS.lock().unwrap().note, "on": net::get().g("perms2").g("oslogs")}),
        ("POST", "city") => set_city(&d.str_or("city", ""))?,
        ("POST", "exam") => exam_set(d)?,
        ("POST", "keyrm") => {
            if !matches!(d.s("which"), "ai" | "voice") {
                bail!("which must be ai or voice");
            }
            net::put_key(d.s("which"), "")?;
            json!({"settings": crate::ops::public()})
        }
        _ => return Ok(None),
    })
}
/// P.set_demo with every module's part
pub fn set_demo(on: bool) -> R<()> {
    net::set_demo(on)?;
    if on && net::get().arr("sites").is_empty() {
        net::update(|s| s.put("sites", net::demo_sites()))?;
    }
    Ok(())
}
pub fn start() {
    plus::guard("oslogs", oslogs, 12.0);
    plus::guard("host-watch", host_watch, 10.0);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_event_log() {
        let head = |id: &str, level: &str| format!("  Log Name: Security\n  Source: Audit\n  Date: 2026-12-27T10:00:00.000\n  Event ID: {id}\n  Level: {level}\n  Description: \n");
        let t = format!("Event[0]:\n{}An account failed to log on.\nAccount Name:\t\t-\nAccount Name:\t\tbob\nSource Network Address:\t10.0.0.9\n\nEvent[1]:\n{}Special privileges.\n\nEvent[2]:\n{}The disk\nis bad.\n", head("4625", "Information"), head("4672", "Information"), head("7", "Error"));
        let l = parse_wevt(&t, "Security");
        assert_eq!(l.len(), 2);
        assert_eq!((l[0].1, l[0].2.as_str()), ("warn", "Failed login for bob from 10.0.0.9 (Windows Security event 4625)"));
        assert_eq!((l[1].1, l[1].2.as_str()), ("warn", "[Security] Audit event 7: The disk is bad."));
    }
}
