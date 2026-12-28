//! avt_ops.py: Admin/User mode with PIN and security question, Wi-Fi scanning, port checks, Wi-Fi log insights, agents and
//! investigations, stored metrics, time machine, spoken languages.
use crate::core::{self, add_log0 as add_log, asset};
use crate::http::{Refusal, Req, Routed, ctx, ok};
use crate::os::{MAC, WIN};
use crate::py::*;
use crate::{auth, bail, db, ipaddr, net, plus, q, q1, qn, rx, sec, voice as vc, x};
use std::collections::{HashMap, VecDeque};
use std::sync::{LazyLock, Mutex};

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/ops.json")).unwrap());

pub fn init() -> R<()> {
    db::script("CREATE TABLE IF NOT EXISTS metrics(ts REAL PRIMARY KEY, cpu REAL, mem REAL, disk REAL, rx REAL, tx REAL, wifi INTEGER, devs INTEGER, incs INTEGER);
CREATE TABLE IF NOT EXISTS ports(asset_id INTEGER, port INTEGER, name TEXT, ms REAL, ts REAL, PRIMARY KEY(asset_id, port));")
}

// ------------------------------------------------------------------ Admin mode / User mode
static TOKENS: LazyLock<Mutex<HashMap<String, f64>>> = LazyLock::new(Default::default);

fn my_token() -> String {
    ctx(|c| c.req.h("X-AVT-Admin").to_string())
}
pub fn is_admin() -> bool {
    if auth::enabled() {
        return auth::has("response.approve");
    }
    if !net::get().g("sec").t("pin") {
        return true;
    }
    TOKENS.lock().unwrap().get(&my_token()).is_some_and(|t| *t > now())
}
/// Only used while no accounts exist; afterwards roles decide.
pub fn guard(_: &Req, m: &str, p: &str) -> Refusal {
    if auth::enabled() {
        return None;
    }
    let no = |s: &str| Some((403, s.to_string()));
    if m != "GET" && p != "/api/x/voiceok" && !T.arr("USER_OK").iter().any(|u| p.starts_with(u.as_str().unwrap())) && !is_admin() {
        return no("Admin mode is needed for this. Press 'User mode' in the top bar and enter the PIN.");
    }
    if p == "/api/x/voiceok" && !is_admin() {
        return no("Only an admin can approve changes. Switch to Admin mode first.");
    }
    None
}
fn token() -> String {
    let mut l = TOKENS.lock().unwrap();
    l.retain(|_, v| *v >= now());
    let t = token_urlsafe(24);
    l.insert(t.clone(), now() + 8.0 * 3600.0);
    t
}
fn ahash(ans: &str, salt: &str) -> String {
    let low = ans.trim().to_lowercase();
    sec::pin_hash(&rx!(r"\s+").replace_all(&low, " "), salt)
}
fn good_pin(p: &str) -> bool {
    rx!(r"\A\d{4,8}\z").is_match(p)
}
fn pin_set(d: &Value) -> R {
    let s = net::get();
    let s = s.g("sec");
    let pin = d.str_or("pin", "");
    if s.t("pin") && !is_admin() {
        sec::pin_rate()?;
        if !sec::pin_ok(&d.str_or("current", "")) {
            bail!("The current PIN is wrong.");
        }
    }
    if pin.is_empty() {
        TOKENS.lock().unwrap().clear();
        reset_pin()?;
        sec::audit("Screen PIN removed: everyone is admin again")?;
        return Ok(json!({"has_pin": false, "has_q": false, "token": ""}));
    }
    if !good_pin(&pin) {
        bail!("The PIN must be 4 to 8 digits.");
    }
    let (qs, an) = (d.str_or("question", ""), d.str_or("answer", ""));
    let (qs, an) = (cut(qs.trim(), 120), an.trim());
    let mut new = json!({});
    if !qs.is_empty() || !an.is_empty() {
        if qs.chars().count() < 5 || an.chars().count() < 3 {
            bail!("Write a security question (5+ characters) and an answer (3+ characters), or leave both empty.");
        }
        let salt = token_hex(8);
        new = json!({"q": qs, "a": ahash(an, &salt), "asalt": salt});
    }
    let has_q = s.t("a") || new.t("a");
    let salt = token_hex(8);
    new.merge(&json!({"pin": sec::pin_hash(&pin, &salt), "salt": salt}));
    net::update(|s| s["sec"].merge(&new))?;
    sec::audit(&format!("Admin PIN set{}", if qs.is_empty() { "" } else { " with a security question" }))?;
    Ok(json!({"has_pin": true, "has_q": has_q, "token": token()}))
}
/// Remove the PIN and the security question (also: --reset-pin).
pub fn reset_pin() -> R<()> {
    net::update(|s| s["sec"].merge(&json!({"pin": "", "salt": "", "q": "", "a": "", "asalt": ""})))
}
fn pin_reset(d: &Value) -> R {
    let s = net::get();
    let s = s.g("sec");
    sec::pin_rate()?;
    if !s.t("a") {
        bail!("No security question was set. On this computer, stop AVT and run: python app.py --reset-pin");
    }
    if !same(ahash(&d.str_or("answer", ""), s.s("asalt")).as_bytes(), s.s("a").as_bytes()) {
        bail!("That answer is not right.");
    }
    let pin = d.str_or("pin", "");
    if !good_pin(&pin) {
        bail!("The new PIN must be 4 to 8 digits.");
    }
    let salt = token_hex(8);
    let h = sec::pin_hash(&pin, &salt);
    net::update(|s| s["sec"].merge(&json!({"salt": salt, "pin": h})))?;
    sec::audit("Admin PIN reset with the security question")?;
    Ok(json!({"ok": true, "token": token()}))
}
/// The settings as the dashboard gets them (N.public).
pub fn public() -> Value {
    let (mut d, s) = (crate::xm::public0(), net::get());
    let s = s.g("sec");
    d["sec"].merge(&json!({"has_q": s.t("a"), "question": s.g("q")}));
    d
}

// ------------------------------------------------------------------ real Wi-Fi scan (what this computer's radio can see)
/// Split a line of nmcli's terse output; "\:" is a colon inside a field.
fn nmcli_fields(l: &str) -> Vec<String> {
    let l = l.replace("\\:", "\u{0}");
    l.split(':').map(|p| p.replace('\u{0}', ":")).collect()
}
fn num(s: &str) -> Value {
    if is_digits(s) { s.parse::<i64>().map_or(Value::Null, Value::from) } else { Value::Null }
}
fn parse_nmcli(text: &str) -> Vec<Value> {
    let f = text.lines().map(nmcli_fields).filter(|f| f.len() >= 5 && rx!(r"\A[0-9A-Fa-f:]{17}\z").is_match(&f[1]));
    f.map(|f| json!({"ssid": if f[0].is_empty() { "(hidden network)" } else { &f[0] }, "bssid": f[1].to_lowercase(), "channel": num(&f[2]), "signal": num(&f[3]), "auth": f[4], "radio": "", "band": ""})).collect()
}
/// `netsh wlan show networks mode=bssid`
fn parse_netsh(text: &str) -> Vec<Value> {
    let (mut out, mut ssid, mut auth): (Vec<Value>, Option<String>, String) = Default::default();
    let mut inside = false; // below an access point's own line, not only its network's
    for l in text.lines() {
        if let Some(m) = rx!(r"^\s*SSID \d+\s*:\s*(.*)$").captures(l) {
            let n = m[1].trim();
            (ssid, auth, inside) = (Some(if n.is_empty() { "(hidden network)" } else { n }.into()), String::new(), false);
        } else if let (Some(m), Some(s)) = (rx!(r"^\s*BSSID \d+\s*:\s*([0-9a-fA-F:]{17})").captures(l), &ssid) {
            out.push(json!({"ssid": s, "bssid": m[1].to_lowercase(), "auth": auth, "signal": null, "channel": null, "radio": "", "band": ""}));
            inside = true;
        } else if let Some(m) = rx!(r"^\s*([A-Za-z ]+?)\s*:\s*(.+)$").captures(l) {
            let (k, v) = (m[1].trim().to_lowercase(), m[2].trim());
            match (k.as_str(), out.last_mut().filter(|_| inside)) {
                ("authentication", None) => auth = v.into(),
                ("signal", Some(a)) => a.put("signal", num(v.trim_end_matches('%'))),
                ("channel", Some(a)) => a.put("channel", num(v)),
                ("radio type", Some(a)) => a.put("radio", v),
                ("band", Some(a)) => a.put("band", v),
                _ => {}
            }
        }
    }
    out
}
fn channel_advice(items: &[Value], mine: &Value) -> Vec<String> {
    let (mut c24, mut c5): (Vec<(i64, i64)>, Vec<(i64, i64)>) = Default::default();
    for ch in items.iter().map(|i| i.i("channel")).filter(|c| *c != 0) {
        let l = if ch <= 14 { &mut c24 } else { &mut c5 };
        match l.iter_mut().find(|(c, _)| *c == ch) {
            Some(e) => e.1 += 1,
            None => l.push((ch, 1)),
        }
    }
    let mut adv = vec![];
    if !c24.is_empty() {
        let load = |ch: i64| c24.iter().filter(|(c, _)| (c - ch).abs() <= 4).map(|(_, n)| n).sum::<i64>();
        let best = [1, 6, 11].into_iter().min_by_key(|c| load(*c)).unwrap();
        adv.push(format!("2.4 GHz: {} access points are visible. Overlap around channel 1: {}, channel 6: {}, channel 11: {}. Channel {best} is the least crowded here.", c24.iter().map(|c| c.1).sum::<i64>(), load(1), load(6), load(11)));
        let mut odd: Vec<i64> = c24.iter().map(|c| c.0).filter(|c| ![1, 6, 11].contains(c)).collect();
        odd.sort();
        if !odd.is_empty() {
            adv.push(format!("Access points on channels {} overlap two of the standard channels (1, 6, 11) and disturb both. Move them if they are yours.", odd.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(", ")));
        }
    }
    c5.sort_by_key(|c| -c.1);
    let busy: Vec<String> = c5.iter().take(3).filter(|c| c.1 >= 3).map(|(c, n)| format!("{c} ({n})")).collect();
    if !busy.is_empty() {
        adv.push(format!("5 GHz: these channels are shared by three or more access points: {}. Spread your own access points to quieter channels.", busy.join(", ")));
    }
    if let Ok(ch) = mine.s("channel").parse::<i64>() {
        let same = items.iter().filter(|i| i.i("channel") == ch && i.s("bssid") != mine.s("bssid").to_lowercase()).count();
        if same >= 3 {
            adv.push(format!("This computer's own connection is on channel {ch}, shared with {same} other access points. Expect slower Wi-Fi at busy times."));
        }
    }
    if adv.is_empty() { vec!["No channel crowding found in what this computer can see.".into()] } else { adv }
}
fn my_wifi() -> Option<Value> {
    if WIN {
        let mut w = Some(net::windows_wifi()).filter(|w| !w.is_null())?;
        let pct: i64 = w.s("signal").chars().filter(char::is_ascii_digit).collect::<String>().parse().unwrap_or(0);
        w.merge(&json!({"pct": pct, "dbm": round0(pct as f64 / 2.0 - 100.0)}));
        return Some(w);
    }
    let out = plus::run(&["nmcli", "-t", "-f", "active,ssid,bssid,signal,chan,rate", "dev", "wifi"], 5.0);
    let f = out.lines().map(nmcli_fields).filter(|f| f[0] == "yes" && f.len() >= 6).last()?;
    let pct: i64 = f[3].chars().filter(char::is_ascii_digit).collect::<String>().parse().unwrap_or(0);
    Some(json!({"ssid": f[1], "bssid": f[2].to_lowercase(), "signal": format!("{}%", f[3]), "channel": f[4], "rate": f[5], "radio": null, "security": null, "pct": pct, "dbm": round0(pct as f64 / 2.0 - 100.0)}))
}
static SIG: Mutex<VecDeque<(f64, i64)>> = Mutex::new(VecDeque::new());
fn sig_tick() -> R<()> {
    static LAST: Mutex<(String, f64)> = Mutex::new((String::new(), 0.0));
    let Some(w) = my_wifi() else { return Ok(()) };
    let pct = w.i("pct");
    {
        let mut s = SIG.lock().unwrap();
        s.push_back((now(), pct));
        if s.len() > 360 {
            s.pop_front();
        }
    }
    let mut l = LAST.lock().unwrap();
    let id = plus::host_asset()?.i("id");
    if !l.0.is_empty() && w.t("bssid") && w.s("bssid") != l.0 {
        add_log(id, "wifi", "info", &format!("This computer moved to another access point: {} on {} (signal {pct}%)", w.s("bssid"), w.s("ssid")))?;
    }
    if w.t("bssid") {
        l.0 = w.s("bssid").into();
    }
    if pct < 35 && now() - l.1 > 300.0 {
        l.1 = now();
        add_log(id, "wifi", "warn", &format!("This computer's Wi-Fi signal is weak: {pct}% ({} dBm) on {}", w.i("dbm"), w.s("ssid")))?;
    }
    Ok(())
}
fn wifi_scan() -> Value {
    let raw = if MAC {
        String::new()
    } else if WIN {
        plus::run(&["netsh", "wlan", "show", "networks", "mode=bssid"], 12.0)
    } else {
        plus::run(&["nmcli", "-t", "-f", "SSID,BSSID,CHAN,SIGNAL,SECURITY", "dev", "wifi", "list"], 12.0)
    };
    let mut items = if WIN { parse_netsh(&raw) } else { parse_nmcli(&raw) };
    let note = if !items.is_empty() {
        String::new()
    } else if MAC {
        "Scanning nearby Wi-Fi is not available on macOS in this version.".into()
    } else if raw.to_lowercase().contains("location") {
        "Windows is blocking Wi-Fi scanning: turn on Location services (Settings > Privacy & security > Location, and allow desktop apps), then scan again.".into()
    } else if raw.trim().is_empty() {
        "This computer has no Wi-Fi adapter that AVT can read, or the Wi-Fi tool is missing (Windows: netsh, Linux: nmcli). A wired-only computer cannot scan Wi-Fi.".into()
    } else {
        format!("The Wi-Fi tool answered but listed no networks: {}", cut(raw.trim(), 160))
    };
    for i in &mut items {
        i.put("dbm", i.g("signal").as_i64().map(|s| round0(s as f64 / 2.0 - 100.0)));
        if !i.t("band") {
            i.put("band", if (1..=14).contains(&i.i("channel")) { "2.4 GHz" } else { "5 GHz or 6 GHz" });
        }
    }
    items.sort_by_key(|i| -i.i("signal"));
    let mine = my_wifi().unwrap_or(Value::Null);
    let s = SIG.lock().unwrap();
    let history: Vec<Value> = s.iter().skip(s.len().saturating_sub(120)).map(|(t, p)| json!({"ts": t, "pct": p})).collect();
    json!({"items": items, "note": note, "mine": mine, "advice": if items.is_empty() { vec![] } else { channel_advice(&items, &mine) }, "history": history})
}

// ------------------------------------------------------------------ open-port check (built in; nmap is used for discovery when installed)
fn risky(p: i64) -> &'static str {
    T.g("RISKY").s(&p.to_string())
}
fn is_db(p: i64) -> bool {
    T.arr("DBPORTS").contains(&json!(p))
}
fn tools() -> Value {
    json!({"nmap": plus::which("nmap").is_some(), "tshark": plus::which("tshark").is_some(), "note": "AVT's own scanner works without extra tools. If nmap is installed, Deep scan uses it to find devices faster. Wireshark/tshark and Autopsy are separate programs: use AVT's evidence export with them."})
}
pub fn portscan(aid: &Value) -> R {
    if !plus::perm("sweep") {
        bail!("Turn on 'Actively check devices' in Settings > Permissions first. Only scan devices you are responsible for.");
    }
    let a = asset(int(aid)?)?.filter(|a| a.t("ip")).ok_or_else(|| Ex::value("This device has no IP address to check."))?;
    let ports: Vec<(i64, &'static str)> = T.g("PORTS").as_object().unwrap().iter().map(|(p, n)| (p.parse().unwrap(), n.as_str().unwrap())).collect();
    let probe = |p: &(i64, &'static str)| {
        use std::net::ToSocketAddrs;
        let t = std::time::Instant::now();
        let to = (a.s("ip"), p.0 as u16).to_socket_addrs().ok()?.next()?;
        std::net::TcpStream::connect_timeout(&to, std::time::Duration::from_millis(600)).ok()?;
        Some((p.0, p.1, round(t.elapsed().as_secs_f64() * 1000.0, 1)))
    };
    let res: Vec<(i64, &'static str, f64)> = plus::parallel(&ports, 21, probe).into_iter().flatten().collect();
    x!("DELETE FROM ports WHERE asset_id=?", a.g("id"))?;
    for (p, n, ms) in &res {
        x!("INSERT INTO ports(asset_id,port,name,ms,ts) VALUES(?,?,?,?,?)", a.g("id"), p, n, ms, now())?;
    }
    let bad: Vec<&str> = res.iter().filter(|r| !risky(r.0).is_empty()).map(|r| r.1).collect();
    let open = res.iter().map(|r| r.0.to_string()).collect::<Vec<_>>().join(", ");
    add_log(a.i("id"), "portcheck", if bad.is_empty() { "info" } else { "warn" }, &format!("Port check: {} open ({}){}", res.len(), if open.is_empty() { "none" } else { &open }, if bad.is_empty() { String::new() } else { format!("; risky: {}", bad.join(", ")) }))?;
    sec::audit(&format!("Port check on {}", a.s("name")))?;
    let list: Vec<Value> = res.iter().map(|(p, n, ms)| json!({"port": p, "name": n, "ms": ms, "risk": risky(*p), "db": is_db(*p)})).collect();
    Ok(json!({"asset": a.g("name"), "ip": a.g("ip"), "open": list, "checked": ports.len()}))
}
pub fn ping_sweep() -> R<i64> {
    let Some(nm) = plus::which("nmap") else { return plus::ping_sweep0() };
    let net = ipaddr::network(&format!("{}/24", plus::my_ip()), false)?;
    if net.addr.is_loopback() {
        return plus::ping_sweep0();
    }
    plus::run(&[&nm, "-sn", "-n", "-T4", &net.to_string()], 60.0);
    Ok(net.count() as i64 - 2)
}

// ------------------------------------------------------------------ Wi-Fi / network log insights
pub fn analyze_text(text: &str) -> Value {
    static KW: LazyLock<Vec<(String, regex::Regex)>> = LazyLock::new(|| T.g("KW").as_object().unwrap().iter().map(|(k, r)| (k.clone(), regex::RegexBuilder::new(r.as_str().unwrap()).case_insensitive(true).build().unwrap())).collect());
    let lines: Vec<&str> = cut(text, 400000).lines().filter(|l| !l.trim().is_empty()).collect();
    let mut out = vec![];
    for (k, re) in KW.iter() {
        let hit: Vec<&&str> = lines.iter().filter(|l| re.is_match(l)).collect();
        if !hit.is_empty() {
            out.push(json!({"issue": k.replace('_', " "), "count": hit.len(), "sample": cut(hit[0], 200), "advice": T.g("ADVICE").g(k)}));
        }
    }
    let sum = out.iter().map(|i| format!("{}: {}", i.s("issue"), i.i("count"))).collect::<Vec<_>>().join(", ");
    out.sort_by_key(|i| -i.i("count"));
    json!({"lines": lines.len(), "issues": out, "summary": if sum.is_empty() { "No known problem patterns found.".into() } else { sum }})
}
pub fn wifi_insights() -> R {
    let t = now();
    let logs: Vec<String> = q!("SELECT msg FROM logs WHERE ts>? AND src IN ('wifi','syslog','oslog','http','presence') ORDER BY id DESC LIMIT 4000", t - 86400.0)?.iter().map(|r| r.s("msg").to_string()).collect();
    let mut out: Vec<Value> = analyze_text(&logs.join("\n")).arr("issues").iter().map(|i| json!({"sev": if i.i("count") >= 5 { "warn" } else { "info" }, "title": format!("{}: {} log line(s) in the last 24 hours", capitalize(i.s("issue")), i.i("count")), "detail": i.g("sample"), "advice": i.g("advice")})).collect();
    for r in q!("SELECT user, COUNT(*) c FROM wifi WHERE start>? GROUP BY user HAVING c>=4 ORDER BY c DESC LIMIT 5", t - 3600.0)? {
        out.push(json!({"sev": "warn", "title": format!("{} reconnected {} times in the last hour", r.s("user"), r.i("c")), "detail": "Repeated reconnects from one user", "advice": "Likely weak signal or a roaming problem at that user's location. Check the signal tracker and the access point they use."}));
    }
    for r in q!("SELECT ap, COUNT(*) c FROM wifi WHERE online=1 AND ap!='' GROUP BY ap HAVING c>=25")? {
        out.push(json!({"sev": "warn", "title": format!("Access point {} carries {} users", r.s("ap"), r.i("c")), "detail": "High client load", "advice": "Above roughly 25 active users per radio, speed drops. Add an access point or balance users."}));
    }
    for r in q!("SELECT user, ap, rssi FROM wifi WHERE online=1 AND rssi IS NOT NULL AND rssi<-75 LIMIT 6")? {
        out.push(json!({"sev": "info", "title": format!("{} has a weak signal ({} dBm) on {}", r.s("user"), r.i("rssi"), r.s("ap")), "detail": "Weak signal", "advice": "Check access-point placement and transmit power near this user."}));
    }
    Ok(json!({"items": out}))
}

// ------------------------------------------------------------------ stored metrics, analytics, time machine
fn metric_tick() -> R<()> {
    // right after the start, wait for the first reading
    for _ in 0..20 {
        if !plus::hist().is_empty() {
            break;
        }
        sleep(0.1);
    }
    let m = plus::host_now();
    if !truthy(&m) {
        return Ok(());
    }
    let st = core::stats()?;
    x!("INSERT OR REPLACE INTO metrics(ts,cpu,mem,disk,rx,tx,wifi,devs,incs) VALUES(?,?,?,?,?,?,?,?,?)", now(), m.g("cpu"), m.g("mem"), m.g("disk"), m.g("rx"), m.g("tx"), qn!("SELECT COUNT(*) c FROM wifi WHERE online=1")?, st.g("online"), st.g("open"))?;
    x!("DELETE FROM metrics WHERE ts<?", now() - 7.0 * 86400.0).map(drop)
}
pub fn analytics(hours: &Value) -> R {
    let (t, hours) = (now(), int(hours)?.clamp(1, 168));
    let rows = q!("SELECT * FROM metrics WHERE ts>? ORDER BY ts", t - hours as f64 * 3600.0)?;
    let step = (rows.len() / 160).max(1);
    let per_hour: Vec<Value> = q!("SELECT CAST(ts/3600 AS INTEGER) h, COUNT(*) c FROM logs WHERE ts>? GROUP BY h ORDER BY h", t - 86400.0)?.iter().map(|r| json!({"ts": r.i("h") * 3600, "n": r.g("c")})).collect();
    let per_day: Vec<Value> = q!("SELECT date(ts,'unixepoch','localtime') d, COUNT(*) c FROM incidents WHERE ts>? GROUP BY d ORDER BY d", t - 7.0 * 86400.0)?.iter().map(|r| json!({"day": r.g("d"), "n": r.g("c")})).collect();
    let top: Vec<Value> = q!("SELECT user, SUM(rx+tx) b FROM wifi WHERE start>=? GROUP BY user HAVING b>0 ORDER BY b DESC LIMIT 8", midnight(t))?.iter().map(|r| json!({"user": r.g("user"), "bytes": r.g("b")})).collect();
    Ok(json!({"hours": hours, "series": rows.iter().step_by(step).collect::<Vec<_>>(), "per_hour": per_hour, "per_day": per_day, "top_users": top}))
}
fn timemachine(ts: f64) -> R {
    let (a, b) = (ts - 600.0, ts + 600.0);
    Ok(json!({"ts": ts, "metrics": q1!("SELECT * FROM metrics WHERE ts BETWEEN ? AND ? ORDER BY ABS(ts-?) LIMIT 1", ts - 900.0, ts + 900.0, ts)?,
        "logs": q!("SELECT l.ts,l.sev,l.src,l.msg,COALESCE(a.name,'?') AS asset FROM logs l LEFT JOIN assets a ON a.id=l.asset_id WHERE l.ts BETWEEN ? AND ? ORDER BY l.id DESC LIMIT 250", a, b)?,
        "incidents": q!("SELECT i.id,i.ts,i.title,i.sev,i.status,COALESCE(a.name,'?') AS asset FROM incidents i LEFT JOIN assets a ON a.id=i.asset_id WHERE i.ts<=? AND (i.status!='resolved' OR i.updated>=?) ORDER BY i.ts DESC LIMIT 40", b, a)?,
        "users": q!("SELECT user,ap,ip,start,stop FROM wifi WHERE start<=? AND (stop IS NULL OR stop>=?) ORDER BY start DESC LIMIT 80", ts, ts)?,
        "actions": q!("SELECT ts,ip,what FROM audit WHERE ts BETWEEN ? AND ? ORDER BY id DESC LIMIT 60", a, b)?, "first": q1!("SELECT MIN(ts) m FROM logs")?.map(|r| r.g("m").clone())}))
}
/// Activity for the 24 hours around a moment, in 15-minute steps, for the Time machine strip.
fn tmbar(ts: f64) -> R {
    let t = now();
    let end = if ts > t - 79200.0 { t } else { t.min(ts + 43200.0) };
    let start = end - 86400.0;
    let mut b: Vec<Value> = (0..96).map(|i| json!({"t": start + i as f64 * 900.0, "n": 0, "bad": 0})).collect();
    for r in q!("SELECT CAST((ts-?)/900 AS INTEGER) b, COUNT(*) n, SUM(sev IN ('crit','warn')) bad FROM logs WHERE ts>=? AND ts<? GROUP BY b", start, start, end)? {
        if let Some(e) = b.get_mut(r.i("b") as usize) {
            e.put("n", r.g("n").clone());
            e.put("bad", r.i("bad"));
        }
    }
    Ok(json!({"start": start, "end": end, "buckets": b, "incidents": q!("SELECT ts,sev,title FROM incidents WHERE ts>=? AND ts<? ORDER BY ts LIMIT 200", start, end)?}))
}

// ------------------------------------------------------------------ agents and investigations
fn f(agent: &str, sev: i64, text: impl Into<String>, ev: Vec<String>) -> Value {
    json!({"agent": agent, "sev": sev, "text": text.into(), "evidence": ev[..ev.len().min(6)]})
}
fn names(rows: &[Value]) -> Vec<String> {
    rows.iter().map(|r| pystr(r.g("name"))).collect()
}
fn a_server() -> R<Vec<Value>> {
    const A: &str = "Server agent";
    let h = plus::hist();
    let Some(l) = h.last() else { return Ok(vec![f(A, 0, "No measurements from this computer yet.", vec![])]) };
    let cpu = round(h.iter().map(|m| m.f("cpu")).sum::<f64>() / h.len() as f64, 1);
    let peak = h.iter().map(|m| m.f("cpu")).fold(0.0, f64::max);
    let mut out = vec![f(A, if cpu > 85.0 { 2 } else { 0 }, format!("Processor load on this computer averaged {cpu:?}% over the last two minutes{}", if cpu > 85.0 { " - that is high." } else { "." }), vec![format!("peak {peak:?}%")])];
    if l.f("mem") > 88.0 {
        out.push(f(A, 2, format!("Memory is {}% full.", pystr(l.g("mem"))), vec![]));
    }
    if l.f("disk") > 88.0 {
        out.push(f(A, 2, format!("Disk is {}% full.", pystr(l.g("disk"))), vec![]));
    }
    let off = q!("SELECT name FROM assets WHERE type='Server' AND status!='online'")?;
    if !off.is_empty() {
        out.push(f(A, 3, format!("{} server(s) are not online.", off.len()), names(&off)));
    }
    Ok(out)
}
fn a_network() -> R<Vec<Value>> {
    const A: &str = "Network agent";
    let mut out = vec![];
    let (off, un) = (q!("SELECT name FROM assets WHERE status='offline'")?, q!("SELECT name, ip FROM assets WHERE managed=0")?);
    if !off.is_empty() {
        out.push(f(A, 2, format!("{} device(s) are offline.", off.len()), names(&off)));
    }
    if !un.is_empty() {
        out.push(f(A, 1, format!("{} unknown device(s) are on the network.", un.len()), un.iter().map(|r| format!("{} {}", pystr(r.g("name")), pystr(r.g("ip")))).collect()));
    }
    if let Some(w) = my_wifi() {
        out.push(f(A, if w.i("pct") < 40 { 2 } else { 0 }, format!("This computer's Wi-Fi signal is {}% ({} dBm) on {}.", w.i("pct"), w.i("dbm"), w.s("ssid")), vec![format!("channel {}", w.s("channel")), format!("link speed {}", w.s("rate"))]));
    }
    let m = plus::host_now();
    if !m.g("rx").is_null() {
        out.push(f(A, 0, format!("Traffic on this computer: {}/s down, {}/s up.", net::fmt_b(m.f("rx")), net::fmt_b(m.f("tx"))), vec![]));
    }
    Ok(if out.is_empty() { vec![f(A, 0, "No network problems seen from this computer.", vec![])] } else { out })
}
fn a_wifi() -> R<Vec<Value>> {
    const A: &str = "Wi-Fi agent";
    let it = wifi_insights()?;
    let on = qn!("SELECT COUNT(*) c FROM wifi WHERE online=1")?;
    if it.arr("items").is_empty() {
        return Ok(vec![f(A, 0, if on > 0 { format!("{on} Wi-Fi user(s) online; no problem patterns in the Wi-Fi logs.") } else { "No Wi-Fi user data is arriving. Connect your Wi-Fi controller (Connect page) to see users.".into() }, vec![])]);
    }
    Ok(it.arr("items").iter().take(4).map(|i| f(A, if i.s("sev") == "warn" { 2 } else { 1 }, format!("{}. {}", i.s("title"), i.s("advice")), vec![i.s("detail").into()])).collect())
}
fn a_security() -> R<Vec<Value>> {
    const A: &str = "Security agent";
    let inc = q!("SELECT i.title, i.sev, i.status, COALESCE(a.name,'?') AS asset FROM incidents i LEFT JOIN assets a ON a.id=i.asset_id WHERE i.status!='resolved' ORDER BY i.ts DESC")?;
    if inc.is_empty() {
        return Ok(vec![f(A, 0, "No open security incidents.", vec![])]);
    }
    let crit = inc.iter().filter(|i| matches!(i.s("sev"), "critical" | "high") && i.s("status") == "open").count();
    Ok(vec![f(A, if crit > 0 { 3 } else { 1 }, format!("{} open incident(s), {crit} of them serious and not yet contained.", inc.len()), inc.iter().map(|i| format!("{} on {} ({}, {})", i.s("title"), i.s("asset"), i.s("sev"), i.s("status"))).collect())])
}
fn dns_running() -> bool {
    net::get().g("dns").t("on") && net::DNS.lock().unwrap().err.is_empty()
}
fn a_web() -> R<Vec<Value>> {
    let b: Vec<Value> = net::dnslog().into_iter().filter(|d| d.s("verdict") != "allow" && now() - d.f("ts") < 3600.0).collect();
    let text = if !b.is_empty() { format!("{} blocked website lookup(s) in the last hour.", b.len()) } else if dns_running() { "The website filter is running; nothing blocked in the last hour.".into() } else { "The website filter is off, so lookups are not being checked.".into() };
    let ev = b[b.len().saturating_sub(6)..].iter().map(|d| format!("{} -> {}", if d.t("user") { d.s("user") } else { d.s("ip") }, d.s("name"))).collect();
    Ok(vec![f("Web filter agent", !b.is_empty() as i64, text, ev)])
}
const DBSQL: &str = "port IN (1433,1521,3306,5432,6379,27017)";
fn a_database() -> R<Vec<Value>> {
    const A: &str = "Database agent";
    let rows = q!(&format!("SELECT p.port, p.name, p.ms, a.name AS asset FROM ports p JOIN assets a ON a.id=p.asset_id WHERE p.{DBSQL}"))?;
    if rows.is_empty() {
        return Ok(vec![f(A, 0, "No database service has been checked yet. Open a server on the Devices page and press 'Check open ports' to find and time its database port.", vec![])]);
    }
    let slow = rows.iter().filter(|r| r.f("ms") > 200.0).count();
    let text = format!("{} database service(s) reachable{}", rows.len(), if slow > 0 { format!("; {slow} answered slowly.") } else { "; connection times look normal.".into() });
    Ok(vec![f(A, if slow > 0 { 2 } else { 0 }, text, rows.iter().map(|r| format!("{} on {}: {} ms to connect", r.s("name"), pystr(r.g("asset")), pystr(r.g("ms")))).collect())])
}
fn a_predict() -> R<Vec<Value>> {
    const A: &str = "Prediction agent";
    let rows = q!("SELECT ts, disk FROM metrics WHERE ts>? AND disk IS NOT NULL ORDER BY ts", now() - 3.0 * 86400.0)?;
    let mut out = vec![];
    if rows.len() >= 40 {
        let (a, b) = (&rows[0], &rows[rows.len() - 1]);
        let span = b.f("ts") - a.f("ts");
        let rate = (b.f("disk") - a.f("disk")) / (span / 86400.0);
        if span > 7200.0 && rate > 0.05 {
            let left = (100.0 - b.f("disk")) / rate;
            out.push(f(A, if left < 14.0 { 2 } else { 1 }, format!("Disk use is growing about {rate:.2} points a day; at this rate it is full in about {left:.0} days."), vec![format!("{}% -> {}% over {:.0} hours", pystr(a.g("disk")), pystr(b.g("disk")), span / 3600.0)]));
        }
    }
    let b = plus::brief()?;
    if b.t("focus") && b.s("mood") != "calm" {
        out.push(f(A, 2, format!("Early-warning signals are concentrated in {}.", b.s("focus")), vec![cut(b.s("say"), 160).into()]));
    }
    Ok(if out.is_empty() { vec![f(A, 0, "No trend points to trouble yet. Forecasts improve after AVT has run for a few hours.", vec![])] } else { out })
}
fn a_knowledge() -> R<Vec<Value>> {
    let rows = q!("SELECT rule, COUNT(*) c FROM incidents WHERE status='resolved' GROUP BY rule ORDER BY c DESC LIMIT 5")?;
    let text = if rows.is_empty() { "No resolved incidents yet, so there is no local history to learn from.".into() } else { format!("{} past incident(s) were resolved here.", rows.iter().map(|r| r.i("c")).sum::<i64>()) };
    Ok(vec![f("Knowledge agent", 0, text, rows.iter().map(|r| format!("{}: {} time(s)", core::rule(r.s("rule")).map_or(r.s("rule"), |x| &x.name), r.i("c"))).collect())])
}
type Agent = (&'static str, fn() -> R<Vec<Value>>, &'static str);
const AGENTS: [Agent; 8] = [
    ("Server agent", a_server, r"server|slow|cpu|processor|memory|ram|disk|performance|everything|all|infrastructure|campus"),
    ("Network agent", a_network, r"network|slow|offline|device|connect|internet|latency|everything|all|infrastructure|campus"),
    ("Wi-Fi agent", a_wifi, r"wi-?fi|wireless|signal|roam|disconnect|slow|everything|all|campus|library"),
    ("Security agent", a_security, r"secur|attack|incident|threat|hack|critical|problem|everything|all|campus"),
    ("Web filter agent", a_web, r"web|site|dns|block|filter|everything|all"),
    ("Database agent", a_database, r"database|sql|db|slow|everything|all|infrastructure"),
    ("Prediction agent", a_predict, r"predict|forecast|capacity|storage|future|risk|everything|all"),
    ("Knowledge agent", a_knowledge, r"history|before|previous|knowledge|everything|all"),
];
pub const FINDERS: usize = AGENTS.len();
/// Name and check function of every finder agent
pub fn finders() -> impl Iterator<Item = (&'static str, fn() -> R<Vec<Value>>)> {
    AGENTS.iter().map(|a| (a.0, a.1))
}

pub fn agents() -> R {
    let (t, st, s, p) = (now(), core::stats()?, net::get(), plus::get());
    let mut out = vec![];
    let max = |sql: &str| -> R { Ok(q1!(sql)?.map_or(Value::Null, |r| r.g("m").clone())) };
    let last = |src: &str| max(&format!("SELECT MAX(ts) m FROM logs WHERE src='{src}'"));
    let mut add = |name: &str, role: &str, state: &str, detail: String, ts: Value| out.push(json!({"name": name, "role": role, "state": state, "detail": detail, "last": ts}));
    let h = plus::host_now();
    let has = truthy(&h);
    let (open, dns) = (st.i("open"), s.g("dns").t("on"));
    add("Server agent", "Watches processor, memory, disk", if has { "active" } else { "starting" }, if has { format!("CPU {}%, memory {}%", pystr(h.g("cpu")), pystr(h.g("mem"))) } else { "no data yet".into() }, h.g("ts").clone());
    let disc = plus::perm("discover");
    add("Network agent", "Finds devices, tracks online and offline", if disc { "active" } else { "needs permission" }, if disc { format!("{} of {} devices online", st.i("online"), st.i("assets")) } else { "Allow 'Find devices on my network' in Settings".into() }, last("presence")?);
    let (wn, wl) = (qn!("SELECT COUNT(*) c FROM wifi WHERE online=1")?, last("wifi")?);
    add("Wi-Fi agent", "Wi-Fi users, data use, signal", if truthy(&wl) && t - wl.as_f64().unwrap_or(0.0) < 900.0 { "active" } else { "waiting for data" }, if truthy(&wl) { format!("{wn} user(s) online") } else { "No Wi-Fi controller is sending data yet".into() }, wl);
    add("Security agent", "Detection rules on every log line", "active", format!("{} rules, {open} open incident(s)", core::RULES.len()), max("SELECT MAX(ts) m FROM incidents")?);
    let (nq, nb) = { let d = net::DNS.lock().unwrap(); (d.queries, d.blocked) };
    add("Web filter agent", "Blocks websites and devices at DNS", if dns_running() { "active" } else { "off" }, if dns { format!("{nq} lookups, {nb} blocked") } else { "Switch on the website filter to use it".into() }, Value::Null);
    add("Forensics agent", "Watches files for changes", if plus::perm("fim") && p.t("watch") { "active" } else { "off" }, if p.t("watch") { format!("{} files tracked", qn!("SELECT COUNT(*) c FROM fim")?) } else { "Add a folder on the Forensics page".into() }, last("fim")?);
    add("Prediction agent", "Early warnings and trends", "active", format!("threat level {} of 100", st.i("threat")), json!(t));
    add("Root-cause agent", "Builds the story of an incident", if open > 0 { "active" } else { "idle" }, if open > 0 { format!("{open} case(s) to explain") } else { "nothing to investigate".into() }, Value::Null);
    let pend = qn!("SELECT COUNT(*) c FROM proposals WHERE status='pending'")?;
    add("Automation agent", "Proposes fixes and waits for approval", if pend > 0 { "waiting for you" } else { "idle" }, if pend > 0 { format!("{pend} action(s) await approval") } else { format!("mode: {}", p.s("autopilot")) }, max("SELECT MAX(ts) m FROM proposals")?);
    let db = qn!(&format!("SELECT COUNT(*) c FROM ports WHERE {DBSQL}"))?;
    add("Database agent", "Database services and their response", if db > 0 { "active" } else { "needs data" }, if db > 0 { format!("{db} database service(s) known") } else { "Run a port check on a database server".into() }, Value::Null);
    add("Compliance agent", "Records who changed what", "active", format!("{} recorded actions", qn!("SELECT COUNT(*) c FROM audit")?), max("SELECT MAX(ts) m FROM audit")?);
    add("Knowledge agent", "Remembers resolved incidents", "active", format!("{} resolved incident(s) on record", qn!("SELECT COUNT(*) c FROM incidents WHERE status='resolved'")?), Value::Null);
    let active = out.iter().filter(|a| a.s("state") == "active").count();
    Ok(json!({"items": out, "active": active}))
}
pub fn investigate(question: &str) -> Value {
    static RX: LazyLock<Vec<regex::Regex>> = LazyLock::new(|| AGENTS.iter().map(|a| regex::Regex::new(a.2).unwrap()).collect());
    let low = question.to_lowercase();
    let ql = cut(&low, 300);
    let mut chosen: Vec<&Agent> = AGENTS.iter().zip(RX.iter()).filter(|(_, r)| r.is_match(ql)).map(|(a, _)| a).collect();
    if chosen.is_empty() {
        chosen = AGENTS[..4].iter().collect();
    }
    let mut fs: Vec<Value> = vec![];
    for a in &chosen {
        match a.1() {
            Ok(l) => fs.extend(l),
            Err(e) => fs.push(f(a.0, 0, format!("could not finish its check ({})", e.name), vec![])),
        }
    }
    fs.sort_by_key(|f| -f.i("sev"));
    let top: Vec<&Value> = fs.iter().filter(|f| f.i("sev") >= 2).collect();
    let concl = if let Some(t) = top.first() {
        format!("Most likely cause: {}{}", t.s("text"), if top.len() > 1 { format!(" {} other finding(s) also need attention.", top.len() - 1) } else { String::new() })
    } else if fs.iter().any(|f| f.i("sev") == 1) {
        "Nothing serious found. A few minor points are listed below.".into()
    } else {
        "The agents found nothing wrong in the data AVT has. If people still report a problem, AVT may not be receiving logs from the affected system.".into()
    };
    let hit = |a: &[&str]| top.iter().any(|f| a.contains(&f.s("agent")));
    let mut steps = vec![];
    for (a, s) in [
        (&["Security agent"][..], "Open 'Under attack / Watch' in the top bar for the location and fix steps, or press Heal system."),
        (&["Server agent"], "Find the process using the most processor or memory on that computer and restart or move it."),
        (&["Wi-Fi agent", "Network agent"], "Open Signal tracker to check channel crowding and signal near the affected users."),
        (&["Database agent"], "Check slow queries and connection counts on the database server."),
    ] {
        if hit(a) {
            steps.push(s);
        }
    }
    if steps.is_empty() {
        steps.push("No action is needed right now.");
    }
    let n: usize = fs.iter().map(|f| f.arr("evidence").len()).sum();
    json!({"question": cut(question, 300), "agents": chosen.iter().map(|a| a.0).collect::<Vec<_>>(), "findings": fs, "conclusion": concl, "next_steps": steps, "evidence_count": n, "note": "This is a rule-based investigation of the data AVT holds. No changes were made."})
}

// ------------------------------------------------------------------ spoken languages
/// The original O.voice: other languages go through the AI connection.
pub fn voice(text: &str, lang: &str) -> R {
    use crate::{nextgen::llm, xm::voice0};
    let text = cut(text, 300);
    let lang = cut(if lang.is_empty() { "en" } else { lang }, 2).to_lowercase();
    let known = T.g("LANGS").s(&lang);
    if lang == "en" && text.is_ascii() {
        return voice0(text);
    }
    if net::provider() == "offline" {
        let mut r = voice0(text)?;
        r.put("note", format!("I can hear {}, but understanding it needs an AI connection (Settings > AI connection). English commands work without one.", if known.is_empty() { "that language" } else { known }));
        return Ok(r);
    }
    let en = match llm("Translate the user's request into one short plain English sentence that an IT network assistant can act on. Reply with the translation only.", text) {
        Ok(t) => cut(t.trim(), 300).to_string(),
        Err(e) => return Ok(json!({"kind": "answer", "say": format!("I could not reach the AI service to understand that: {}", cut(&net::err(&e), 140))})),
    };
    let mut r = voice0(&en)?;
    r.put("heard_en", en);
    if r.t("say") && !known.is_empty() && lang != "en" {
        if let Ok(t) = llm(&format!("Translate into {known}. Keep names, numbers and technical terms unchanged. Reply with the translation only."), r.s("say")) {
            r.put("say", t.trim());
        }
    }
    Ok(r)
}

pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x"]) || s.len() < 3 {
        return Ok(None);
    }
    let arg = s.get(3).copied();
    let id = || int(&json!(arg));
    let ts = || if d.t("ts") { float(d.g("ts")) } else { Ok(now()) };
    ok(match (m, s[2]) {
        ("GET", "mode") => {
            let c = net::get();
            let c = c.g("sec");
            json!({"has_pin": c.t("pin"), "admin": is_admin(), "has_q": c.t("a"), "question": c.g("q")})
        }
        ("GET", "wifiscan") => wifi_scan(),
        ("GET", "insights") => wifi_insights()?,
        ("GET", "agents") => agents()?,
        ("GET", "analytics") => analytics(&json!(arg.unwrap_or("24")))?,
        ("GET", "tools") => tools(),
        ("GET", "ports") => json!({"items": q!("SELECT * FROM ports WHERE asset_id=? ORDER BY port", id()?)?}),
        ("GET", "voicediag") => vc::diag(arg == Some("live")),
        ("GET", "evidence") => {
            let c = plus::case(id()?)?;
            let mut o = json!({});
            for k in ["incident", "asset", "chain", "sources", "logs", "files", "actions", "evidence_sha256"] {
                o.put(k, c.g(k).clone());
            }
            o
        }
        ("POST", "pinset") => pin_set(d)?,
        ("POST", "unlock") => {
            sec::unlock(&d.str_or("pin", ""))?;
            json!({"ok": true, "token": token()})
        }
        ("POST", "pinreset") => pin_reset(d)?,
        ("POST", "usermode") => {
            TOKENS.lock().unwrap().remove(&my_token());
            json!({"ok": true})
        }
        ("POST", "portscan") => portscan(d.g("id"))?,
        ("POST", "analyze") => analyze_text(&d.str_or("text", "")),
        ("POST", "investigate") => investigate(&d.str_or("question", "")),
        ("POST", "timemachine") => timemachine(ts()?)?,
        ("POST", "tmbar") => tmbar(ts()?)?,
        _ => return Ok(None),
    })
}
pub fn start() {
    plus::guard("metrics-store", metric_tick, 30.0);
    plus::guard("wifi-signal", sig_tick, 5.0);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_wifi_scan() {
        let l = parse_netsh("SSID 1 : Home\n    Network type            : Infrastructure\n    Authentication          : WPA2-Personal\n    BSSID 1                 : AA:bb:cc:dd:ee:01\n         Signal             : 90%\n         Radio type         : 802.11ax\n         Band               : 5 GHz\n         Channel            : 44\n    BSSID 2                 : aa:bb:cc:dd:ee:02\n         Signal             : 31%\n         Channel            : 6\n\nSSID 2 :\n    Authentication          : Open\n    BSSID 1                 : aa:bb:cc:dd:ee:03\n         Signal             : 12%\n");
        assert_eq!(l.len(), 3);
        assert_eq!(l[0], json!({"ssid": "Home", "bssid": "aa:bb:cc:dd:ee:01", "auth": "WPA2-Personal", "signal": 90, "channel": 44, "radio": "802.11ax", "band": "5 GHz"}));
        assert_eq!((l[1].i("channel"), l[2].s("ssid"), l[2].s("auth")), (6, "(hidden network)", "Open"));
    }
}
