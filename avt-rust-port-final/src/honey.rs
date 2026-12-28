//! avt_honey.py: honeypot and attacker tracker. Low-interaction decoys (fake SSH, Telnet, web sign-in and a TCP trap) that
//! never run a command, never give a shell and never forward anything. They only record who touched them. Off by default,
//! ports 1024-65535 only, and tried passwords are never stored: only their length, first character and a SHA-256.
use crate::http::{Routed, ok, push};
use crate::py::*;
use crate::{auth, bail, connect, core, db, geo, ipaddr, nextgen, q, q1, qn, rx, x};
use indexmap::IndexMap;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/honey.json")).unwrap());
static OPEN: AtomicUsize = AtomicUsize::new(0);
static RATE: LazyLock<Mutex<HashMap<String, VecDeque<f64>>>> = LazyLock::new(Default::default);
struct Listener {
    bind: String,
    port: i64,
    stop: Arc<AtomicBool>,
}
#[derive(Default)]
struct State {
    listeners: IndexMap<String, Listener>,
    errors: Map<String, Value>,
    started: Option<f64>,
}
static STATE: LazyLock<Mutex<State>> = LazyLock::new(Default::default);

pub fn init() -> R<()> {
    db::script("CREATE TABLE IF NOT EXISTS honey_hits(id INTEGER PRIMARY KEY, ts REAL, src_ip TEXT, src_port INTEGER, service TEXT, port INTEGER, detail TEXT, user TEXT, pw_mask TEXT, pw_hash TEXT, ua TEXT);
CREATE INDEX IF NOT EXISTS honey_ts ON honey_hits(ts)")
}
fn cfg() -> R {
    let d = q1!("SELECT v FROM settings WHERE k='honey'")?.map_or(json!({}), |r| loads_or(r.s("v"), json!({})));
    let mut c = T.g("DEF").clone();
    for k in ["on", "bind"] {
        if d.has(k) {
            c.put(k, d.g(k).clone());
        }
    }
    for (k, v) in d.g("services").as_object().into_iter().flatten() {
        if let Some(s) = c["services"].get_mut(k) {
            for f in ["on", "port"].into_iter().filter(|f| v.has(f)) {
                s.put(f, v.g(f).clone());
            }
        }
    }
    Ok(c)
}
fn save(d: &Value) -> R {
    let mut c = cfg()?;
    if d.has("bind") {
        let b = pystr(d.g("bind"));
        if ipaddr::ip(b.trim()).is_err() {
            bail!("Listen address must be an IP address of this computer, or 0.0.0.0 for all.");
        }
        c.put("bind", b.trim());
    }
    for (k, v) in d.g("services").as_object().into_iter().flatten().filter(|(_, v)| v.is_object()) {
        let Some(s) = c["services"].get_mut(k) else { continue };
        if v.has("port") {
            let p = int(v.g("port"))?;
            if !(1024..=65535).contains(&p) {
                bail!("Choose ports between 1024 and 65535.");
            }
            s.put("port", p);
        }
        if v.has("on") {
            s.put("on", v.t("on"));
        }
    }
    let ports: Vec<i64> = c.g("services").as_object().unwrap().values().filter(|s| s.t("on")).map(|s| s.i("port")).collect();
    if ports.iter().collect::<BTreeSet<_>>().len() != ports.len() {
        bail!("Two decoys cannot use the same port.");
    }
    if d.has("on") {
        c.put("on", d.t("on"));
    }
    x!("INSERT OR REPLACE INTO settings(k,v) VALUES('honey',?)", dumps(&c))?;
    let _ = auth::audit("honeypot.settings", "honeypot", "ok", json!({"on": c.g("on"), "bind": c.g("bind"), "ports": ports}));
    apply()?;
    status()
}

// ------------------------------------------------------------------ recording a touch
fn limited(ip: &str) -> bool {
    let (t, mut l) = (now(), RATE.lock().unwrap());
    let dq = l.entry(ip.into()).or_default();
    dq.push_back(t);
    while dq.len() > 400 || dq.front().is_some_and(|a| *a < t - 60.0) {
        dq.pop_front();
    }
    let n = dq.len();
    if l.len() > 5000 {
        l.clear();
    }
    n > 120
}
fn mask(pw: &str) -> (String, String) {
    match pw.chars().next() {
        None => Default::default(),
        Some(c) => (format!("{c}{}", "*".repeat(pw.chars().count().min(16) - 1)), sha256(pw)),
    }
}
fn latin(b: &[u8]) -> String {
    b.iter().map(|b| *b as char).collect()
}
/// Printable text only: every other byte becomes a dot
fn clean(b: &[u8], n: usize) -> String {
    b.iter().take(n).map(|b| if (0x20..=0x7e).contains(b) { *b as char } else { '.' }).collect()
}
#[derive(Default)]
struct Touch {
    detail: String,
    user: String,
    pw: String,
    ua: String,
}
fn record(at: SocketAddr, svc: &str, port: i64, t: Touch) -> R<()> {
    let ip = at.ip().to_string();
    nextgen::scan(&format!("{} {} {}", t.user, t.pw, t.detail), &format!("the {svc} honeypot"), &ip)?;
    let (pm, ph) = mask(&t.pw);
    x!("INSERT INTO honey_hits(ts,src_ip,src_port,service,port,detail,user,pw_mask,pw_hash,ua) VALUES(?,?,?,?,?,?,?,?,?,?)", now(), ip, at.port() as i64, svc, port, cut(&t.detail, 500), cut(&t.user, 80), pm, ph, cut(&t.ua, 200))?;
    let last = qn!("SELECT MAX(id) m FROM honey_hits")?;
    if last > 100000 {
        x!("DELETE FROM honey_hits WHERE id < ?", last - 100000)?;
    }
    incident(&ip, svc, port, &t)?;
    push("honeypot", &json!({"ip": ip, "service": svc, "user": cut(&t.user, 40)}));
    Ok(())
}
fn inside(ip: &str) -> bool {
    ipaddr::ip(ip).is_ok_and(|a| ipaddr::is_private(a) || a.is_loopback())
}
fn incident(ip: &str, svc: &str, port: i64, t: &Touch) -> R<()> {
    let (internal, cred) = (inside(ip), !t.user.is_empty());
    let asset = match q1!("SELECT * FROM assets WHERE ip=?", ip)? {
        Some(a) => a,
        None => self_asset()?,
    };
    let mut ev = vec![format!("{ip} connected to the {} decoy on port {port}. Nothing legitimate uses it.", T.g("LABEL").s(svc)), cut(&t.detail, 300).into()];
    if cred {
        ev.push(format!("Tried to sign in as '{}'.", t.user));
    }
    if internal {
        ev.push("An internal device probing decoys often means scanning or lateral movement.".into());
    }
    let (mitre, tactic) = if cred { ("T1110 Brute Force", "Credential Access") } else { ("T1046 Network Service Discovery", "Discovery") };
    let title = format!("Honeypot touched by {ip}{}", if internal { " (inside your network)" } else { "" });
    connect::open("honeypot", &format!("honey:{ip}"), &title, if internal { "high" } else { "medium" }, &asset, ev, mitre, tactic)?;
    Ok(())
}
fn self_asset() -> R {
    named_asset("Honeypot (this computer)", "Sensor", "low", "honeypot")
}
/// The inventory entry that stands for one of AVT's own security tools; made on first use
pub fn named_asset(name: &str, kind: &str, crit: &str, source: &str) -> R {
    if let Some(a) = q1!("SELECT * FROM assets WHERE name=?", name)? {
        return Ok(a);
    }
    let id = core::add_asset(&json!({"name": name, "type": kind, "building": "", "room": "", "dept": "Security", "ip": "", "owner": "", "criticality": crit}))?.i("id");
    x!("UPDATE assets SET source=?, managed=1 WHERE id=?", source, id)?;
    core::asset(id)?.ok_or_else(Ex::index)
}

// ------------------------------------------------------------------ the decoys
/// Read until a line ends, the limit is reached or nothing comes for 8 seconds
fn readline(s: &mut TcpStream, limit: usize) -> Vec<u8> {
    let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
    let mut b: Vec<u8> = vec![];
    while b.len() < limit && !b.contains(&b'\n') {
        let mut c = vec![0; limit - b.len()];
        match s.read(&mut c) {
            Ok(n) if n > 0 => b.extend(&c[..n]),
            _ => break,
        }
    }
    let line = b.split(|c| *c == b'\n').next().unwrap();
    let junk = |c: &u8| b"\r\xff\xfb\xfd\xfe\x01\x03\x18\x1f".contains(c);
    let from = line.iter().position(|c| !junk(c)).unwrap_or(line.len());
    let to = line.iter().rposition(|c| !junk(c)).map_or(from, |i| i + 1);
    line[from..to].trim_ascii().to_vec()
}
fn find(b: &[u8], what: &[u8]) -> Option<usize> {
    b.windows(what.len()).position(|w| w == what)
}
/// The request's head and body, split at the first empty line
fn split_head(data: &[u8]) -> (&[u8], &[u8]) {
    find(data, b"\r\n\r\n").map_or((data, &[]), |i| (&data[..i], &data[i + 4..]))
}
fn web_touch(s: &mut TcpStream) -> Touch {
    let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
    let mut data = vec![];
    while data.len() < 16384 {
        let mut c = [0; 4096];
        match s.read(&mut c) {
            Ok(n) if n > 0 => data.extend(&c[..n]),
            _ => break,
        }
        if find(&data, b"\r\n\r\n").is_some() {
            let (head, body) = split_head(&data);
            let want = rx!(i r"content-length:\s*(\d+)").captures(&latin(head)).map_or(0, |m| m[1].parse().unwrap_or(usize::MAX));
            if body.len() >= want.min(8192) {
                break;
            }
        }
    }
    let (head, body) = split_head(&data);
    let head = latin(head);
    let mut lines = head.split("\r\n");
    let bytes = |s: &str| s.chars().map(|c| c as u8).collect::<Vec<_>>();
    let req = clean(&bytes(lines.next().unwrap_or("")), 200);
    let ua = lines.find(|l| l.to_lowercase().starts_with("user-agent:")).map_or(String::new(), |l| clean(bytes(l.split_once(':').unwrap().1.trim()).as_slice(), 200));
    let (mut user, mut pw) = (String::new(), String::new());
    let page = T.g("PAGE").s("$bytes");
    let out = if req.starts_with("POST") {
        let form = parse_qsl(&latin(&body[..body.len().min(8192)]));
        let field = |names: [&str; 3], n: usize| names.iter().find_map(|k| form.iter().find(|(f, v)| f == k && !v.is_empty())).map_or(String::new(), |f| cut(&f.1, n).into());
        (user, pw) = (field(["username", "user", "login"], 80), field(["password", "pass", "pwd"], 120));
        format!("HTTP/1.1 401 Unauthorized\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n{}", page.replace("<h3>Administration</h3>", "<h3>Administration</h3><p style=color:#b00>Wrong user name or password.</p>"))
    } else {
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: lighttpd/1.4.59\r\nConnection: close\r\n\r\n{page}")
    };
    let _ = s.write_all(out.as_bytes());
    let who = if user.is_empty() { String::new() } else { format!(" (sign-in as '{user}')") };
    Touch { detail: format!("Web request: {req}{who}"), user, pw, ua }
}
fn handle(svc: &str, port: i64, mut s: TcpStream, at: SocketAddr) -> R<()> {
    if limited(&at.ip().to_string()) {
        return Ok(());
    }
    let or_none = |t: String| if t.is_empty() { "(nothing)".into() } else { t };
    let t = match svc {
        "ssh" => {
            s.write_all(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n")?;
            Touch { detail: format!("SSH client says: {}", or_none(clean(&readline(&mut s, 200), 120))), ..Default::default() }
        }
        "telnet" => {
            s.write_all(b"\r\nUbuntu 22.04.4 LTS\r\nlogin: ")?;
            let user = clean(&readline(&mut s, 80), 80);
            s.write_all(b"Password: ")?;
            let pw = latin(&readline(&mut s, 120));
            sleep(1.2);
            s.write_all(b"\r\nLogin incorrect\r\n")?;
            Touch { detail: format!("Telnet login attempt as '{user}'"), user, pw, ua: String::new() }
        }
        "http" => web_touch(&mut s),
        _ => {
            s.set_read_timeout(Some(Duration::from_secs(6)))?;
            let mut b = [0; 256];
            let n = s.read(&mut b).unwrap_or(0);
            let h = hex(&b[..n.min(48)]);
            Touch { detail: format!("TCP connection; first bytes: {}", if h.is_empty() { "(none)" } else { &h }), ..Default::default() }
        }
    };
    record(at, svc, port, t)
}
fn listen(svc: &str, bind: &str, port: i64) -> std::io::Result<Listener> {
    let ip: IpAddr = bind.parse().map_err(|_| std::io::Error::from(std::io::ErrorKind::AddrNotAvailable))?;
    let l = TcpListener::bind((ip, port as u16))?;
    l.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let (svc, end) = (svc.to_string(), stop.clone());
    std::thread::spawn(move || {
        while !end.load(SeqCst) {
            let Ok((s, at)) = l.accept() else {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            };
            if s.set_nonblocking(false).is_err() {
                continue;
            }
            if OPEN.fetch_add(1, SeqCst) >= 50 {
                OPEN.fetch_sub(1, SeqCst);
                continue;
            }
            let svc = svc.clone();
            std::thread::spawn(move || {
                let _ = handle(&svc, port, s, at);
                OPEN.fetch_sub(1, SeqCst);
            });
        }
    });
    Ok(Listener { bind: bind.into(), port, stop })
}
/// Open and close decoys so that they match the settings.
fn apply() -> R<()> {
    let c = cfg()?;
    let mut st = STATE.lock().unwrap();
    let want: Vec<(&str, i64)> = c.g("services").as_object().unwrap().iter().filter(|(_, s)| c.t("on") && s.t("on")).map(|(k, s)| (k.as_str(), s.i("port"))).collect();
    let keep = |k: &str, l: &Listener| want.contains(&(k, l.port)) && l.bind == c.s("bind");
    let mut closed = false;
    st.listeners.retain(|k, l| {
        let k = keep(k, l);
        if !k {
            l.stop.store(true, SeqCst);
            closed = true;
        }
        k
    });
    if closed {
        std::thread::sleep(Duration::from_millis(60)); // a closed decoy gives its port back within one accept round
    }
    st.errors.clear();
    for &(k, p) in &want {
        if st.listeners.contains_key(k) {
            continue;
        }
        let t0 = Instant::now();
        let r = loop {
            match listen(k, c.s("bind"), p) {
                Err(_) if closed && t0.elapsed() < Duration::from_millis(300) => std::thread::sleep(Duration::from_millis(30)),
                r => break r,
            }
        };
        match r {
            Ok(l) => drop(st.listeners.insert(k.into(), l)),
            Err(e) => drop(st.errors.insert(k.into(), format!("port {p} could not be opened ({})", strerror(&e)).into())),
        }
    }
    st.started = (!want.is_empty()).then(now);
    drop(st);
    sleep(0.1);
    Ok(())
}
fn status() -> R {
    let (c, st) = (cfg()?, STATE.lock().unwrap());
    let running: Map<String, Value> = st.listeners.iter().map(|(k, l)| (k.clone(), json!({"port": l.port, "bind": l.bind}))).collect();
    Ok(json!({"cfg": c, "running": running, "errors": st.errors, "since": st.started, "labels": T.g("LABEL"), "note": "Decoys only record. They never run commands or give a shell. They face the internet only if you forward a router port to them."}))
}

// ------------------------------------------------------------------ the attacker tracker
fn top(rows: &[Value], col: &str) -> Vec<(String, i64)> {
    let mut d: IndexMap<&str, i64> = IndexMap::new();
    for r in rows.iter().filter(|r| r.t(col)) {
        *d.entry(r.s(col)).or_default() += 1;
    }
    let mut l: Vec<_> = d.into_iter().map(|(k, n)| (k.to_string(), n)).collect();
    l.sort_by_key(|(_, n)| -n);
    l.truncate(10);
    l
}
fn tracker(days: &Value) -> R {
    let rows = q!("SELECT * FROM honey_hits WHERE ts>=? ORDER BY id DESC LIMIT 20000", now() - int(days)?.clamp(1, 365) as f64 * 86400.0)?;
    struct Who<'a> {
        hits: i64,
        services: BTreeSet<&'a str>,
        users: BTreeSet<&'a str>,
        first: f64,
        last: f64,
        ua: &'a str,
    }
    let (mut att, mut pw, mut by_day): (IndexMap<&str, Who>, IndexMap<&str, (Value, i64)>, std::collections::BTreeMap<String, i64>) = Default::default();
    for r in &rows {
        let ts = r.f("ts");
        let a = att.entry(r.s("src_ip")).or_insert(Who { hits: 0, services: BTreeSet::new(), users: BTreeSet::new(), first: ts, last: ts, ua: "" });
        a.hits += 1;
        a.services.insert(r.s("service"));
        (a.first, a.last) = (a.first.min(ts), a.last.max(ts));
        if r.t("user") {
            a.users.insert(r.s("user"));
        }
        if a.ua.is_empty() {
            a.ua = r.s("ua");
        }
        if r.t("pw_hash") {
            pw.entry(r.s("pw_hash")).or_insert((r.g("pw_mask").clone(), 0)).1 += 1;
        }
        *by_day.entry(strftime("%Y-%m-%d", ts)).or_default() += 1;
    }
    let mut l: Vec<_> = att.into_iter().collect();
    l.sort_by_key(|(_, a)| -a.hits);
    let attackers: Vec<Value> = l.into_iter().take(200).map(|(ip, a)| {
        let internal = inside(ip);
        let g = if internal { None } else { geo::offline(ip) }.unwrap_or(Value::Null);
        let place: Vec<&str> = [g.s("city"), g.s("country")].into_iter().filter(|v| !v.is_empty()).collect();
        json!({"ip": ip, "hits": a.hits, "services": a.services, "users": a.users.iter().take(10).collect::<Vec<_>>(), "first": a.first, "last": a.last, "ua": a.ua, "internal": internal, "place": place.join(", ")})
    }).collect();
    let mut pw: Vec<_> = pw.into_values().collect();
    pw.sort_by_key(|p| -p.1);
    Ok(json!({"days": days, "total": rows.len(), "attackers": attackers, "top_users": top(&rows, "user"), "top_services": top(&rows, "service"), "top_passwords": pw.iter().take(10).map(|(m, n)| json!({"mask": m, "n": n})).collect::<Vec<_>>(),
        "by_day": by_day.into_iter().collect::<Vec<_>>(), "recent": rows.iter().take(40).map(|r| json!({"ts": r.g("ts"), "ip": r.g("src_ip"), "service": r.g("service"), "detail": r.g("detail"), "user": r.g("user")})).collect::<Vec<_>>(),
        "note": "Passwords that visitors tried are shown masked; AVT keeps only their first character, length and a hash."}))
}
fn iocs() -> R<String> {
    let t = tracker(&json!(90))?;
    let time = |v: f64| strftime_utc("%Y-%m-%dT%H:%M:%S", v);
    let line = |a: &Value| format!("{},{},{},{},{}", a.s("ip"), a.i("hits"), a.arr("services").iter().map(pystr).collect::<Vec<_>>().join("|"), time(a.f("first")), time(a.f("last")));
    let mut l = vec!["# AVT honeypot attackers, last 90 days: ip,hits,services,first_seen,last_seen".to_string()];
    l.extend(t.arr("attackers").iter().filter(|a| !a.t("internal")).map(line));
    Ok(l.join("\n"))
}

pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x", "honey"]) {
        return Ok(None);
    }
    ok(match (m, s.get(3).copied().unwrap_or("")) {
        ("GET", "") => status()?,
        ("GET", "tracker") => tracker(&if d.t("days") { d.g("days").clone() } else { json!(30) })?,
        ("GET", "iocs") => json!({"csv": iocs()?}),
        ("POST", "") => save(d)?,
        _ => return Ok(None),
    })
}
pub fn start() {
    std::thread::spawn(apply);
}
