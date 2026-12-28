//! The web server: one thread per connection, HTTP/1.0 answers and the same headers as Python's http.server version.
use crate::py::*;
use crate::{auth, core, db, obs};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Condvar, LazyLock, Mutex};
use std::time::Duration;

// ------------------------------------------------------------------ requests and answers
#[derive(Default, Debug)]
pub struct Req {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub ip: String,
}
impl Req {
    /// The header's value, "" when the client did not send it.
    pub fn h(&self, name: &str) -> &str {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map_or("", |(_, v)| v)
    }
    pub fn path(&self) -> &str {
        url_path(&self.target)
    }
}

pub enum Body {
    Json(Value),
    Bytes(Vec<u8>),
}
pub struct Reply {
    pub code: u16,
    pub body: Body,
    pub ctype: String,
    pub extra: Vec<(String, String)>,
}
impl From<Value> for Reply {
    fn from(v: Value) -> Reply {
        Reply { code: 200, body: Body::Json(v), ctype: "application/json".into(), extra: vec![] }
    }
}
impl Reply {
    pub fn bytes(b: impl Into<Vec<u8>>, ctype: &str) -> Reply {
        Reply { code: 200, body: Body::Bytes(b.into()), ctype: ctype.into(), extra: vec![] }
    }
    pub fn with(mut self, k: &str, v: impl Into<String>) -> Reply {
        self.extra.push((k.into(), v.into()));
        self
    }
    pub fn code(mut self, c: u16) -> Reply {
        self.code = c;
        self
    }
}
/// What a module's route function gives back: None means "not mine, ask the next module".
pub type Routed = R<Option<Reply>>;
pub fn ok(v: impl Into<Reply>) -> Routed {
    Ok(Some(v.into()))
}
/// A guard's refusal: status code and message.
pub type Refusal = Option<(u16, String)>;

// ------------------------------------------------------------------ per-request context (threading.local in the Python version)
#[derive(Default, Clone)]
pub struct Ctx {
    pub req: Arc<Req>,
    pub user: Option<Arc<Value>>,
    pub spub: String,
    pub ip: String,
    pub path: String,
    pub forbid: bool,
    pub rid: String,
    pub code: u16,
}
thread_local! { static CTX: RefCell<Ctx> = RefCell::new(Ctx::default()); }
pub fn ctx<T>(f: impl FnOnce(&mut Ctx) -> T) -> T {
    CTX.with(|c| f(&mut c.borrow_mut()))
}

// ------------------------------------------------------------------ live updates (server-sent events)
pub struct Client {
    queue: Mutex<VecDeque<Arc<str>>>,
    ready: Condvar,
    no_logs: bool,
}
pub static CLIENTS: LazyLock<Mutex<Vec<Arc<Client>>>> = LazyLock::new(Default::default);

pub fn push(ev: &str, d: &Value) {
    let c = CLIENTS.lock().unwrap().clone();
    if c.is_empty() {
        return;
    }
    let msg: Arc<str> = format!("event: {ev}\ndata: {}\n\n", dumps(d)).into();
    for c in c {
        if c.no_logs && matches!(ev, "log" | "fim" | "dnsblock" | "roam") {
            continue; // raw log lines only for roles with logs.view
        }
        let mut q = c.queue.lock().unwrap();
        if q.len() < 500 {
            q.push_back(msg.clone());
            c.ready.notify_one();
        }
    }
}
fn stream(w: &mut TcpStream, req: &Req) {
    let limited = auth::enabled() && auth::cur().is_some() && !auth::has("logs.view");
    let c = Arc::new(Client { queue: Default::default(), ready: Condvar::new(), no_logs: limited });
    CLIENTS.lock().unwrap().push(c.clone());
    let head = format!("{}Content-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\nretry: 2000\n\n", status_line(200));
    let mut go = || -> std::io::Result<()> {
        w.write_all(head.as_bytes())?;
        loop {
            let next = {
                let q = c.queue.lock().unwrap();
                c.ready.wait_timeout_while(q, Duration::from_secs(10), |q| q.is_empty()).unwrap().0.pop_front()
            };
            w.write_all(next.as_deref().unwrap_or(": ping\n\n").as_bytes())?;
            if limited && !matches!(auth::session_user(req), Ok((Some(_), _))) {
                return Ok(()); // stop as soon as the session ends
            }
        }
    };
    let _ = go();
    CLIENTS.lock().unwrap().retain(|x| !Arc::ptr_eq(x, &c));
}

// ------------------------------------------------------------------ writing answers
fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Request Entity Too Large",
        414 => "Request-URI Too Long",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "",
    }
}
fn status_line(code: u16) -> String {
    format!("HTTP/1.0 {code} {}\r\nServer: AVT \r\nDate: {}\r\n", reason(code), strftime_utc("%a, %d %b %Y %H:%M:%S GMT", now()))
}
const SECURITY_HEADERS: &str = "X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; connect-src 'self' https://api.openai.com; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; media-src 'self' blob: data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'\r\n\r\n";

/// H._send with the changes the account and logging modules make to it.
fn send(w: &mut TcpStream, mut r: Reply) {
    if let Some(i) = r.extra.iter().position(|(k, _)| k == "X-AVT-Status") {
        r.code = r.extra.remove(i).1.parse().unwrap_or(r.code);
    }
    let (forbid, path, rid) = ctx(|c| (std::mem::take(&mut c.forbid), c.path.clone(), c.rid.clone()));
    if r.code == 400 && forbid {
        r.code = 403;
    }
    if path == "/api/config" && matches!(r.body, Body::Json(_)) && auth::enabled() && !auth::has("settings.manage") {
        if let Body::Json(v) = &mut r.body {
            v.put("key", "");
        }
    }
    ctx(|c| c.code = r.code);
    let b = match r.body {
        Body::Json(v) => dumps(&v).into_bytes(),
        Body::Bytes(b) => b,
    };
    let mut head = status_line(r.code);
    let mut line = |k: &str, v: &str| {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    };
    r.extra.iter().for_each(|(k, v)| line(k, v));
    if !r.extra.iter().any(|(k, _)| k == "X-Request-ID") {
        line("X-Request-ID", &rid);
    }
    line("Content-Type", &format!("{}; charset=utf-8", r.ctype));
    line("Content-Length", &b.len().to_string());
    head.push_str(SECURITY_HEADERS);
    let mut out = head.into_bytes();
    out.extend_from_slice(&b);
    let _ = w.write_all(&out);
}
/// BaseHTTPRequestHandler.send_error, for requests that are not valid HTTP or use an unknown method
fn send_error(w: &mut TcpStream, code: u16, msg: &str) {
    let body = format!("<!DOCTYPE HTML>\n<html lang=\"en\">\n    <head>\n        <meta charset=\"utf-8\">\n        <title>Error response</title>\n    </head>\n    <body>\n        <h1>Error response</h1>\n        <p>Error code: {code}</p>\n        <p>Message: {}.</p>\n        <p>Error code explanation: {code} - {}.</p>\n    </body>\n</html>\n", esc(msg), reason(code));
    let head = status_line(code).replacen(reason(code), msg, 1);
    let _ = w.write_all(format!("{head}Connection: close\r\nContent-Type: text/html;charset=utf-8\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes());
}

// ------------------------------------------------------------------ reading requests
fn read_line(r: &mut impl BufRead) -> std::io::Result<Option<String>> {
    let mut b = Vec::new();
    r.take(65537).read_until(b'\n', &mut b)?;
    if b.len() > 65536 {
        return Ok(None);
    }
    while matches!(b.last(), Some(b'\n' | b'\r')) {
        b.pop();
    }
    Ok(Some(b.iter().map(|c| *c as char).collect())) // header bytes are Latin-1
}
fn read_request(r: &mut impl BufRead, w: &mut TcpStream, ip: String) -> Option<Req> {
    let line = match read_line(r) {
        Ok(Some(l)) => l,
        Ok(None) => {
            send_error(w, 414, "Request-URI Too Long");
            return None;
        }
        Err(_) => return None,
    };
    let words: Vec<&str> = line.split_whitespace().collect();
    if words.is_empty() {
        return None;
    }
    if words.len() != 3 || !words[2].starts_with("HTTP/") {
        send_error(w, 400, &format!("Bad request syntax ({})", repr_str(&line)));
        return None;
    }
    if words[2] >= "HTTP/2" {
        send_error(w, 505, &format!("Invalid HTTP version ({})", &words[2][5..]));
        return None;
    }
    let mut target = words[1].to_string();
    if target.starts_with("//") {
        target = format!("/{}", target.trim_start_matches('/'));
    }
    let mut req = Req { method: words[0].into(), target, headers: vec![], ip };
    loop {
        match read_line(r) {
            Ok(Some(l)) if l.is_empty() => break,
            Ok(Some(l)) => {
                if req.headers.len() >= 100 {
                    send_error(w, 431, "Too many headers");
                    return None;
                }
                if let Some((k, v)) = l.split_once(':') {
                    req.headers.push((k.trim().into(), v.trim().into()));
                }
            }
            Ok(None) => {
                send_error(w, 431, "Line too long");
                return None;
            }
            Err(_) => return None,
        }
    }
    if !matches!(req.method.as_str(), "GET" | "POST" | "PUT" | "DELETE") {
        send_error(w, 501, &format!("Unsupported method ({})", repr_str(&req.method)));
        return None;
    }
    Some(req)
}

// ------------------------------------------------------------------ one request
enum Out {
    Reply(Reply),
    Stream,
    /// 302 to the sign-in page
    SignIn,
}

fn page(name: &str) -> R<Vec<u8>> {
    Ok(std::fs::read(db::BASE.join("web").join(name))?)
}

fn handle(mut s: TcpStream) {
    let Ok(peer) = s.peer_addr() else { return };
    let limit = db::env("AVT_REQUEST_TIMEOUT").and_then(|v| v.parse().ok()).unwrap_or(60);
    let _ = (s.set_read_timeout(Some(Duration::from_secs(limit))), s.set_write_timeout(Some(Duration::from_secs(limit))), s.set_nodelay(true));
    let Ok(copy) = s.try_clone() else { return };
    let mut r = BufReader::new(copy);
    if let Some(req) = read_request(&mut r, &mut s, peer.ip().to_string()) {
        let req = Arc::new(req);
        let t0 = std::time::Instant::now();
        let p = req.path().to_string();
        ctx(|c| *c = Ctx { req: req.clone(), rid: obs::request_id(req.h("X-Request-ID")), path: p.clone(), ..Default::default() });
        match (req.method.as_str(), p.as_str()) {
            ("GET", "/healthz") => return finish(&mut s, json!({"ok": true}).into()),
            ("GET", "/readyz") => {
                let ready = crate::q!("SELECT 1").is_ok();
                return finish(&mut s, Reply::from(json!({"ready": ready})).code(if ready { 200 } else { 503 }));
            }
            _ => {}
        }
        // a bug in one request must not take the server down: it is logged and answered like any unexpected error
        let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| go(&req, &p, &mut r)))
            .unwrap_or_else(|e| Err(Ex::other("Panic", e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default())));
        match out {
            Ok(Out::Reply(r)) => send(&mut s, r),
            Ok(Out::Stream) => stream(&mut s, &req),
            Ok(Out::SignIn) => drop(s.write_all(format!("{}Location: /login\r\nContent-Length: 0\r\nCache-Control: no-store\r\n\r\n", status_line(302)).as_bytes())),
            Err(e) if e.for_user() => {
                let msg = if e.name == "KeyError" { format!("missing field {e}") } else { e.msg };
                send(&mut s, Reply::from(json!({"error": msg})).code(400));
            }
            Err(e) => {
                let id = token_hex(4); // internal details stay in the server log, not in the answer
                obs::error(&p, &e, &id);
                send(&mut s, Reply::from(json!({"error": format!("Something went wrong on the AVT server (reference {id}). The details are in the server log.")})).code(500));
            }
        }
        obs::finish(&req, &p, t0.elapsed().as_secs_f64() * 1000.0);
    }
    let _ = s.shutdown(Shutdown::Write);
}
fn finish(s: &mut TcpStream, r: Reply) {
    send(s, r);
    let _ = s.shutdown(Shutdown::Write);
}

fn go(req: &Req, p: &str, r: &mut impl Read) -> R<Out> {
    let m = req.method.as_str();
    let reply = |r: Reply| Ok(Out::Reply(r));
    // --- pages of the account module
    if m == "GET" && matches!(p, "/login" | "/login.html") {
        return reply(Reply::bytes(page("login.html")?, "text/html"));
    }
    if m == "GET" && matches!(p, "/" | "/index.html") && auth::enabled() {
        let (Some(_), Some(s)) = auth::session_user(req)? else { return Ok(Out::SignIn) };
        // the page carries this session's anti-CSRF token; the browser sends it back as X-AVT-CSRF on every change
        let html = String::from_utf8_lossy(&page("index.html")?).replacen("<head>", &format!("<head><meta name=\"avt-csrf\" content=\"{}\">", s.s("csrf")), 1);
        return reply(Reply::bytes(html, "text/html"));
    }
    // --- guards
    if let Some((code, msg)) = crate::app::guards(req, m, p)? {
        return reply(Reply::from(json!({"error": msg})).code(code));
    }
    // --- body and query
    let n = match req.h("Content-Length") {
        "" => 0,
        v => int_str(v)?,
    };
    if n < 0 {
        crate::bail!("bad Content-Length");
    }
    if n > crate::app::body_limit(p) {
        crate::bail!("body too large");
    }
    let mut raw = vec![0u8; n as usize];
    let mut got = 0;
    while got < raw.len() {
        match r.read(&mut raw[got..])? {
            0 => break,
            k => got += k,
        }
    }
    raw.truncate(got);
    let mut d = if raw.is_empty() { json!({}) } else {
        // form-encoded bodies are accepted too (for example Twilio webhooks)
        serde_json::from_slice::<Value>(&raw).unwrap_or_else(|_| pairs(&String::from_utf8_lossy(&raw)))
    };
    if !d.is_object() {
        crate::bail!("the request body must be a JSON object");
    }
    let mut qd = pairs(url_query(&req.target)); // query parameters work for every method; the body wins
    qd.merge(&d);
    std::mem::swap(&mut d, &mut qd);
    let s: Vec<&str> = p.trim_matches('/').split('/').collect();
    let part = |i: usize| s.get(i).copied().ok_or_else(Ex::index);
    match (m, p) {
        ("GET", "/" | "/index.html") => return reply(Reply::bytes(page("index.html")?, "text/html")),
        ("GET", "/api/state") => return reply(auth::state()?.into()),
        ("GET", "/api/config") => {
            let c = core::cfg();
            return reply(json!({"http": c.port, "syslog": c.syslog, "key": core::ingest_key(), "engine": crate::net::engine(), "host": c.host}).into());
        }
        ("GET", "/api/stream") => return Ok(Out::Stream),
        ("POST", "/api/ingest") => {
            let who = if d.t("asset") { d.g("asset") } else { d.g("ip") };
            let a = crate::xm::ingest(who, &d.str_or("msg", ""), d.g("sev"), &d.str_or("src", "http"))?;
            return reply(json!({"ok": true, "asset": a.g("name")}).into());
        }
        ("POST", "/api/assets") => {
            let a = core::add_asset(&d)?;
            push("asset", &a);
            return reply(a.into());
        }
        ("POST", "/api/assets/import") => {
            let c = core::import_csv(&d.str_or("csv", ""))?;
            push("asset", &json!({"reload": true}));
            return reply(json!({"imported": c}).into());
        }
        ("POST", "/api/simulate") => {
            let (key, aid) = (pystr(d.need("scenario")?), d.g("asset_id").clone());
            std::thread::spawn(move || core::run_scenario(&key, &aid));
            return reply(json!({"ok": true}).into());
        }
        ("POST", "/api/sim/toggle") => {
            core::set_sim(d.t("on"));
            return reply(json!({"on": core::sim()}).into());
        }
        ("POST", "/api/ask") => return reply(crate::net::ask(cut(&d.str_or("question", ""), 1000), d.g("incident_id"), d.g("asset_id"))?.into()),
        _ => {}
    }
    if m == "GET" && s.starts_with(&["api", "report"]) {
        return reply(Reply::bytes(core::report(int_str(part(2)?)?)?, "text/html"));
    }
    if s.starts_with(&["api", "assets"]) && s.len() == 3 {
        let aid = int_str(s[2])?;
        if m == "PUT" {
            for k in ["name", "type", "building", "room", "dept", "ip", "owner", "criticality", "status"] {
                if d.has(k) && (k != "status" || matches!(d.s(k), "online" | "quarantined")) {
                    crate::x!(&format!("UPDATE assets SET {k}=? WHERE id=?"), cut(&pystr(d.g(k)), 80), aid)?;
                }
            }
            let a = core::find_asset(&json!(aid))?.unwrap_or(Value::Null);
            push("asset", &a);
            return reply(a.into());
        }
        if m == "DELETE" {
            crate::x!("DELETE FROM assets WHERE id=?", aid)?;
            push("asset", &json!({"id": aid, "deleted": true}));
            return reply(json!({"ok": true}).into());
        }
    }
    if m == "POST" && s.starts_with(&["api", "incidents"]) && s.len() == 4 {
        let iid = int_str(s[2])?;
        if s[3] == "action" {
            return reply(auth::action(iid, d.s("action"), &d.str_or("detail", ""))?.into());
        }
        if s[3] == "note" {
            core::add_note(iid, cut(&d.str_or("text", ""), 500))?;
            let i = core::inc(iid)?;
            push("incident", &i);
            return reply(i.into());
        }
    }
    match crate::app::routes(req, m, p, &s, &d)? {
        Some(r) => reply(r),
        None => reply(Reply::from(json!({"error": "not found"})).code(404)),
    }
}
fn pairs(q: &str) -> Value {
    Value::Object(parse_qsl(q).into_iter().map(|(k, v)| (k, Value::String(v))).collect())
}

// ------------------------------------------------------------------ the listener
/// A cap on simultaneous connections (one thread each), so a flood cannot exhaust the machine.
struct Slots(Mutex<usize>, Condvar);
struct Slot(Arc<Slots>);
impl Drop for Slot {
    fn drop(&mut self) {
        *self.0.0.lock().unwrap() += 1;
        self.0.1.notify_one();
    }
}
pub fn serve(l: TcpListener) {
    let max = db::env("AVT_MAX_CONNECTIONS").and_then(|v| v.parse().ok()).unwrap_or(200);
    let slots = Arc::new(Slots(Mutex::new(max), Condvar::new()));
    for s in l.incoming() {
        let Ok(mut s) = s else { continue };
        let (mut free, wait) = slots.1.wait_timeout_while(slots.0.lock().unwrap(), Duration::from_secs(2), |n| *n == 0).unwrap();
        if wait.timed_out() && *free == 0 {
            drop(free);
            let _ = s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nRetry-After: 5\r\nConnection: close\r\n\r\n");
            let _ = s.shutdown(Shutdown::Write);
            continue;
        }
        *free -= 1;
        drop(free);
        let slot = Slot(slots.clone());
        let _ = std::thread::Builder::new().spawn(move || {
            let _slot = slot;
            handle(s)
        });
    }
}
