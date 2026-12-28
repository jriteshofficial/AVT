//! avt_obs.py: one JSON log line per request, request IDs, metrics and the public health checks.
//! Never logs bodies, query strings, cookies or tokens.
use crate::http::{Reply, Req, Routed, ctx, ok};
use crate::py::*;
use crate::{auth, db, rx};
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};

static LOGDIR: LazyLock<PathBuf> = LazyLock::new(|| db::env("AVT_LOG_DIR").map(PathBuf::from).unwrap_or_else(|| db::DB_DIR.join("logs")));
const KEEP_DAYS: f64 = 14.0;
const BUCKETS: [i64; 10] = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 10000];
#[derive(Default)]
struct Metrics {
    requests: Map<String, Value>,
    order: Vec<String>,
    latency: HashMap<String, ([i64; 11], f64)>,
    errors: i64,
    denied: i64,
}
static M: LazyLock<Mutex<Metrics>> = LazyLock::new(Default::default);
static STARTED: LazyLock<f64> = LazyLock::new(now);

/// A well-formed incoming request ID is kept, so a proxy can trace across systems.
pub fn request_id(given: &str) -> String {
    if rx!(r"^[A-Za-z0-9._-]{8,64}$").is_match(given) { given.into() } else { token_hex(8) }
}
/// Low-cardinality route name: /api/x/ev/EV-123 -> /api/x/ev
pub fn group(p: &str) -> String {
    let s: Vec<&str> = p.trim_matches('/').split('/').collect();
    let only = |t: &str, r: &regex::Regex| cut(&r.replace_all(t, ""), 20).to_string();
    let word = |t: &str| only(t, rx!(r"[^a-z0-9_]"));
    if s.starts_with(&["api", "x"]) && s.len() > 2 {
        return format!("/api/x/{}", word(s[2]));
    }
    if s.starts_with(&["api", "v1"]) {
        return format!("/api/v1/{}", s[2..s.len().min(4)].iter().map(|t| word(t)).collect::<Vec<_>>().join("/"));
    }
    if s.starts_with(&["api", "auth"]) && s.len() > 2 {
        return format!("/api/auth/{}", if s[2] == "admin" { "admin".into() } else { only(s[2], rx!(r"[^a-z_]")) });
    }
    if s.starts_with(&["api", "incidents"]) {
        return "/api/incidents".into();
    }
    if s[0] == "assets" {
        return "/assets".into();
    }
    format!("/{}", cut(&s[..s.len().min(2)].join("/"), 40))
}
fn today() -> PathBuf {
    LOGDIR.join(strftime("avt-%Y-%m-%d.jsonl", now()))
}
fn write(rec: &Value) {
    static LK: Mutex<()> = Mutex::new(());
    let line = dumps_compact(rec) + "\n";
    let _l = LK.lock().unwrap();
    let mut open = std::fs::OpenOptions::new();
    let open = open.create(true).append(true);
    let f = open.open(today()).or_else(|_| std::fs::create_dir_all(&*LOGDIR).and_then(|_| open.open(today())));
    if let Ok(mut f) = f {
        let _ = f.write_all(line.as_bytes());
    }
}
/// A structured application event.
pub fn log(event: &str, level: &str, kw: Value) {
    let mut r = json!({"ts": round(now(), 3), "level": level, "event": event, "rid": ctx(|c| c.rid.clone())});
    r.merge(&kw);
    write(&r);
}
pub fn error(path: &str, e: &Ex, id: &str) {
    log("error", "error", json!({"ref": id, "path": group(path), "type": e.name, "msg": cut(&e.msg, 300), "trace": format!("{}: {}", e.name, tail(&e.msg, 1400))}));
}
/// Called once per request, after the answer was sent.
pub fn finish(req: &Req, p: &str, ms: f64) {
    let (g, (code, rid)) = (group(p), ctx(|c| (c.code, c.rid.clone())));
    if g != "/api/stream" {
        let mut m = M.lock().unwrap();
        let k = format!("{} {g} {code}", req.method);
        let n = m.requests.i(&k) + 1;
        m.requests.insert(k, n.into());
        if !m.latency.contains_key(&g) {
            m.order.push(g.clone());
        }
        let l = m.latency.entry(g.clone()).or_default();
        l.0[BUCKETS.iter().position(|v| ms <= *v as f64).unwrap_or(BUCKETS.len())] += 1;
        l.1 += ms;
        m.errors += (code >= 500) as i64;
        m.denied += matches!(code, 401 | 403) as i64;
    }
    if p.starts_with("/assets/") && code == 200 {
        return;
    }
    let u = auth::cur();
    let who = |k: &str| u.as_ref().map_or(String::new(), |u| u.s(k).to_string());
    write(&json!({"ts": round(now(), 3), "level": if code >= 400 { "warn" } else { "info" }, "event": "http", "rid": rid, "method": req.method, "route": g, "status": code, "ms": round(ms, 1), "uid": who("uid"), "role": who("role"), "ip": req.ip}));
}
fn prune() {
    loop {
        for f in std::fs::read_dir(&*LOGDIR).into_iter().flatten().flatten() {
            let name = f.file_name().to_string_lossy().into_owned();
            let old = f.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|a| a.as_secs_f64() > KEEP_DAYS * 86400.0));
            if name.starts_with("avt-") && name.ends_with(".jsonl") && old {
                let _ = std::fs::remove_file(f.path());
            }
        }
        sleep(3600.0);
    }
}
pub fn metrics() -> Value {
    let m = M.lock().unwrap();
    let (mut lat, mut avg) = (Map::new(), Map::new());
    for g in &m.order {
        let (b, sum) = &m.latency[g];
        let names = BUCKETS.iter().map(|b| b.to_string()).chain(["+Inf".to_string()]);
        lat.insert(g.clone(), Value::Object(names.zip(b.iter().map(|n| json!(n))).collect()));
        avg.insert(g.clone(), json!(round(sum / b.iter().sum::<i64>().max(1) as f64, 1)));
    }
    json!({"uptime_s": round0(now() - *STARTED), "requests": m.requests, "total": m.requests.values().filter_map(|v| v.as_i64()).sum::<i64>(), "errors_5xx": m.errors, "denied_401_403": m.denied,
        "latency_ms_buckets": lat, "latency_ms_avg": avg, "threads": crate::os::threads(), "live_streams": crate::http::CLIENTS.lock().unwrap().len(), "log_file": today().display().to_string()})
}
fn prom() -> String {
    let d = metrics();
    let mut out = vec!["# TYPE avt_requests_total counter".to_string()];
    for (k, v) in d.g("requests").as_object().unwrap() {
        let p: Vec<&str> = k.split(' ').collect();
        out.push(format!("avt_requests_total{{method=\"{}\",route=\"{}\",status=\"{}\"}} {v}", p[0], p[1], p[2]));
    }
    out.push("# TYPE avt_request_ms histogram".into());
    for (g, b) in d.g("latency_ms_buckets").as_object().unwrap() {
        let mut acc = 0;
        for (le, v) in b.as_object().unwrap() {
            acc += v.as_i64().unwrap();
            out.push(format!("avt_request_ms_bucket{{route=\"{g}\",le=\"{le}\"}} {acc}"));
        }
    }
    for (n, k) in [("errors_total", "errors_5xx"), ("denied_total", "denied_401_403"), ("threads", "threads"), ("live_streams", "live_streams"), ("uptime_seconds", "uptime_s")] {
        out.push(format!("avt_{n} {}", d.g(k)));
    }
    out.join("\n") + "\n"
}
fn recent(n: i64, level: &str) -> Vec<Value> {
    let t = std::fs::read_to_string(today()).unwrap_or_default();
    let lines: Vec<&str> = t.lines().collect();
    let all = lines[lines.len().saturating_sub(2000)..].iter().filter_map(|l| loads(l).ok()).filter(|r| level.is_empty() || r.s("level") == level);
    let all: Vec<Value> = all.collect();
    let from = if n >= 0 { all.len().saturating_sub(n as usize) } else { all.len().min(-n as usize) };
    all[from..].iter().rev().cloned().collect()
}
pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if m != "GET" || !s.starts_with(&["api", "x", "obs"]) {
        return Ok(None);
    }
    if d.s("format") == "prom" {
        return ok(Reply::bytes(prom(), "text/plain"));
    }
    let mut r = metrics();
    r.put("recent", recent(if d.t("n") { int(d.g("n"))? } else { 100 }, d.s("level")));
    ok(r)
}
pub fn install() {
    LazyLock::force(&STARTED);
    std::thread::spawn(prune);
}
