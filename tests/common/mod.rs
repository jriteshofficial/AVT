//! Runs the real program on a throwaway database.
#![allow(dead_code)] // each test file uses its own part of this
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub type Calls = Arc<Mutex<Vec<(String, String)>>>;

/// Reads one HTTP message: its first line, its headers and its body
pub fn message(s: &TcpStream) -> Option<(String, String, Vec<u8>)> {
    let (mut r, mut first, mut head) = (BufReader::new(s), String::new(), String::new());
    r.read_line(&mut first).ok()?;
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).ok()? <= 2 {
            break;
        }
        let (name, value) = line.split_once(':')?;
        head += &format!("{}:{value}", name.to_lowercase());
    }
    let n = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|n| n.trim().parse().ok()).unwrap_or(0);
    let mut body = vec![0; n];
    r.read_exact(&mut body).ok()?;
    Some((first, head, body))
}

/// Stands in for the alert webhook and the phone service; keeps what AVT sends
pub fn listener() -> (String, Calls) {
    let (l, calls) = (TcpListener::bind("127.0.0.1:0").unwrap(), Calls::default());
    let (url, seen) = (format!("http://{}", l.local_addr().unwrap()), calls.clone());
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            if let Some((first, head, body)) = message(&s) {
                let path = first.split(' ').nth(1).unwrap_or("").to_string();
                seen.lock().unwrap().push((path, head + &String::from_utf8_lossy(&body)));
            }
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
        }
    });
    (url, calls)
}

pub struct Avt {
    pub run: Child,
    pub port: u16,
    pub dir: PathBuf,
    pub calls: Calls,
    pub hook: String,
}
impl Avt {
    /// AVT without a login, for tests about other things
    pub fn open(name: &str) -> Avt {
        Avt::start(name, &["--no-login"])
    }
    pub fn start(name: &str, args: &[&str]) -> Avt {
        Self::with_mail(name, args, false)
    }
    pub fn with_mail(name: &str, args: &[&str], local_mail: bool) -> Avt {
        let free = || TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let (port, syslog, (hook, calls)) = (free(), free(), listener());
        let dir = std::env::temp_dir().join(format!("avt-test-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let run = Command::new(env!("CARGO_BIN_EXE_avt"))
            .args(["--no-browser", "--no-sim", "--port", &port.to_string(), "--syslog-port", &syslog.to_string()])
            .args(args)
            .env("AVT_DB", dir.join("avt.db"))
            .env("AVT_MAIL_PROVIDER", if local_mail { "resend" } else { "outbox" })
            .env("AVT_MAIL_API_KEY", "test-only")
            .env("AVT_MAIL_FROM", "test@lab.test")
            .env("AVT_PUBLIC_URL", "https://avt.lab.test")
            .env("AVT_MAIL_API_BASE", &hook)
            .env("AVT_WEBHOOK", format!("{hook}/webhook"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let avt = Avt { run, port, dir, calls, hook };
        wait("AVT to start", || TcpStream::connect(("127.0.0.1", port)).ok());
        avt.get("/healthz"); // the port opens a moment before AVT is ready to answer
        avt
    }
    /// Sends a request with extra headers; gives the status, the answer's headers and its body
    pub fn raw(&self, method: &str, path: &str, headers: &str, body: Value) -> (u16, String, String) {
        let (mut s, body) = (TcpStream::connect(("127.0.0.1", self.port)).unwrap(), body.to_string());
        s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        write!(s, "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{headers}\r\n{body}", self.port, body.len()).unwrap();
        let (first, head, body) = message(&s).unwrap_or_else(|| panic!("no response to {method} {path}"));
        (first.split(' ').nth(1).unwrap().parse().unwrap(), head, String::from_utf8(body).unwrap())
    }
    pub fn ask(&self, method: &str, path: &str, body: Value) -> Value {
        let (status, _, body) = self.raw(method, path, "", body);
        assert_eq!(status, 200, "{method} {path}: {body}");
        serde_json::from_str(&body).unwrap()
    }
    pub fn get(&self, path: &str) -> Value {
        self.ask("GET", path, json!({}))
    }
    pub fn post(&self, path: &str, body: Value) -> Value {
        self.ask("POST", path, body)
    }
    /// Analyse a file or capture, then open an incident from the result, as the button on the page does
    pub fn analyse(&self, kind: &str, name: &str, data: &[u8]) -> (Value, i64) {
        let r = self.post("/api/x/analyse", json!({"kind": kind, "name": name, "b64": STANDARD.encode(data)}));
        let i = self.post(&format!("/api/x/analyse/{}/incident", r["id"]), json!({}));
        (r, i["incident"].as_i64().unwrap())
    }
    /// What the webhook (or the phone) got that contains this text
    pub fn sent(&self, path: &str, text: &str) -> Option<String> {
        self.calls.lock().unwrap().iter().find(|c| c.0.starts_with(path) && c.1.contains(text)).map(|c| c.1.clone())
    }
    pub fn escalation(&self, iid: i64) -> Option<String> {
        let all = self.get("/api/x/oncall");
        all["escalations"].as_array().unwrap().iter().find(|e| e["incident_id"] == iid).map(|e| e["state"].as_str().unwrap().into())
    }
}
impl Drop for Avt {
    fn drop(&mut self) {
        let _ = self.run.kill();
        let _ = self.run.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn wait<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(start.elapsed() < Duration::from_secs(12), "waited too long for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}
