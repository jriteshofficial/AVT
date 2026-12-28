//! avt_mail.py: e-mail through SMTP, the SendGrid and Resend HTTP APIs, or the local outbox folder when nothing is configured.
//!
//! Environment variables come first (AVT_MAIL_PROVIDER, AVT_SMTP_*, AVT_MAIL_API_KEY, AVT_MAIL_FROM), then the Super
//! Administrator's settings, where the password or API key is stored encrypted. Messages to the network go through a queue:
//! retried with exponential backoff, never lost on restart. The queued body is encrypted and deleted once it is sent.
use crate::fetch::{self, Ask};
use crate::http::{Routed, ok};
use crate::py::*;
use crate::{bail, core, db, q, q1, rx, vault, x};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, LazyLock, Mutex};
use std::time::Duration;

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/mail.json")).unwrap());
static OUTBOX: LazyLock<PathBuf> = LazyLock::new(|| db::env("AVT_OUTBOX").map(PathBuf::from).unwrap_or_else(|| db::DB_DIR.join("outbox")));
const MAX_TRIES: i64 = 5;
const BACKOFF: f64 = 15.0; // 15 s, 30 s, 60 s, 120 s between attempts
static WAKE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

pub fn init() -> R<()> {
    db::script("CREATE TABLE IF NOT EXISTS mail_queue(id INTEGER PRIMARY KEY, ts REAL, rcpt TEXT, subject TEXT, kind TEXT, body TEXT, provider TEXT,
     status TEXT, tries INTEGER DEFAULT 0, next_try REAL, last_error TEXT DEFAULT '', sent REAL, msgid TEXT DEFAULT '')")
}
fn label(p: &str) -> &'static str {
    T.g("PROVIDERS").s(p)
}
fn saved() -> R {
    Ok(q1!("SELECT v FROM settings WHERE k='mail'")?.map_or(json!({}), |r| loads_or(r.s("v"), json!({}))))
}
/// Effective settings. Environment variables win over the saved settings.
fn conf() -> R {
    let (e, s) = (|k: &str| db::env(k).unwrap_or_default(), saved()?);
    let or = |a: String, k: &str, d: &str| if a.is_empty() { s.or_str(k, d) } else { a };
    let (ep, host) = (e("AVT_MAIL_PROVIDER"), e("AVT_SMTP_HOST"));
    let prov = if !ep.is_empty() { ep.clone() } else if !host.is_empty() { "smtp".into() } else { s.or_str("provider", "outbox") };
    let src = if !ep.is_empty() || !host.is_empty() { "environment" } else if s.t("provider") { "settings" } else { "default" };
    let api = matches!(prov.as_str(), "sendgrid" | "resend");
    let (pw, key) = (e("AVT_SMTP_PASSWORD"), e("AVT_MAIL_API_KEY"));
    let secret = if prov == "smtp" && !pw.is_empty() { pw } else if api && !key.is_empty() { key } else { vault::unseal("mail.secret", s.s("secret"))? };
    let port = int_str(&or(e("AVT_SMTP_PORT"), "port", "587"))?;
    let tls = if e("AVT_SMTP_TLS") == "0" { "none".into() } else { or(e("AVT_SMTP_SECURITY"), "security", if port == 465 { "ssl" } else { "starttls" }) };
    let base = e("AVT_MAIL_API_BASE");
    Ok(json!({"provider": if label(&prov).is_empty() { "outbox" } else { &prov }, "source": src, "host": or(host, "host", ""), "port": port, "security": tls, "user": or(e("AVT_SMTP_USER"), "user", ""), "secret": secret,
        "sender": or(e("AVT_MAIL_FROM"), "sender", "AVT <avt@localhost>"), "api_base": if base.is_empty() { T.g("API").s(&prov) } else { &base }, "insecure_test": e("AVT_MAIL_TEST_NO_VERIFY") == "1"}))
}
/// How e-mail is sent right now: outbox, smtp, sendgrid or resend
pub fn mode() -> String {
    conf().map_or("outbox".into(), |c| c.s("provider").into())
}
fn mask(a: &str) -> String {
    match a.split_once('@') {
        Some((u, d)) if !d.is_empty() => format!("{}***@{d}", cut(u, 2)),
        _ => "***".into(),
    }
}
pub fn public() -> R {
    let c = conf()?;
    let stats: Map<String, Value> = q!("SELECT status, COUNT(*) n FROM mail_queue GROUP BY status")?.iter().map(|r| (pystr(r.g("status")), r.g("n").clone())).collect();
    let log: Vec<Value> = q!("SELECT * FROM mail_queue ORDER BY id DESC LIMIT 25")?.iter().map(|r| json!({"id": r.g("id"), "ts": r.g("ts"), "to": mask(r.s("rcpt")), "kind": r.g("kind"), "provider": r.g("provider"), "status": r.g("status"), "tries": r.g("tries"), "error": r.g("last_error"), "sent": r.g("sent")})).collect();
    Ok(json!({"provider": c.g("provider"), "provider_label": label(c.s("provider")), "source": c.g("source"), "host": c.g("host"), "port": c.g("port"), "security": c.g("security"), "user": c.g("user"), "sender": c.g("sender"), "has_secret": c.t("secret"), "providers": T.g("PROVIDERS"), "queue": stats, "log": log}))
}
fn save(d: &Value) -> R {
    let mut s = saved()?;
    let p = if d.has("provider") { pystr(d.g("provider")) } else { s.str_or("provider", "outbox") };
    if label(&p).is_empty() {
        bail!("Choose one of the listed providers.");
    }
    s.put("provider", p.as_str());
    for k in ["host", "user", "sender"] {
        if d.has(k) {
            s.put(k, cut(pystr(d.g(k)).trim(), 200));
        }
    }
    if d.has("port") {
        s.put("port", int(d.g("port")).map_err(|_| Ex::value("The port must be a number."))?.clamp(1, 65535));
    }
    if d.has("security") {
        if !matches!(d.s("security"), "starttls" | "ssl" | "none") {
            bail!("Security must be starttls, ssl or none.");
        }
        s.put("security", d.s("security"));
    }
    if d.t("secret") {
        s.put("secret", vault::seal("mail.secret", cut(pystr(d.g("secret")).trim(), 500))?);
    }
    if d.t("forget_secret") {
        s.put("secret", "");
    }
    if s.t("sender") && !rx!(r"[^@\s<]+@[^@\s>]+\.[A-Za-z]{2,}").is_match(s.s("sender")) {
        bail!("The sender must contain an e-mail address, for example AVT <avt@your-domain.edu>.");
    }
    if p == "smtp" && !s.t("host") {
        bail!("Enter the SMTP server name.");
    }
    x!("INSERT OR REPLACE INTO settings(k,v) VALUES('mail',?)", dumps(&s))?;
    public()
}

// ------------------------------------------------------------------ the message
/// email.utils.parseaddr: display name and address
fn parseaddr(a: &str) -> (String, String) {
    match (a.find('<'), a.rfind('>')) {
        (Some(i), Some(j)) if i < j => (a[..i].trim().trim_matches('"').into(), a[i + 1..j].trim().into()),
        _ => (String::new(), a.trim().into()),
    }
}
/// A header line. Long lines are folded at spaces; other alphabets are sent as encoded words.
fn header(k: &str, v: &str) -> String {
    let v = v.replace(['\r', '\n'], " ");
    let words: Vec<String> = if v.is_ascii() {
        v.split(' ').map(String::from).collect()
    } else {
        v.chars().collect::<Vec<_>>().chunks(14).map(|c| format!("=?utf-8?b?{}?=", b64(c.iter().collect::<String>()))).collect()
    };
    let (mut out, mut col) = (format!("{k}:"), k.len() + 1);
    for (i, w) in words.iter().enumerate() {
        if i > 0 && col + 1 + w.len() > 78 {
            out.push('\n');
            col = 0;
        }
        out.push(' ');
        out.push_str(w);
        col += 1 + w.len();
    }
    out + "\n"
}
/// The complete message with \n line ends, and its Message-ID
fn message(c: &Value, to: &str, subject: &str, body: &str) -> (String, String) {
    let addr = parseaddr(c.s("sender")).1;
    let domain = addr.rsplit('@').next().filter(|d| !d.is_empty()).unwrap_or("localhost");
    let id = format!("<{}.{}.{}@{domain}>", (now() * 100.0) as i64, std::process::id(), u64::from_le_bytes(token_bytes(8).try_into().unwrap()));
    let mut m = header("From", c.s("sender")) + &header("To", to) + &header("Subject", subject) + &format!("Message-ID: {id}\n");
    m += "Content-Type: text/plain; charset=\"utf-8\"\nContent-Transfer-Encoding: 8bit\nMIME-Version: 1.0\n\n";
    for l in body.lines() {
        m += l;
        m.push('\n');
    }
    (m, id)
}

// ------------------------------------------------------------------ a small SMTP client (smtplib)
trait Io: Read + Write + Send {}
impl<X: Read + Write + Send> Io for X {}
struct Smtp {
    io: BufReader<Box<dyn Io>>,
}
fn smtp_error(name: &'static str, code: u16, text: &str) -> Ex {
    Ex::other(name, format!("({code}, b{})", repr_str(text)))
}
impl Smtp {
    /// Send a line (if any) and read the answer
    fn cmd(&mut self, line: &str) -> R<(u16, String)> {
        if !line.is_empty() {
            self.io.get_mut().write_all(format!("{line}\r\n").as_bytes())?;
            self.io.get_mut().flush()?;
        }
        let mut text = vec![];
        loop {
            let mut l = String::new();
            if self.io.read_line(&mut l)? == 0 {
                return Err(Ex::other("SMTPServerDisconnected", "Connection unexpectedly closed"));
            }
            let l = l.trim_end();
            let code = l.get(..3).and_then(|c| c.parse().ok()).ok_or_else(|| Ex::other("SMTPServerDisconnected", "Connection unexpectedly closed"))?;
            text.push(l.get(4..).unwrap_or("").to_string());
            if l.as_bytes().get(3) != Some(&b'-') {
                return Ok((code, text.join("\n")));
            }
        }
    }
    fn ehlo(&mut self) -> R<String> {
        let name = crate::os::hostname();
        let name = if name.contains('.') { name } else { "[127.0.0.1]".into() };
        match self.cmd(&format!("ehlo {name}"))? {
            (250, t) => Ok(t.to_lowercase()),
            _ => self.cmd(&format!("helo {name}")).map(|_| String::new()),
        }
    }
    fn login(&mut self, ext: &str, user: &str, pw: &str) -> R<()> {
        let auth = ext.lines().find_map(|l| l.strip_prefix("auth")).ok_or_else(|| Ex::other("SMTPNotSupportedError", "SMTP AUTH extension not supported by server."))?;
        let has = |m: &str| auth.split([' ', '=']).any(|w| w == m);
        let mut last = Ex::other("SMTPException", "No suitable authentication method found.");
        for m in ["plain", "login"].into_iter().filter(|m| has(m)) {
            let (code, t) = if m == "plain" {
                self.cmd(&format!("AUTH PLAIN {}", b64(format!("\0{user}\0{pw}"))))?
            } else {
                match self.cmd(&format!("AUTH LOGIN {}", b64(user)))? {
                    (334, _) => self.cmd(&b64(pw))?,
                    r => r,
                }
            };
            if matches!(code, 235 | 503) {
                return Ok(());
            }
            last = smtp_error("SMTPAuthenticationError", code, &t);
        }
        Err(last)
    }
}
#[derive(Debug)]
struct NoCheck(Arc<rustls::crypto::CryptoProvider>);
impl rustls::client::danger::ServerCertVerifier for NoCheck {
    fn verify_server_cert(&self, _: &rustls::pki_types::CertificateDer, _: &[rustls::pki_types::CertificateDer], _: &rustls::pki_types::ServerName, _: &[u8], _: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &rustls::pki_types::CertificateDer, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &rustls::pki_types::CertificateDer, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
/// Wrap a connection in TLS. The certificate is checked, except for local test servers (AVT_MAIL_TEST_NO_VERIFY=1).
fn tls(c: &Value, s: TcpStream) -> R<Box<dyn Io>> {
    let bad = |e: rustls::Error| Ex::other("SSLError", e.to_string());
    let p = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let b = rustls::ClientConfig::builder_with_provider(p.clone()).with_safe_default_protocol_versions().map_err(bad)?;
    let cfg = if c.t("insecure_test") {
        b.dangerous().with_custom_certificate_verifier(Arc::new(NoCheck(p))).with_no_client_auth()
    } else {
        b.with_root_certificates(rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }).with_no_client_auth()
    };
    let name = rustls::pki_types::ServerName::try_from(c.s("host").to_string()).map_err(|e| Ex::value(e.to_string()))?;
    let mut t = rustls::StreamOwned::new(rustls::ClientConnection::new(Arc::new(cfg), name).map_err(bad)?, s);
    t.conn.complete_io(&mut t.sock).map_err(|e| Ex::other("SSLError", e.to_string()))?;
    Ok(Box::new(t))
}
fn smtp_send(c: &Value, to: &str, msg: &str) -> R<()> {
    use std::net::ToSocketAddrs;
    let mut last = Ex::from(std::io::Error::from(std::io::ErrorKind::AddrNotAvailable));
    let mut sock = None;
    for a in (c.s("host"), c.i("port") as u16).to_socket_addrs().map_err(|_| Ex::other("gaierror", "[Errno 8] nodename nor servname provided, or not known"))? {
        match TcpStream::connect_timeout(&a, Duration::from_secs(20)) {
            Ok(s) => {
                sock = Some(s);
                break;
            }
            Err(e) => last = e.into(),
        }
    }
    let s = sock.ok_or(last)?;
    s.set_read_timeout(Some(Duration::from_secs(20)))?;
    s.set_write_timeout(Some(Duration::from_secs(20)))?;
    let raw = s.try_clone()?;
    let mut m = Smtp { io: BufReader::new(if c.s("security") == "ssl" { tls(c, s)? } else { Box::new(s) }) };
    let (code, t) = m.cmd("")?;
    if code != 220 {
        return Err(smtp_error("SMTPConnectError", code, &t));
    }
    let mut ext = m.ehlo()?;
    if c.s("security") == "starttls" {
        if !ext.lines().any(|l| l == "starttls") {
            return Err(Ex::other("SMTPNotSupportedError", "STARTTLS extension not supported by server."));
        }
        let (code, t) = m.cmd("STARTTLS")?;
        if code != 220 {
            return Err(smtp_error("SMTPResponseException", code, &t));
        }
        m.io = BufReader::new(tls(c, raw)?);
        ext = m.ehlo()?;
    }
    if c.t("user") {
        m.login(&ext, c.s("user"), c.s("secret"))?;
    }
    let from = parseaddr(c.s("sender")).1;
    let (code, t) = m.cmd(&format!("mail FROM:<{from}>"))?;
    if code != 250 {
        return Err(Ex::other("SMTPSenderRefused", format!("({code}, b{}, {})", repr_str(&t), repr_str(&from))));
    }
    let to = parseaddr(to).1;
    let (code, t) = m.cmd(&format!("rcpt TO:<{to}>"))?;
    if !matches!(code, 250 | 251) {
        return Err(Ex::other("SMTPRecipientsRefused", format!("{{{}: ({code}, b{})}}", repr_str(&to), repr_str(&t))));
    }
    let (code, t) = m.cmd("data")?;
    if code != 354 {
        return Err(smtp_error("SMTPDataError", code, &t));
    }
    let lines: Vec<String> = msg.lines().map(|l| if l.starts_with('.') { format!(".{l}") } else { l.into() }).collect();
    let (code, t) = m.cmd(&format!("{}\r\n.", lines.join("\r\n")))?;
    if code != 250 {
        return Err(smtp_error("SMTPDataError", code, &t));
    }
    let _ = m.cmd("quit");
    Ok(())
}

// ------------------------------------------------------------------ delivery and the queue
/// Send one message now. Returns the provider's message id.
fn deliver(c: &Value, to: &str, subject: &str, body: &str) -> R<String> {
    let (m, id) = message(c, to, subject, body);
    let prov = c.s("provider");
    if prov == "outbox" {
        std::fs::create_dir_all(&*OUTBOX)?;
        let word: String = subject.to_lowercase().chars().filter(|c| c.is_ascii_lowercase()).take(20).collect();
        let f = format!("{}-{word}-{}.eml", (now() * 1000.0) as i64, token_hex(3));
        std::fs::write(OUTBOX.join(&f), m)?;
        return Ok(f);
    }
    if prov == "smtp" {
        if !c.t("host") {
            return Err(Ex::runtime("No SMTP server is set."));
        }
        smtp_send(c, to, &m)?;
        return Ok(id);
    }
    if !c.t("secret") {
        return Err(Ex::runtime(format!("No API key is set for {}.", label(prov))));
    }
    let (payload, path) = if prov == "sendgrid" {
        let (name, addr) = parseaddr(c.s("sender"));
        (json!({"personalizations": [{"to": [{"email": to}]}], "from": {"email": addr, "name": if name.is_empty() { "AVT".into() } else { name }}, "subject": subject, "content": [{"type": "text/plain", "value": body}]}), "/v3/mail/send")
    } else {
        (json!({"from": c.g("sender"), "to": [to], "subject": subject, "text": body}), "/emails")
    };
    let url = format!("{}{path}", c.s("api_base"));
    let mut a = Ask::post(&url, dumps(&payload), 20.0).head("Authorization", &format!("Bearer {}", c.s("secret"))).head("Content-Type", "application/json").head("User-Agent", "AVT/4.1");
    a.verify = !c.t("insecure_test");
    a.max = 4000;
    let r = fetch::send(a)?;
    let text = r.text();
    if !(200..300).contains(&r.status) {
        let detail = cut(&text, 160);
        return Err(Ex::runtime(format!("{} answered HTTP {}{}{}", label(prov), r.status, if matches!(r.status, 401 | 403) { ": the API key was refused" } else { "" }, if detail.is_empty() { String::new() } else { format!(" ({detail})") })));
    }
    let mid = r.h("X-Message-Id").to_string();
    let mid = if mid.is_empty() && text.trim().starts_with('{') { or_s(loads(&text)?.g("id")) } else { mid };
    Ok(if mid.is_empty() { "accepted".into() } else { mid })
}
fn wake() {
    *WAKE.0.lock().unwrap() = true;
    WAKE.1.notify_all();
}
fn record_sent(to: &str, subject: &str, kind: &str, prov: &str, mid: &str) -> R<()> {
    x!("INSERT INTO mail_queue(ts,rcpt,subject,kind,body,provider,status,tries,next_try,sent,msgid) VALUES(?,?,?,?,'',?,'sent',1,0,?,?)", now(), to, subject, kind, prov, now(), cut(mid, 200)).map(drop)
}
/// Queue a message (or write it to the outbox at once). Delivery problems are retried and logged.
pub fn send(to: &str, subject: &str, body: &str, kind: &str) -> R<&'static str> {
    let c = conf()?;
    if c.s("provider") == "outbox" {
        let mid = deliver(&c, to, subject, body)?;
        record_sent(to, subject, kind, "outbox", &mid)?;
        return Ok("sent");
    }
    x!("INSERT INTO mail_queue(ts,rcpt,subject,kind,body,provider,status,tries,next_try) VALUES(?,?,?,?,?,?,'queued',0,?)", now(), to, subject, kind, vault::seal("mail.body", body)?, c.g("provider"), now())?;
    wake();
    Ok("queued")
}
fn work_once() -> R<()> {
    let c = conf()?;
    for r in q!("SELECT * FROM mail_queue WHERE status='queued' AND next_try<=? ORDER BY id LIMIT 10", now())? {
        match vault::unseal("mail.body", r.s("body")).and_then(|b| deliver(&c, r.s("rcpt"), r.s("subject"), &b)) {
            Ok(mid) => drop(x!("UPDATE mail_queue SET status='sent', sent=?, tries=tries+1, body='', msgid=?, last_error='', provider=? WHERE id=?", now(), cut(&mid, 200), c.g("provider"), r.g("id"))?),
            Err(e) => {
                let t = r.i("tries") + 1;
                let dead = t >= MAX_TRIES;
                x!("UPDATE mail_queue SET tries=?, next_try=?, last_error=?, status=?, body=? WHERE id=?", t, now() + BACKOFF * 2f64.powi(t as i32 - 1), cut(&e.msg, 300), if dead { "failed" } else { "queued" }, if dead { "" } else { r.s("body") }, r.g("id"))?;
                core::add_log(None, "mail", if dead { "high" } else { "medium" }, &format!("E-mail to {} ({}) failed, attempt {t} of {MAX_TRIES}: {}", mask(r.s("rcpt")), r.s("kind"), cut(&e.msg, 160)))?;
            }
        }
    }
    Ok(())
}
fn worker() {
    loop {
        let _ = work_once();
        let g = WAKE.0.lock().unwrap();
        let (mut g, _) = WAKE.1.wait_timeout_while(g, Duration::from_secs(5), |w| !*w).unwrap();
        *g = false;
    }
}
/// Send a test message now (not queued) and report what happened, for the settings page.
fn test_send(to: &Value) -> R {
    let to = or_s(to);
    if !rx!(r"\A[^@\s]+@[^@\s]+\.[A-Za-z]{2,}\z").is_match(&to) {
        bail!("Enter a valid address for the test message.");
    }
    let c = conf()?;
    let t0 = now();
    let r = deliver(&c, &to, "AVT test message", "This is a test message from AVT. E-mail delivery works.").and_then(|mid| record_sent(&to, "test", "test", c.s("provider"), &mid));
    Ok(match r {
        Ok(_) => json!({"ok": true, "provider": c.g("provider"), "ms": round0((now() - t0) * 1000.0), "note": format!("Delivered by {}.", label(c.s("provider")))}),
        Err(e) => json!({"ok": false, "provider": c.g("provider"), "note": cut(&e.msg, 300)}),
    })
}
pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x"]) || s.len() < 3 {
        return Ok(None);
    }
    ok(match (m, s[2]) {
        ("GET", "mail") => public()?,
        ("POST", "mailset") => save(d)?,
        ("POST", "mailtest") => test_send(d.g("to"))?,
        _ => return Ok(None),
    })
}
pub fn start() {
    std::thread::spawn(worker);
}
