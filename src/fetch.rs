//! Outgoing HTTP and HTTPS, with the behaviour and error texts of urllib.request.
use crate::py::*;
use std::time::Duration;
use ureq::{Agent, http};

pub struct Ask<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout: f64,
    /// Follow redirects (urllib does this by default)
    pub redirects: bool,
    /// Check the server's certificate
    pub verify: bool,
    /// Extra certificate authority in PEM form
    pub ca: Option<String>,
    /// Read at most this many bytes of the answer
    pub max: u64,
}
impl<'a> Ask<'a> {
    pub fn get(url: &'a str, timeout: f64) -> Ask<'a> {
        Ask { method: "GET", url, headers: vec![], body: None, timeout, redirects: true, verify: true, ca: None, max: 64 << 20 }
    }
    pub fn post(url: &'a str, body: impl Into<Vec<u8>>, timeout: f64) -> Ask<'a> {
        Ask { method: "POST", body: Some(body.into()), ..Ask::get(url, timeout) }
    }
    pub fn head(mut self, k: &str, v: &str) -> Ask<'a> {
        self.headers.push((k.into(), v.into()));
        self
    }
}
#[derive(Debug, Clone, Default)]
pub struct Got {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}
impl Got {
    pub fn h(&self, name: &str) -> &str {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map_or("", |(_, v)| v)
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    pub fn json(&self) -> R {
        Ok(serde_json::from_slice(&self.body)?)
    }
    /// urllib raises for every status outside 2xx
    pub fn check(self) -> R<Got> {
        if (200..300).contains(&self.status) {
            return Ok(self);
        }
        let why = http::StatusCode::from_u16(self.status).ok().and_then(|s| s.canonical_reason()).unwrap_or("");
        let mut e = Ex::other("HTTPError", format!("HTTP Error {}: {why}", self.status));
        e.http = Some(Box::new((self.status, self.text())));
        Err(e)
    }
}

fn url_error(e: ureq::Error) -> Ex {
    use std::io::ErrorKind as K;
    let refused = |n: i32, t: &str| Ex::other("URLError", format!("<urlopen error [Errno {n}] {t}>"));
    match e {
        ureq::Error::Timeout(_) => Ex::other("TimeoutError", "timed out"),
        ureq::Error::HostNotFound => refused(8, "nodename nor servname provided, or not known"),
        ureq::Error::Io(e) => match e.kind() {
            K::ConnectionRefused => refused(crate::os::REFUSED, "Connection refused"),
            K::TimedOut | K::WouldBlock => Ex::other("TimeoutError", "timed out"),
            _ => Ex::other("URLError", format!("<urlopen error {e}>")),
        },
        ureq::Error::BadUri(u) => Ex::value(format!("unknown url type: {}", repr_str(&u))),
        e => Ex::other("URLError", format!("<urlopen error {e}>")),
    }
}
/// Send a request. With total=false the time limit covers connecting and the first answer, not the whole body.
fn start(a: Ask, total: bool) -> R<http::Response<ureq::Body>> {
    let mut tls = ureq::tls::TlsConfig::builder().disable_verification(!a.verify);
    if let Some(pem) = &a.ca {
        let certs: Vec<_> = ureq::tls::parse_pem(pem.as_bytes()).filter_map(|i| i.ok()).filter_map(|i| match i { ureq::tls::PemItem::Certificate(c) => Some(c), _ => None }).collect();
        if certs.is_empty() {
            return Err(Ex::value("no certificate found in the CA file"));
        }
        tls = tls.root_certs(ureq::tls::RootCerts::from(certs));
    }
    let limit = Some(Duration::from_secs_f64(a.timeout));
    let agent: Agent = Agent::config_builder()
        .timeout_global(limit.filter(|_| total))
        .timeout_connect(limit)
        .timeout_recv_response(limit)
        .http_status_as_error(false)
        .max_redirects(if a.redirects { 10 } else { 0 })
        .max_redirects_will_error(false)
        .tls_config(tls.build())
        .build()
        .into();
    let mut b = http::Request::builder().method(a.method).uri(a.url);
    for (k, v) in &a.headers {
        // urllib writes header values as Latin-1
        b = b.header(k, http::HeaderValue::from_bytes(&v.chars().map(|c| c as u8).collect::<Vec<u8>>()).map_err(|e| Ex::value(e.to_string()))?);
    }
    let bad = |e: http::Error| Ex::value(e.to_string());
    // without this ureq sends an empty chunk, which many small servers never read
    let body = a.body.or_else(|| matches!(a.method, "POST" | "PUT" | "PATCH").then(Vec::new));
    let r = match body {
        Some(body) => agent.run(b.body(body).map_err(bad)?),
        None => agent.run(b.body(()).map_err(bad)?),
    };
    r.map_err(url_error)
}
/// Send a request and give back the answer whatever its status is.
pub fn send(a: Ask) -> R<Got> {
    let max = a.max;
    let mut r = start(a, true)?;
    let headers = r.headers().iter().map(|(k, v)| (k.to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
    let mut body = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(r.body_mut().as_reader(), max), &mut body)?;
    Ok(Got { status: r.status().as_u16(), headers, body })
}
/// A large download, read piece by piece: its size when the server says so, and the body
pub fn stream(a: Ask) -> R<(Option<i64>, impl std::io::Read)> {
    let r = start(a, false)?;
    if !r.status().is_success() {
        return Err(Got { status: r.status().as_u16(), ..Default::default() }.check().unwrap_err());
    }
    let size = r.headers().get("content-length").and_then(|v| v.to_str().ok()?.parse().ok());
    Ok((size, r.into_body().into_reader()))
}
/// urllib.request.urlopen: an answer outside 2xx is an error.
pub fn open(a: Ask) -> R<Got> {
    send(a)?.check()
}
/// Why a request failed, in short: "HTTP 404", or the reason without urllib's frame
pub fn reason(e: &Ex, max: usize) -> String {
    match &e.http {
        Some(h) => format!("HTTP {}", h.0),
        None => cut(e.msg.strip_prefix("<urlopen error ").and_then(|m| m.strip_suffix('>')).unwrap_or(&e.msg), max).into(),
    }
}
/// Fire-and-forget webhook: failures are ignored.
pub fn post_json(url: &str, v: &Value, timeout: f64) {
    let _ = open(Ask::post(url, dumps(v), timeout).head("Content-Type", "application/json"));
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Bytes after the headers would stay unread at a server that expects none, and Windows then drops its answer.
    #[test]
    fn nothing_follows_an_empty_request() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            std::thread::sleep(Duration::from_millis(200));
            let mut b = [0; 4096];
            let n = s.read(&mut b).unwrap();
            s.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno").unwrap();
            String::from_utf8_lossy(&b[..n]).into_owned()
        });
        let r = send(Ask { method: "POST", ..Ask::get(&url, 5.0) }).unwrap();
        let sent = server.join().unwrap();
        assert_eq!((r.status, sent.split_once("\r\n\r\n").map(|p| p.1)), (401, Some("")), "{sent}");
    }
}
