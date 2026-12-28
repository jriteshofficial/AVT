//! Python-compatible building blocks: errors, dynamic dictionaries, JSON text, numbers, strings, dates and random tokens.
//! JSON text has to match Python's json.dumps byte for byte, because AVT's hash-chained ledgers hash that text.
use base64::Engine;
use chrono::{DateTime, Local, NaiveDate, NaiveDateTime, NaiveTime, TimeDelta, TimeZone, Timelike, Utc};
pub use serde_json::{Map, Value, json};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

// ------------------------------------------------------------------ errors
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Value,
    Permission,
    Key,
    Index,
    Runtime,
    Other,
}

/// An exception: `name` is the Python class name, because some messages show it to the user.
#[derive(Clone, Debug)]
pub struct Ex {
    pub kind: Kind,
    pub name: &'static str,
    pub msg: String,
    /// Status code and body of the answer, for an HTTPError
    pub http: Option<Box<(u16, String)>>,
}
pub type R<T = Value> = Result<T, Ex>;

impl Ex {
    pub fn new(kind: Kind, name: &'static str, msg: impl Into<String>) -> Ex {
        Ex { kind, name, msg: msg.into(), http: None }
    }
    pub fn value(m: impl Into<String>) -> Ex {
        Ex::new(Kind::Value, "ValueError", m)
    }
    pub fn perm(m: impl Into<String>) -> Ex {
        Ex::new(Kind::Permission, "PermissionError", m)
    }
    pub fn runtime(m: impl Into<String>) -> Ex {
        Ex::new(Kind::Runtime, "RuntimeError", m)
    }
    pub fn key(k: &str) -> Ex {
        Ex::new(Kind::Key, "KeyError", repr_str(k))
    }
    pub fn index() -> Ex {
        Ex::new(Kind::Index, "IndexError", "list index out of range")
    }
    pub fn typ(m: impl Into<String>) -> Ex {
        Ex::new(Kind::Other, "TypeError", m)
    }
    pub fn other(name: &'static str, m: impl Into<String>) -> Ex {
        Ex::new(Kind::Other, name, m)
    }
    /// True for the exception classes whose text AVT shows to the user (HTTP 400); everything else becomes a 500 with a reference.
    pub fn for_user(&self) -> bool {
        self.kind != Kind::Other
    }
    pub fn is_value(&self) -> bool {
        self.kind == Kind::Value
    }
}
impl fmt::Display for Ex {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.msg)
    }
}
impl std::error::Error for Ex {}
impl From<std::io::Error> for Ex {
    fn from(e: std::io::Error) -> Ex {
        use std::io::ErrorKind as K;
        let text = e.raw_os_error().map_or_else(|| e.to_string(), |n| format!("[{} {n}] {}", if cfg!(windows) { "WinError" } else { "Errno" }, strerror(&e)));
        match e.kind() {
            K::PermissionDenied => Ex::perm(text),
            K::NotFound => Ex::other("FileNotFoundError", text),
            K::ConnectionRefused => Ex::other("ConnectionRefusedError", text),
            K::TimedOut | K::WouldBlock => Ex::other("TimeoutError", "timed out"),
            _ => Ex::other("OSError", text),
        }
    }
}
/// OSError.strerror
pub fn strerror(e: &std::io::Error) -> String {
    let t = e.to_string();
    e.raw_os_error().and_then(|n| t.strip_suffix(&format!(" (os error {n})"))).unwrap_or(&t).trim().into()
}
impl From<rusqlite::Error> for Ex {
    fn from(e: rusqlite::Error) -> Ex {
        let name = match e.sqlite_error_code() {
            Some(rusqlite::ErrorCode::ConstraintViolation) => "IntegrityError",
            Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase) => "DatabaseError",
            _ => "OperationalError",
        };
        Ex::other(name, e.to_string())
    }
}
impl From<serde_json::Error> for Ex {
    fn from(e: serde_json::Error) -> Ex {
        Ex::new(Kind::Value, "JSONDecodeError", e.to_string())
    }
}
impl From<std::str::Utf8Error> for Ex {
    fn from(e: std::str::Utf8Error) -> Ex {
        Ex::new(Kind::Value, "UnicodeDecodeError", e.to_string())
    }
}
impl From<std::string::FromUtf8Error> for Ex {
    fn from(e: std::string::FromUtf8Error) -> Ex {
        Ex::new(Kind::Value, "UnicodeDecodeError", e.to_string())
    }
}

/// raise ValueError(f"...")
#[macro_export]
macro_rules! bail {
    ($($a:tt)*) => { return Err($crate::py::Ex::value(format!($($a)*))) };
}
/// A compiled regular expression, built once. rx!("..") is case-sensitive, rx!(i "..") ignores case.
#[macro_export]
macro_rules! rx {
    (i $p:expr) => {{
        static RX: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::RegexBuilder::new($p).case_insensitive(true).build().unwrap());
        &*RX
    }};
    ($p:expr) => {{
        static RX: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new($p).unwrap());
        &*RX
    }};
}
/// The same for patterns that need look-around or back-references.
#[macro_export]
macro_rules! fx {
    ($p:expr) => {{
        static RX: std::sync::LazyLock<fancy_regex::Regex> = std::sync::LazyLock::new(|| fancy_regex::Regex::new($p).unwrap());
        &*RX
    }};
}

/// A pattern from the exported tables: {"$re": "...", "i": .., "m": .., "s": ..}
pub fn re_of(v: &Value) -> regex::Regex {
    regex::RegexBuilder::new(v.s("$re")).case_insensitive(v.t("i")).multi_line(v.t("m")).dot_matches_new_line(v.t("s")).build().unwrap()
}
/// datetime.fromisoformat(s).timestamp(); a time without an offset is local time
pub fn from_iso(s: &str) -> Option<f64> {
    let m = rx!(r"\A(\d{4})-(\d\d)-(\d\d)(?:.(\d\d):?(\d\d)(?::?(\d\d)(?:[.,](\d+))?)?(Z|[+-]\d\d:?\d\d(?::?\d\d)?)?)?\z").captures(s)?;
    let n = |i: usize| m.get(i).map_or(0, |g| g.as_str().parse::<i32>().unwrap_or(0));
    let day = NaiveDate::from_ymd_opt(n(1), n(2) as u32, n(3) as u32)?;
    let at = day.and_hms_opt(n(4) as u32, n(5) as u32, n(6) as u32)?;
    let frac = m.get(7).map_or(0.0, |g| format!("0.{}", cut(g.as_str(), 6)).parse().unwrap_or(0.0));
    Some(frac + match m.get(8).map(|g| g.as_str()) {
        None => local_time(at),
        Some("Z") => at.and_utc().timestamp() as f64,
        Some(z) => {
            let d = z[1..].replace(':', "");
            let p = |i: usize| d.get(i..i + 2).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
            let off = p(0) * 3600 + p(2) * 60 + p(4);
            (at.and_utc().timestamp() - if z.starts_with('-') { -off } else { off }) as f64
        }
    })
}
/// "%Y-%m-%dT%H:%M:%SZ" of a time in UTC
pub fn iso_z(t: f64) -> String {
    strftime_utc("%Y-%m-%dT%H:%M:%SZ", t)
}
/// format(v, "g")
pub fn fmt_g(v: f64) -> String {
    if v == 0.0 {
        return "0".into();
    }
    let e = format!("{v:.5e}");
    let (m, x) = e.split_once('e').unwrap();
    let x: i32 = x.parse().unwrap();
    let trim = |s: &str| if s.contains('.') { s.trim_end_matches('0').trim_end_matches('.').to_string() } else { s.to_string() };
    if (-4..6).contains(&x) { trim(&format!("{v:.*}", (5 - x).max(0) as usize)) } else { format!("{}e{}{:02}", trim(m), if x < 0 { '-' } else { '+' }, x.abs()) }
}
/// s.title(): the first letter of every word in upper case
pub fn title(s: &str) -> String {
    let mut up = true;
    s.chars().map(|c| {
        let o = if up { c.to_ascii_uppercase() } else { c.to_ascii_lowercase() };
        up = !c.is_alphabetic();
        o
    }).collect()
}

// ------------------------------------------------------------------ dictionaries
static NULL: Value = Value::Null;

/// Python-style access to a JSON object. Missing keys read as None, "" or 0, like d.get(key).
pub trait D {
    fn map(&self) -> Option<&Map<String, Value>>;
    fn map_mut(&mut self) -> Option<&mut Map<String, Value>>;
    fn g(&self, k: &str) -> &Value {
        self.map().and_then(|m| m.get(k)).unwrap_or(&NULL)
    }
    fn has(&self, k: &str) -> bool {
        self.map().is_some_and(|m| m.contains_key(k))
    }
    /// The string value, or "" when it is missing or not a string.
    fn s(&self, k: &str) -> &str {
        self.g(k).as_str().unwrap_or("")
    }
    fn i(&self, k: &str) -> i64 {
        let v = self.g(k);
        v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)).or_else(|| v.as_bool().map(|b| b as i64)).unwrap_or(0)
    }
    fn f(&self, k: &str) -> f64 {
        self.g(k).as_f64().unwrap_or(0.0)
    }
    /// Truth value: bool(d.get(key))
    fn t(&self, k: &str) -> bool {
        truthy(self.g(k))
    }
    fn arr(&self, k: &str) -> &[Value] {
        self.g(k).as_array().map(|a| a.as_slice()).unwrap_or(&[])
    }
    /// d[key], raising KeyError
    fn need(&self, k: &str) -> R<&Value> {
        self.map().and_then(|m| m.get(k)).ok_or_else(|| Ex::key(k))
    }
    /// str(d.get(key, default))
    fn str_or(&self, k: &str, default: &str) -> String {
        if self.has(k) { pystr(self.g(k)) } else { default.to_string() }
    }
    /// str(d.get(key) or default)
    fn or_str(&self, k: &str, default: &str) -> String {
        if self.t(k) { pystr(self.g(k)) } else { default.to_string() }
    }
    fn put(&mut self, k: &str, v: impl Into<Value>)
    where
        Self: Sized,
    {
        if let Some(m) = self.map_mut() {
            m.insert(k.to_string(), v.into());
        }
    }
    /// d.update(other)
    fn merge(&mut self, o: &Value)
    where
        Self: Sized,
    {
        if let (Some(m), Some(o)) = (self.map_mut(), o.as_object()) {
            for (k, v) in o {
                m.insert(k.clone(), v.clone());
            }
        }
    }
}
impl D for Value {
    fn map(&self) -> Option<&Map<String, Value>> {
        self.as_object()
    }
    fn map_mut(&mut self) -> Option<&mut Map<String, Value>> {
        self.as_object_mut()
    }
}
impl D for Map<String, Value> {
    fn map(&self) -> Option<&Map<String, Value>> {
        Some(self)
    }
    fn map_mut(&mut self) -> Option<&mut Map<String, Value>> {
        Some(self)
    }
}

pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}
fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(n) if n.is_f64() => "float",
        Value::Number(_) => "int",
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}
/// int(v)
pub fn int(v: &Value) -> R<i64> {
    match v {
        Value::Bool(b) => Ok(*b as i64),
        Value::Number(n) => match n.as_i64() {
            Some(i) => Ok(i),
            None => Ok(n.as_f64().unwrap_or(0.0).trunc() as i64),
        },
        Value::String(s) => int_str(s),
        _ => Err(Ex::typ(format!("int() argument must be a string, a bytes-like object or a real number, not '{}'", type_name(v)))),
    }
}
/// int("..."): spaces around and single underscores between digits are allowed, as in Python.
pub fn int_str(s: &str) -> R<i64> {
    let bad = || Ex::value(format!("invalid literal for int() with base 10: {}", repr_str(s)));
    let t = s.trim();
    let d = t.strip_prefix(['+', '-']).unwrap_or(t);
    if d.is_empty() || d.starts_with('_') || d.ends_with('_') || d.contains("__") || !d.bytes().all(|c| c.is_ascii_digit() || c == b'_') {
        return Err(bad());
    }
    let n: String = t.chars().filter(|c| *c != '_').collect();
    n.parse().map_err(|_| Ex::other("OverflowError", "Python int too large to convert to SQLite INTEGER"))
}
/// float(v)
pub fn float(v: &Value) -> R<f64> {
    match v {
        Value::Bool(b) => Ok(*b as i64 as f64),
        Value::Number(n) => Ok(n.as_f64().unwrap_or(0.0)),
        Value::String(s) => s.trim().replace('_', "").parse().map_err(|_| Ex::value(format!("could not convert string to float: {}", repr_str(s)))),
        _ => Err(Ex::typ(format!("float() argument must be a string or a real number, not '{}'", type_name(v)))),
    }
}
/// str(v)
pub fn pystr(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        _ => repr(v),
    }
}
/// repr(v)
pub fn repr(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Number(n) => num(n),
        Value::String(s) => repr_str(s),
        Value::Array(a) => format!("[{}]", a.iter().map(repr).collect::<Vec<_>>().join(", ")),
        Value::Object(o) => format!("{{{}}}", o.iter().map(|(k, v)| format!("{}: {}", repr_str(k), repr(v))).collect::<Vec<_>>().join(", ")),
    }
}
/// str(v or "")
pub fn or_s(v: &Value) -> String {
    if truthy(v) { pystr(v) } else { String::new() }
}
/// None when the value is null, else int(v)
pub fn int_opt(v: &Value) -> R<Option<i64>> {
    if v.is_null() { Ok(None) } else { int(v).map(Some) }
}
pub fn repr_str(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut o = String::with_capacity(s.len() + 2);
    o.push(quote);
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c == quote => {
                o.push('\\');
                o.push(c)
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => o.push_str(&format!("\\x{:02x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push(quote);
    o
}

// ------------------------------------------------------------------ numbers
/// repr(float): shortest digits that read back exactly, with Python's rules for when to use an exponent.
pub fn float_repr(f: f64) -> String {
    if f.is_nan() {
        return "nan".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf".into() } else { "-inf".into() };
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0".into() } else { "0.0".into() };
    }
    let e = format!("{f:e}");
    let (m, x) = e.split_once('e').unwrap();
    let x: i32 = x.parse().unwrap();
    let digits: String = m.chars().filter(|c| c.is_ascii_digit()).collect();
    let mut o = String::with_capacity(24);
    if m.starts_with('-') {
        o.push('-');
    }
    if !(-4..16).contains(&x) {
        o.push_str(&digits[..1]);
        if digits.len() > 1 {
            o.push('.');
            o.push_str(&digits[1..]);
        }
        o.push_str(&format!("e{}{:02}", if x < 0 { '-' } else { '+' }, x.abs()));
    } else if x < 0 {
        o.push_str("0.");
        o.extend(std::iter::repeat_n('0', (-x - 1) as usize));
        o.push_str(&digits);
    } else {
        let n = (x + 1) as usize;
        if digits.len() <= n {
            o.push_str(&digits);
            o.extend(std::iter::repeat_n('0', n - digits.len()));
            o.push_str(".0");
        } else {
            o.push_str(&digits[..n]);
            o.push('.');
            o.push_str(&digits[n..]);
        }
    }
    o
}
fn num(n: &serde_json::Number) -> String {
    if n.is_f64() { float_repr(n.as_f64().unwrap()) } else { n.to_string() }
}
/// round(x, digits) as a float
pub fn round(x: f64, digits: usize) -> f64 {
    format!("{x:.digits$}").parse().unwrap_or(x)
}
/// round(x) as an integer: halves go to the even neighbour
pub fn round0(x: f64) -> i64 {
    x.round_ties_even() as i64
}
/// f"{n:,}"
pub fn commas(n: i64) -> String {
    let s = n.unsigned_abs().to_string();
    let mut o = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            o.push(',');
        }
        o.push(c);
    }
    if n < 0 { format!("-{o}") } else { o }
}

// ------------------------------------------------------------------ JSON text, identical to json.dumps
#[derive(Clone, Copy)]
pub struct Style {
    pub item: &'static str,
    pub key: &'static str,
    pub sort: bool,
    pub ascii: bool,
    pub indent: usize,
}
pub const PLAIN: Style = Style { item: ", ", key: ": ", sort: false, ascii: true, indent: 0 };

pub fn dumps(v: &Value) -> String {
    dumps_with(v, PLAIN)
}
/// json.dumps(v, sort_keys=True)
pub fn dumps_sorted(v: &Value) -> String {
    dumps_with(v, Style { sort: true, ..PLAIN })
}
/// json.dumps(v, separators=(",", ":"))
pub fn dumps_compact(v: &Value) -> String {
    dumps_with(v, Style { item: ",", key: ":", ..PLAIN })
}
/// json.dumps(v, sort_keys=True, separators=(",", ":"))
pub fn dumps_canon(v: &Value) -> String {
    dumps_with(v, Style { item: ",", key: ":", sort: true, ..PLAIN })
}
/// json.dumps(v, indent=n)
pub fn dumps_indent(v: &Value, n: usize) -> String {
    dumps_with(v, Style { item: ",", indent: n, ..PLAIN })
}
pub fn dumps_with(v: &Value, st: Style) -> String {
    let mut o = String::with_capacity(256);
    write_json(v, &mut o, st, 0);
    o
}
fn newline(o: &mut String, st: Style, depth: usize) {
    if st.indent > 0 {
        o.push('\n');
        o.extend(std::iter::repeat_n(' ', st.indent * depth));
    }
}
fn write_json(v: &Value, o: &mut String, st: Style, depth: usize) {
    match v {
        Value::Null => o.push_str("null"),
        Value::Bool(b) => o.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => o.push_str(&num(n)),
        Value::String(s) => write_str(s, o, st.ascii),
        Value::Array(a) if a.is_empty() => o.push_str("[]"),
        Value::Array(a) => {
            o.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    o.push_str(st.item);
                }
                newline(o, st, depth + 1);
                write_json(x, o, st, depth + 1);
            }
            newline(o, st, depth);
            o.push(']');
        }
        Value::Object(m) if m.is_empty() => o.push_str("{}"),
        Value::Object(m) => {
            o.push('{');
            let mut put = |i: usize, k: &String, x: &Value| {
                if i > 0 {
                    o.push_str(st.item);
                }
                newline(o, st, depth + 1);
                write_str(k, o, st.ascii);
                o.push_str(st.key);
                write_json(x, o, st, depth + 1);
            };
            if st.sort {
                let mut e: Vec<_> = m.iter().collect();
                e.sort_by(|a, b| a.0.cmp(b.0));
                e.into_iter().enumerate().for_each(|(i, (k, x))| put(i, k, x));
            } else {
                m.iter().enumerate().for_each(|(i, (k, x))| put(i, k, x));
            }
            newline(o, st, depth);
            o.push('}');
        }
    }
}
fn write_str(s: &str, o: &mut String, ascii: bool) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let u = |n: u16, o: &mut String| {
        o.push_str("\\u");
        for sh in [12, 8, 4, 0] {
            o.push(HEX[(n >> sh) as usize & 15] as char);
        }
    };
    o.push('"');
    let b = s.as_bytes();
    let mut from = 0;
    for (i, c) in s.char_indices() {
        if (' '..='~').contains(&c) && c != '"' && c != '\\' {
            continue;
        }
        if !ascii && c as u32 >= 0x7f {
            continue;
        }
        o.push_str(&s[from..i]);
        from = i + c.len_utf8();
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '\u{8}' => o.push_str("\\b"),
            '\u{c}' => o.push_str("\\f"),
            c => {
                let mut buf = [0u16; 2];
                for n in c.encode_utf16(&mut buf) {
                    u(*n, o);
                }
            }
        }
    }
    if from < b.len() {
        o.push_str(&s[from..]);
    }
    o.push('"');
}
/// json.loads
pub fn loads(s: &str) -> R {
    Ok(serde_json::from_str(s)?)
}
pub fn loads_or(s: &str, default: Value) -> Value {
    serde_json::from_str(s).unwrap_or(default)
}

// ------------------------------------------------------------------ strings
/// s[:n], counted in characters
pub fn cut(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}
/// s[-n:], counted in characters
pub fn tail(s: &str, n: usize) -> &str {
    let len = s.chars().count();
    if len <= n { s } else { &s[s.char_indices().nth(len - n).map_or(s.len(), |(i, _)| i)..] }
}
/// html.escape(s)
pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#x27;"),
            c => o.push(c),
        }
    }
    o
}
/// s.capitalize()
pub fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or(String::new(), |f| f.to_uppercase().collect::<String>() + &c.as_str().to_lowercase())
}
pub fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
}
/// urllib.parse.unquote with errors="replace"
pub fn unquote(s: &str) -> String {
    let b = s.as_bytes();
    let (mut o, mut i) = (Vec::with_capacity(b.len()), 0);
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                o.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        o.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&o).into_owned()
}
/// urllib.parse.quote(s, safe=safe)
pub fn quote(s: &str, safe: &str) -> String {
    let mut o = String::new();
    for c in s.bytes() {
        if c.is_ascii_alphanumeric() || b"_.-~".contains(&c) || safe.as_bytes().contains(&c) {
            o.push(c as char);
        } else {
            o.push_str(&format!("%{c:02X}"));
        }
    }
    o
}
/// urllib.parse.urlencode
pub fn urlencode(pairs: &[(&str, &str)]) -> String {
    let q = |s: &str| quote(s, " ").replace(' ', "+");
    pairs.iter().map(|(k, v)| format!("{}={}", q(k), q(v))).collect::<Vec<_>>().join("&")
}
/// urllib.parse.parse_qsl: blank values are dropped
pub fn parse_qsl(q: &str) -> Vec<(String, String)> {
    let f = |s: &str| unquote(&s.replace('+', " "));
    q.split('&').filter_map(|p| p.split_once('=')).filter(|(_, v)| !v.is_empty()).map(|(k, v)| (f(k), f(v))).collect()
}
/// The path part of a request target, as urlparse(target).path gives it
pub fn url_path(t: &str) -> &str {
    let t = t.split_once("://").map_or(t, |(sch, rest)| if sch.contains(['/', '?', '#']) { t } else { rest.find('/').map_or("", |i| &rest[i..]) });
    let t = t.split(['#', '?']).next().unwrap_or("");
    let last = t.rfind('/').map_or(0, |i| i + 1);
    t[last..].find(';').map_or(t, |i| &t[..last + i])
}
pub fn url_query(t: &str) -> &str {
    t.split('#').next().unwrap_or("").split_once('?').map_or("", |(_, q)| q)
}

// ------------------------------------------------------------------ bytes, hashes, random
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|c| format!("{c:02x}")).collect()
}
pub fn unhex(s: &str) -> R<Vec<u8>> {
    let s: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    if s.len() % 2 != 0 || !s.iter().all(u8::is_ascii_hexdigit) {
        bail!("non-hexadecimal number found in fromhex() arg");
    }
    Ok(s.chunks(2).map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap()).collect())
}
pub fn sha256(b: impl AsRef<[u8]>) -> String {
    use sha2::Digest;
    hex(&sha2::Sha256::digest(b.as_ref()))
}
pub fn b64(b: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}
/// base64.b64decode: characters outside the alphabet are skipped, wrong padding is an error
pub fn unb64(s: &str) -> R<Vec<u8>> {
    let (mut out, mut quad, mut pads, mut left) = (vec![], 0, 0, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                pads += (quad >= 2) as i32;
                if quad >= 2 && quad + pads >= 4 {
                    return Ok(out); // nothing after the padding counts
                }
                continue;
            }
            _ => continue,
        } as u32;
        (pads, left) = (0, left << 6 | v);
        if quad > 0 {
            out.push((left >> (6 - 2 * quad)) as u8);
        }
        quad = (quad + 1) % 4;
    }
    if quad == 0 { Ok(out) } else { Err(Ex::new(Kind::Value, "Error", "Incorrect padding")) }
}
pub fn b64url(b: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}
/// secrets.token_bytes(n), from the operating system
pub fn token_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("the operating system gave no random bytes");
    b
}
pub fn token_hex(n: usize) -> String {
    hex(&token_bytes(n))
}
pub fn token_urlsafe(n: usize) -> String {
    b64url(token_bytes(n))
}
/// A uniform random integer in a..=b (random.randint)
pub fn randint(a: i64, b: i64) -> i64 {
    let span = (b - a) as u64 + 1;
    let limit = u64::MAX - u64::MAX % span;
    loop {
        let n = u64::from_le_bytes(token_bytes(8).try_into().unwrap());
        if n < limit {
            return a + (n % span) as i64;
        }
    }
}
/// random.random()
pub fn rnd() -> f64 {
    (u64::from_le_bytes(token_bytes(8).try_into().unwrap()) >> 11) as f64 / (1u64 << 53) as f64
}
pub fn choice<T>(v: &[T]) -> &T {
    &v[randint(0, v.len() as i64 - 1) as usize]
}
/// hmac.compare_digest: the time taken does not depend on where the values differ
pub fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| std::hint::black_box(d | (x ^ y))) == 0
}

// ------------------------------------------------------------------ time
pub fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
}
pub fn sleep(s: f64) {
    std::thread::sleep(std::time::Duration::from_secs_f64(s.max(0.0)));
}
fn utc(t: f64) -> DateTime<Utc> {
    DateTime::from_timestamp(t.floor() as i64, 0).unwrap_or_default()
}
fn local(t: f64) -> DateTime<Local> {
    utc(t).with_timezone(&Local)
}
/// The local hour, 0 to 23
pub fn hour(t: f64) -> u32 {
    local(t).hour()
}
/// time.mktime of a local date and time. An hour that the clocks skip counts as the next one.
fn local_time(at: NaiveDateTime) -> f64 {
    let real = |h| Local.from_local_datetime(&at.checked_add_signed(TimeDelta::hours(h))?).earliest();
    (0..3).find_map(real).map_or(0.0, |t| t.timestamp() as f64)
}
/// The start of a local day
pub fn day_start(d: NaiveDate) -> f64 {
    local_time(d.and_time(NaiveTime::MIN))
}
/// The start of the local day t is in
pub fn midnight(t: f64) -> f64 {
    day_start(local(t).date_naive())
}
/// time.strftime(f, time.localtime(t))
pub fn strftime(f: &str, t: f64) -> String {
    local(t).format(f).to_string()
}
/// time.strftime(f, time.gmtime(t))
pub fn strftime_utc(f: &str, t: f64) -> String {
    utc(t).format(f).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The clock functions agree with the C library, also on the days the clocks change.
    #[test]
    #[cfg(unix)]
    fn clock_like_the_system() {
        for i in 0..20000 {
            let t = (i * 86413 + 1000) as f64;
            let mut tm: libc::tm = unsafe { std::mem::zeroed() };
            unsafe { libc::localtime_r(&(t as libc::time_t), &mut tm) };
            let (y, mo, d) = (tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday);
            let text = format!("{y:04}-{mo:02}-{d:02} {:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec);
            assert_eq!((strftime("%Y-%m-%d %H:%M:%S", t), hour(t)), (text, tm.tm_hour as u32));
            (tm.tm_hour, tm.tm_min, tm.tm_sec, tm.tm_isdst) = (0, 0, 0, -1);
            assert_eq!(midnight(t), unsafe { libc::mktime(&mut tm) } as f64, "{y}-{mo}-{d}");
        }
    }
    #[test]
    fn floats_like_python() {
        for (f, s) in [(1.0, "1.0"), (1e16, "1e+16"), (1e15, "1000000000000000.0"), (0.0001, "0.0001"), (0.00001, "1e-05"), (1798318365.147, "1798318365.147"), (-2.5, "-2.5"), (1.5e300, "1.5e+300"), (123456.789, "123456.789")] {
            assert_eq!(float_repr(f), s);
        }
        assert_eq!((round(2.675, 2), round(0.25, 1), round0(2.5), round0(3.5)), (2.67, 0.2, 2, 4));
    }
    #[test]
    fn json_like_python() {
        let v = json!({"b": [1, 2.0, null, true], "a": "é\u{7f}\"\n😀", "e": {}, "l": []});
        assert_eq!(dumps(&v), r#"{"b": [1, 2.0, null, true], "a": "\u00e9\u007f\"\n\ud83d\ude00", "e": {}, "l": []}"#);
        assert_eq!(dumps_canon(&v), r#"{"a":"\u00e9\u007f\"\n\ud83d\ude00","b":[1,2.0,null,true],"e":{},"l":[]}"#);
        assert_eq!(dumps_indent(&json!({"a": [1], "b": {}}), 1), "{\n \"a\": [\n  1\n ],\n \"b\": {}\n}");
    }
    #[test]
    fn urls_like_python() {
        assert_eq!((url_path("/a/b;c?x=1#f"), url_path("http://h:1/p?q"), url_query("/a?x=1&y=#z")), ("/a/b", "/p", "x=1&y="));
        assert_eq!(parse_qsl("a=1+2&b=&c=%C3%A9&d"), vec![("a".into(), "1 2".into()), ("c".into(), "é".into())]);
        assert_eq!((unquote("%41%"), unquote("100%"), quote("a b/é", "/")), ("A%".into(), "100%".into(), "a%20b/%C3%A9".to_string()));
    }
    #[test]
    fn slices_and_base64() {
        assert_eq!((cut("héllo", 2), tail("héllo", 3), cut("a", 9)), ("hé", "llo", "a"));
        assert_eq!(unb64("aGk=").unwrap(), b"hi");
        assert_eq!(unb64("aG k=\n").unwrap(), b"hi");
        assert!(unb64("aGk").is_err() && unb64("a").is_err());
        assert_eq!((int_str(" 1_000 ").unwrap(), int_str("x").unwrap_err().msg.as_str()), (1000, "invalid literal for int() with base 10: 'x'"));
    }
}
