//! Reading an e-mail as Python's `email` package (policy "default") does: headers, encoded words, MIME parts, attachments.
use crate::py::*;
use crate::rx;

pub struct Part {
    pub headers: Vec<(String, String)>, // unfolded, in order
    pub body: Vec<u8>,
    pub parts: Option<Vec<Part>>, // Some for a multipart or an embedded message
    kind: String,
}
/// Lines with their line ends
fn lines(b: &[u8]) -> Vec<&[u8]> {
    let (mut out, mut from, mut i) = (vec![], 0, 0);
    while i < b.len() {
        let end = match b[i] {
            b'\r' if b.get(i + 1) == Some(&b'\n') => i + 2,
            b'\r' | b'\n' => i + 1,
            _ => {
                i += 1;
                continue;
            }
        };
        out.push(&b[from..end]);
        (from, i) = (end, end);
    }
    if from < b.len() {
        out.push(&b[from..]);
    }
    out
}
fn bare(l: &[u8]) -> &[u8] {
    let n = l.iter().rposition(|c| !matches!(c, b'\r' | b'\n')).map_or(0, |i| i + 1);
    &l[..n]
}
pub fn parse(raw: &[u8]) -> Part {
    message(raw, "text/plain", 0)
}
fn message(raw: &[u8], default: &str, depth: usize) -> Part {
    let all = lines(raw);
    let (mut heads, mut at): (Vec<Vec<u8>>, usize) = (vec![], all.len());
    for (i, l) in all.iter().enumerate() {
        let text = bare(l);
        let field = text.iter().position(|c| *c == b':').is_some_and(|c| text[..c].iter().all(|c| (33..=126).contains(c)));
        if matches!(text.first(), Some(b' ' | b'\t')) {
            if let Some(h) = heads.last_mut() {
                h.extend(text);
            }
        } else if field {
            heads.push(text.to_vec());
        } else if !text.starts_with(b"From ") {
            at = if text.is_empty() { i + 1 } else { i }; // the empty line, or a body without one
            break;
        }
    }
    let headers: Vec<(String, String)> = heads.iter().filter_map(|h| {
        let h = String::from_utf8_lossy(h);
        let (k, v) = h.split_once(':')?;
        (!k.is_empty()).then(|| (k.to_string(), v.trim_start_matches([' ', '\t']).to_string()))
    }).collect();
    let body: Vec<u8> = all[at.min(all.len())..].concat();
    let mut p = Part { headers, body, parts: None, kind: String::new() };
    let kind = p.raw("Content-Type").split(';').next().unwrap_or("").trim().to_lowercase();
    p.kind = if p.raw("Content-Type").is_empty() { default.into() } else if kind.matches('/').count() == 1 { kind } else { "text/plain".into() };
    if depth > 40 {
        return p;
    }
    if p.kind.starts_with("multipart/") {
        let sub = if p.kind == "multipart/digest" { "message/rfc822" } else { "text/plain" };
        p.parts = p.param("Content-Type", "boundary").and_then(|b| split(&p.body, b.trim_end())).map(|l| l.iter().map(|b| message(b, sub, depth + 1)).collect());
    } else if p.kind.starts_with("message/") {
        p.parts = Some(vec![message(&p.body, "text/plain", depth + 1)]);
    }
    p
}
/// The parts between boundary lines; None when there is no boundary line at all
fn split(body: &[u8], boundary: &str) -> Option<Vec<Vec<u8>>> {
    let mark = format!("--{boundary}");
    let (mut out, mut cur): (Vec<Vec<u8>>, Option<Vec<u8>>) = (vec![], None);
    let close = |p: Vec<u8>, out: &mut Vec<Vec<u8>>| {
        // the line end before a boundary belongs to the boundary
        let n = p.len() - if p.ends_with(b"\r\n") { 2 } else { p.ends_with(b"\n") as usize + p.ends_with(b"\r") as usize };
        out.push(p[..n].to_vec());
    };
    for l in lines(body) {
        let rest = bare(l).strip_prefix(mark.as_bytes()).map(|r| r.trim_ascii_end());
        match rest {
            Some(b"") => {
                if let Some(p) = cur.replace(vec![]) {
                    close(p, &mut out);
                }
            }
            Some(b"--") if cur.is_some() => {
                close(cur.take()?, &mut out);
                return Some(out);
            }
            _ => {
                if let Some(p) = &mut cur {
                    p.extend(l);
                }
            }
        }
    }
    close(cur?, &mut out); // the closing boundary is missing
    Some(out)
}
impl Part {
    /// The first header of that name as written, or ""
    fn raw(&self, name: &str) -> &str {
        self.headers.iter().find(|h| h.0.eq_ignore_ascii_case(name)).map_or("", |h| &h.1)
    }
    pub fn all(&self, name: &str) -> Vec<String> {
        self.headers.iter().filter(|h| h.0.eq_ignore_ascii_case(name)).map(|h| decode_words(&h.1)).collect()
    }
    /// str(message[name])[:500]
    pub fn h(&self, name: &str) -> String {
        let v = self.raw(name);
        let v = match name {
            "From" | "To" | "Reply-To" => address_text(v),
            "Date" => date_text(v),
            _ => decode_words(v),
        };
        cut(&v, 500).into()
    }
    pub fn content_type(&self) -> &str {
        &self.kind
    }
    pub fn disposition(&self) -> String {
        self.raw("Content-Disposition").split(';').next().unwrap_or("").trim().to_lowercase()
    }
    pub fn filename(&self) -> String {
        self.param("Content-Disposition", "filename").or_else(|| self.param("Content-Type", "name")).map(|n| n.trim().to_string()).unwrap_or_default()
    }
    /// A parameter of a header, with RFC 2231 pieces joined and decoded
    pub fn param(&self, header: &str, name: &str) -> Option<String> {
        let all = params(self.raw(header));
        if let Some(p) = all.iter().find(|p| p.0 == name) {
            return Some(decode_words(&p.1));
        }
        let mut pieces: Vec<(usize, bool, &str)> = all.iter().filter_map(|(k, v)| {
            let k = k.strip_prefix(name)?.strip_prefix('*')?;
            let (k, coded) = k.strip_suffix('*').map_or((k, k.is_empty()), |k| (k, true));
            Some((if k.is_empty() { 0 } else { k.parse().ok()? }, coded, v.as_str()))
        }).collect();
        pieces.sort_by_key(|p| p.0);
        let (mut bytes, mut charset) = (vec![], String::from("utf-8"));
        for (i, (_, coded, v)) in pieces.iter().enumerate() {
            let mut v = *v;
            if i == 0 && *coded {
                let l: Vec<&str> = v.splitn(3, '\'').collect();
                if let [c, _, rest] = l[..] {
                    (charset, v) = (if c.is_empty() { charset } else { c.into() }, rest);
                }
            }
            bytes.extend(if *coded { percent(v.as_bytes()) } else { v.as_bytes().to_vec() });
        }
        (!pieces.is_empty()).then(|| decode(&bytes, &charset).unwrap_or_else(|| String::from_utf8_lossy(&bytes).into_owned()))
    }
    /// The body with its transfer encoding removed
    pub fn data(&self) -> Vec<u8> {
        match self.raw("Content-Transfer-Encoding").split(';').next().unwrap_or("").trim().to_lowercase().as_str() {
            "quoted-printable" => unquote_printable(&self.body, false),
            "base64" => base64_text(&String::from_utf8_lossy(&self.body)),
            _ => self.body.clone(),
        }
    }
    /// get_content() of a part that is text; None for other data
    pub fn text(&self) -> Option<String> {
        let lossy = || String::from_utf8_lossy(&self.data()).into_owned();
        match self.kind.split('/').next().unwrap_or("") {
            "text" => Some(decode(&self.data(), &self.param("Content-Type", "charset").unwrap_or("ascii".into())).unwrap_or_else(lossy)),
            "audio" | "image" | "video" | "application" => None,
            _ => Some(lossy()),
        }
    }
    /// This part and all parts inside it, in reading order
    pub fn walk(&self) -> Vec<&Part> {
        let mut out = vec![self];
        self.parts.iter().flatten().for_each(|p| out.extend(p.walk()));
        out
    }
}
/// The "; name=value" pairs of a header, names in lower case, quotes removed
fn params(v: &str) -> Vec<(String, String)> {
    let (mut out, mut cur, mut quoted, mut slash) = (vec![], String::new(), false, false);
    for c in v.chars().chain([';']) {
        if slash {
            slash = false;
        } else if quoted && c == '\\' {
            slash = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if c == ';' && !quoted {
            out.push(std::mem::take(&mut cur));
            continue;
        }
        cur.push(c);
    }
    if !cur.is_empty() {
        out.push(cur.trim_end_matches(';').into()); // a quote that never ended
    }
    let value = |v: &str| {
        let v = v.trim();
        match v.strip_prefix('"') {
            Some(q) => q.strip_suffix('"').unwrap_or(q).replace("\\\\", "\\").replace("\\\"", "\""),
            // without quotes it ends at a space or sign
            None => {
                let v = rx!(r"\A(\s|\([^)]*\))*").replace(v, "");
                v.split(|c: char| c.is_whitespace() || "()<>@,;:\\\"/[]?=".contains(c)).next().unwrap_or("").into()
            }
        }
    };
    out.iter().skip(1).filter_map(|p| p.split_once('=')).map(|(k, v)| (k.trim().to_lowercase(), value(v))).filter(|p| !p.1.is_empty()).collect()
}
fn percent(b: &[u8]) -> Vec<u8> {
    let (mut out, mut i) = (vec![], 0);
    while i < b.len() {
        let code = (b[i] == b'%').then(|| b.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok())).flatten();
        out.push(code.unwrap_or(b[i]));
        i += if code.is_some() { 3 } else { 1 };
    }
    out
}
fn unquote_printable(b: &[u8], header: bool) -> Vec<u8> {
    let mut out = vec![];
    for l in lines(b) {
        let text = bare(l);
        let end = &l[text.len()..];
        let text = if header { text } else { text.trim_ascii_end() };
        let (text, soft) = if !header && text.ends_with(b"=") { (&text[..text.len() - 1], true) } else { (text, false) };
        let mut i = 0;
        while i < text.len() {
            let code = (text[i] == b'=').then(|| text.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok())).flatten();
            out.push(match code {
                Some(c) => c,
                None if header && text[i] == b'_' => b' ',
                None => text[i],
            });
            i += if code.is_some() { 3 } else { 1 };
        }
        if !soft {
            out.extend(end);
        }
    }
    out
}
/// bytes.decode(charset, "replace"); None for a charset nobody knows
fn decode(b: &[u8], charset: &str) -> Option<String> {
    let c = charset.trim().to_lowercase().replace('_', "-");
    Some(match c.as_str() {
        "ascii" | "us-ascii" => b.iter().map(|c| if c.is_ascii() { *c as char } else { '\u{fffd}' }).collect(),
        "utf-8" | "utf8" => String::from_utf8_lossy(b).into_owned(),
        "iso-8859-1" | "iso8859-1" | "latin-1" | "latin1" => b.iter().map(|c| *c as char).collect(),
        c => encoding_rs::Encoding::for_label(c.as_bytes())?.decode_without_bom_handling(b).0.into_owned(),
    })
}
/// RFC 2047: =?utf-8?B?...?= ; white space between two encoded words is dropped
pub fn decode_words(s: &str) -> String {
    let (mut out, mut last) = (String::new(), 0);
    let mut before = false;
    for m in rx!(r"=\?([^?\s]+)\?([bBqQ])\?([^?]*)\?=").captures_iter(s) {
        let (all, gap) = (m.get(0).unwrap(), &s[last..m.get(0).unwrap().start()]);
        if !(before && gap.chars().all(char::is_whitespace)) {
            out += gap;
        }
        let bytes = if m[2].eq_ignore_ascii_case("b") { base64_text(&m[3]) } else { unquote_printable(m[3].as_bytes(), true) };
        out += &decode(&bytes, m[1].split('*').next().unwrap()).unwrap_or_else(|| String::from_utf8_lossy(&bytes).into_owned());
        (last, before) = (all.end(), true);
    }
    out + &s[last..]
}

// ------------------------------------------------------------------ addresses
#[derive(Clone, PartialEq)]
enum Tok {
    Word(String),
    Quote(String),
    Note(String),
    Sign(char),
}
/// A piece of an address header, and whether there was a space before it
type Piece = (bool, Tok);

fn tokens(s: &str) -> Vec<Piece> {
    let (c, mut out, mut i, mut gap) = (s.chars().collect::<Vec<_>>(), vec![], 0, false);
    while i < c.len() {
        let mut t = String::new();
        let tok = match c[i] {
            open @ ('"' | '(') => {
                let mut depth = 1;
                i += 1;
                while i < c.len() {
                    match c[i] {
                        '\\' if i + 1 < c.len() => i += 1,
                        '"' if open == '"' => depth = 0,
                        '(' if open == '(' => depth += 1,
                        ')' if open == '(' => depth -= 1,
                        _ => {}
                    }
                    if depth == 0 {
                        break;
                    }
                    t.push(c[i]);
                    i += 1;
                }
                i += 1;
                if open == '"' { Tok::Quote(t) } else { Tok::Note(t) }
            }
            w if w.is_whitespace() => {
                (gap, i) = (true, i + 1);
                continue;
            }
            g if "<>@,:;[]".contains(g) => {
                i += 1;
                Tok::Sign(g)
            }
            _ => {
                let rest: String = c[i..].iter().take(200).collect();
                t = match rx!(r"\A=\?[^?\s]+\?[bBqQ]\?[^?\s]*\?=").find(&rest) {
                    Some(m) => m.as_str().into(), // an encoded word may hold any sign
                    None => c[i..].iter().take_while(|c| !c.is_whitespace() && !"<>@,:;[]\"()".contains(**c)).collect(),
                };
                i += t.chars().count().max(1);
                Tok::Word(t)
            }
        };
        out.push((std::mem::take(&mut gap), tok));
    }
    out
}
fn quoted(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}
fn is(t: Option<&Piece>, c: char) -> bool {
    matches!(t, Some((_, Tok::Sign(s))) if *s == c)
}
/// The words an address starts with, and what follows them
fn phrase(t: &[Piece]) -> (Vec<String>, &[Piece]) {
    let words: Vec<String> = t.iter().map_while(|t| if let Tok::Word(w) | Tok::Quote(w) = &t.1 { Some(w.clone()) } else { None }).collect();
    let rest = &t[words.len()..];
    (words, rest)
}
/// The pieces as they were written
fn written(t: &[Piece], gaps: bool) -> String {
    let one = |(k, (gap, t)): (usize, &Piece)| {
        let s = match t {
            Tok::Word(w) => w.clone(),
            Tok::Quote(w) => quoted(w),
            Tok::Note(_) => String::new(),
            Tok::Sign(c) => c.to_string(),
        };
        if gaps && *gap && k > 0 { format!(" {s}") } else { s }
    };
    t.iter().enumerate().map(one).collect()
}
/// One mailbox of an address header in its standard form
fn mailbox(t: &[Piece]) -> String {
    const NONE: &str = "<>";
    let atom = |w: &str| !w.contains(|c: char| c.is_whitespace() || "()<>@,:;\"[]\\".contains(c));
    let (words, rest) = phrase(t);
    let name = words.iter().map(|w| decode_words(w)).collect::<Vec<_>>().join(" ");
    let spec = |words: &[String], rest: &[Piece]| match rest {
        [(_, Tok::Sign('@')), (_, Tok::Word(domain)), next @ ..] if !words.is_empty() && !is(next.first(), '@') => {
            let local = words.join(" ");
            format!("{}@{domain}", if atom(&local) { local } else { quoted(&local) })
        }
        [(_, Tok::Sign('@')), (_, Tok::Sign('[')), next @ ..] if !words.is_empty() => {
            let n = next.iter().take_while(|t| t.1 != Tok::Sign(']')).count();
            format!("{}@[{}]", words.join(" "), written(&next[..n], false))
        }
        [(_, Tok::Sign('@')), ..] => NONE.into(),
        _ => match words {
            [] => NONE.into(),
            [one] if atom(one) => one.clone(),
            _ => quoted(&words.join(" ")),
        },
    };
    if !is(rest.first(), '<') {
        return spec(&words, rest);
    }
    let inner = &rest[1..];
    if is(inner.first(), '<') {
        return name;
    }
    let (local, rest) = phrase(inner);
    let addr = spec(&local, rest);
    if name.is_empty() {
        addr
    } else if name.contains(|c| "()<>@,:;.\"[]\\".contains(c)) {
        format!("{} <{}>", quoted(&name), addr.trim_matches(['<', '>']))
    } else {
        format!("{name} <{}>", addr.trim_matches(['<', '>']))
    }
}
/// str() of an address header in the e-mail library: comments dropped, display names decoded and quoted where they need it
fn address_text(raw: &str) -> String {
    let t: Vec<Piece> = tokens(raw).into_iter().filter(|t| !matches!(t.1, Tok::Note(_))).collect();
    let (mut out, mut i) = (vec![], 0);
    let list = |t: &[Piece]| t.split(|t| t.1 == Tok::Sign(',')).filter(|m| !m.is_empty()).map(mailbox).collect::<Vec<_>>().join(", ");
    while i < t.len() {
        let (name, rest) = phrase(&t[i..]);
        if !name.is_empty() && is(rest.first(), ':') {
            let n = rest.iter().take_while(|t| t.1 != Tok::Sign(';')).count();
            let l = list(&rest[1..n]);
            out.push(format!("{}:{}{l};", name.join(" "), if l.is_empty() { "" } else { " " }));
            i += name.len() + n + 1;
        } else {
            let mut angle = false;
            let n = t[i..].iter().take_while(|t| {
                angle = (angle || t.1 == Tok::Sign('<')) && t.1 != Tok::Sign('>');
                angle || !matches!(t.1, Tok::Sign(',' | ';'))
            }).count();
            if n > 0 {
                out.push(mailbox(&t[i..i + n]));
            }
            i += n + 1;
        }
    }
    out.join(", ")
}
/// (display name, address) of each entry; None when one of them makes no sense
fn addresses(s: &str) -> Option<Vec<(String, String)>> {
    let t = tokens(s);
    let mut out = vec![];
    for item in t.split(|t| matches!(t.1, Tok::Sign(',' | ';'))) {
        let start = item.iter().position(|t| t.1 == Tok::Sign(':')).map_or(0, |i| i + 1); // the name of a group
        let item = &item[start..];
        let before = if item.iter().any(|t| t.1 == Tok::Sign('<')) { item.iter().take_while(|t| t.1 != Tok::Sign('<')).count() } else { item.len() };
        let note = item[..before].iter().filter_map(|t| if let Tok::Note(n) = &t.1 { Some(n.as_str()) } else { None }).collect::<Vec<_>>().join(" ");
        let item: Vec<Piece> = item.iter().filter(|t| !matches!(t.1, Tok::Note(_))).cloned().collect();
        let (words, rest) = phrase(&item);
        out.push(match rest {
            [] => (if words.is_empty() { String::new() } else { note }, words.into_iter().next().unwrap_or_default()),
            [(_, Tok::Sign('<')), inner @ ..] => {
                let n = inner.iter().take_while(|t| t.1 != Tok::Sign('>')).count();
                if inner.len() > n + 1 || is(inner.first(), '<') {
                    return None;
                }
                let name = words.join(" ");
                (if note.is_empty() { name } else { format!("{name} ({note})") }, written(&inner[..n], false))
            }
            [(_, Tok::Sign('@')), (_, Tok::Word(_))] => (note, written(&item, true)),
            _ => return None,
        });
    }
    if s.trim_end().ends_with(';') && out.len() > 1 {
        out.pop();
    }
    Some(out)
}
/// email.utils.parseaddr: exactly one mailbox, or two empty texts
pub fn parseaddr(s: &str) -> (String, String) {
    addresses(s).filter(|l| l.len() == 1).and_then(|mut l| l.pop()).unwrap_or_default()
}
/// The addresses of email.utils.getaddresses([s]); [""] when the header makes no sense
pub fn getaddresses(s: &str) -> Vec<String> {
    addresses(s).map_or_else(|| vec![String::new()], |l| l.into_iter().map(|a| a.1).collect())
}
/// email._encoded_words.decode_b: base64 with missing or odd parts; text that cannot be read stays as it is
fn base64_text(s: &str) -> Vec<u8> {
    let s = s.replace(['\r', '\n'], "");
    unb64(&format!("{s}{}", &"==="[..(4 - s.len() % 4) % 4])).or_else(|_| unb64(&s)).or_else(|_| unb64(&format!("{s}=="))).unwrap_or_else(|_| s.into_bytes())
}
/// A date header that can be read is written again in the standard form.
fn date_text(raw: &str) -> String {
    match chrono::DateTime::parse_from_rfc2822(raw.trim()) {
        Ok(d) => {
            let zone = if raw.contains("-0000") { "-0000".into() } else { d.format("%z").to_string() };
            format!("{} {zone}", d.format("%a, %d %b %Y %H:%M:%S"))
        }
        Err(_) => raw.into(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn addresses_like_python() {
        let mut bad = vec![];
        for l in include_str!("../testdata/addresses.txt").lines() {
            let v: Vec<Value> = serde_json::from_str(l).unwrap();
            let raw = v[0].as_str().unwrap();
            let h = address_text(raw);
            let got = json!([raw, h, parseaddr(&h), getaddresses(&h), parseaddr(raw), getaddresses(raw)]);
            if got != json!(v) {
                bad.push(format!("python {}\n  rust {got}", json!(v)));
            }
        }
        assert!(bad.is_empty(), "{}", bad.join("\n"));
    }
    #[test]
    fn base64_like_python() {
        for (a, b) in [("aGVsbG8", "hello"), ("aGVsbG", "hell"), ("aGVsb", "aGVsb"), ("aGVs\nbG8=\n", "hello"), ("aGV-sbG8=", "hello"), ("aGVsbG8=xx", "hello"), ("a", "a"), ("=aGVs", "hel"), ("aGVs=bG8=", "hello")] {
            assert_eq!(base64_text(a), b.as_bytes(), "{a}");
        }
    }
}
