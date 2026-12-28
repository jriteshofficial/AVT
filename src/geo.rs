//! avt_geo.py: where an IP address is. Online lookups are off by default, HTTPS only, and need both a permission and a chosen
//! provider. The offline database (DB-IP City Lite) never sends an address anywhere.
use crate::fetch::{self, Ask};
use crate::http::{Routed, ok};
use crate::py::*;
use crate::{auth, bail, db, ipaddr, plus, q1, vault, x};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::SystemTime;

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/geo.json")).unwrap());
const MAX_BYTES: u64 = 65536;
static STATE: LazyLock<Mutex<Value>> = LazyLock::new(|| Mutex::new(json!({"last_ok": 0.0, "last_error": "", "last_error_at": 0.0, "lookups": 0})));

/// Label, lookup address, own-address address, key rule and what the provider returns
fn prov(p: &str) -> &'static Value {
    T.g("PROVIDERS").g(p)
}
fn saved() -> Value {
    q1!("SELECT v FROM settings WHERE k='geo'").ok().flatten().map_or(json!({}), |r| loads_or(r.s("v"), json!({})))
}
fn provider() -> String {
    let p = saved().s("provider").to_string();
    if T.g("PROVIDERS").has(&p) { p } else { "off".into() }
}
fn key() -> String {
    vault::unseal("geo.key", saved().s("key")).unwrap_or_default()
}
pub fn allowed() -> bool {
    plus::perm("geo") && provider() != "off"
}
pub fn public() -> R {
    let (p, perm, s) = (provider(), plus::perm("geo"), STATE.lock().unwrap().clone());
    let v = prov(&p);
    let or_none = |k: &str| if s.t(k) { s.g(k).clone() } else { Value::Null };
    let list: Vec<Value> = T.g("PROVIDERS").as_object().unwrap().iter().map(|(k, v)| json!({"id": k, "label": v[0], "key": v[3], "gives": v[4]})).collect();
    Ok(json!({"provider": p, "label": v[0], "permission": perm, "active": perm && p != "off", "key_set": saved().t("key"), "key": v[3], "gives": v[4], "note": T.g("NOTE"), "providers": list,
        "last_ok": or_none("last_ok"), "last_error": s.g("last_error"), "last_error_at": or_none("last_error_at"), "lookups": s.g("lookups")}))
}
fn save(d: &Value) -> R {
    let mut s = saved();
    let old = s.str_or("provider", "off");
    let p = d.str_or("provider", &old);
    if !T.g("PROVIDERS").has(&p) {
        bail!("Choose one of the listed providers.");
    }
    s.put("provider", p.as_str());
    if d.t("key") {
        s.put("key", vault::seal("geo.key", cut(pystr(d.g("key")).trim(), 200))?);
    }
    if d.t("forget_key") || p != old && !d.t("key") {
        s.put("key", ""); // a key belongs to one provider; switching drops it
    }
    if prov(&p)[3] == "required" && !s.t("key") {
        bail!("{} needs an API key.", prov(&p)[0].as_str().unwrap());
    }
    x!("INSERT OR REPLACE INTO settings(k,v) VALUES('geo',?)", dumps(&s))?;
    plus::forget_intel(); // results from another provider are not mixed in
    let _ = auth::audit("settings.geolocation", &p, "ok", json!({"provider": p, "key_set": s.t("key")}));
    public()
}
fn address(p: &str, ip: &str) -> R<String> {
    let u = match db::env(&format!("AVT_GEO_URL_{}", p.to_uppercase())).filter(|b| !b.is_empty()) {
        Some(b) => format!("{}/{ip}", b.trim_end_matches('/')), // test stand-in only; set by the operator, never from the browser
        None if ip.is_empty() => prov(p)[2].as_str().unwrap_or("").into(),
        None => prov(p)[1].as_str().unwrap_or("").replace("{ip}", ip),
    };
    let k = key();
    let q = match p {
        "ipapi_pro" => vec![("fields", T.s("FIELDS")), ("key", &*k)],
        "ipapi_co" if !k.is_empty() => vec![("key", &*k)],
        "ipinfo" if !k.is_empty() => vec![("token", &*k)],
        _ => vec![],
    };
    Ok(if q.is_empty() { u } else { format!("{u}?{}", urlencode(&q)) })
}
fn text(v: &Value, n: usize) -> Value {
    if v.is_null() || v == "" { Value::Null } else { cut(&pystr(v), n).into() }
}
fn num(v: &Value, max: f64) -> Value {
    float(v).ok().filter(|f| f.abs() <= max).map_or(Value::Null, |f| json!(f))
}
/// Remove what is absent, and coordinates that are not a pair; then say where the answer came from.
fn finish(mut g: Value, provider: &str, label: &Value) -> Value {
    if g.g("lat").is_null() || g.g("lon").is_null() {
        g.put("lat", Value::Null);
    }
    let no_place = g.g("lat").is_null();
    g.as_object_mut().unwrap().retain(|k, v| !v.is_null() && !(no_place && k == "lon"));
    g.merge(&json!({"provider": provider, "provider_label": label, "approx": true, "at": now(), "status": "success"}));
    g
}
/// Map each provider's answer to one shape. A field the provider did not return stays absent (never guessed).
fn normalise(p: &str, r: &Value) -> R {
    if !r.is_object() {
        bail!("the provider returned something that is not a JSON object");
    }
    let t = |k: &str| text(r.g(k), 120);
    let refuse = |v: &Value, none: &str| Err(Ex::value(text(v, 120).as_str().unwrap_or(none)));
    let g = match p {
        "ipapi_pro" => {
            if r.s("status") != "success" {
                return refuse(r.g("message"), "the provider could not locate this address");
            }
            let mut g = json!({"ip": text(r.g("query"), 64), "country": t("country"), "regionName": t("regionName"), "city": t("city"), "lat": num(r.g("lat"), 90.0), "lon": num(r.g("lon"), 180.0), "isp": t("isp"), "org": t("org"), "as": t("as")});
            for f in ["proxy", "hosting", "mobile"] {
                if r.g(f).is_boolean() {
                    g.put(f, r.g(f).clone());
                }
            }
            g
        }
        "ipapi_co" => {
            if r.t("error") {
                return refuse(r.g("reason"), "the provider could not locate this address");
            }
            json!({"ip": text(r.g("ip"), 64), "country": t("country_name"), "regionName": t("region"), "city": t("city"), "lat": num(r.g("latitude"), 90.0), "lon": num(r.g("longitude"), 180.0), "org": t("org"), "as": t("asn")})
        }
        "ipinfo" => {
            if r.t("bogon") {
                bail!("the provider reports this as a reserved (bogon) address");
            }
            if r.g("error").is_object() {
                return refuse(r.g("error").g("message"), "the provider refused the request");
            }
            let (lat, lon) = r.s("loc").split_once(',').map_or((Value::Null, Value::Null), |(a, b)| (num(&json!(a), 90.0), num(&json!(b), 180.0)));
            let org = t("org");
            let asn = org.as_str().filter(|o| o.starts_with("AS")).and_then(|o| o.split(' ').next());
            let mut g = json!({"ip": text(r.g("ip"), 64), "country": t("country"), "regionName": t("region"), "city": t("city"), "lat": lat, "lon": lon, "org": org, "as": asn});
            for (src, dst) in [("vpn", "proxy"), ("proxy", "proxy"), ("tor", "proxy"), ("hosting", "hosting")] {
                if let Some(b) = r.g("privacy").g(src).as_bool() {
                    g.put(dst, g.t(dst) || b);
                }
            }
            g
        }
        _ => bail!("unknown provider"),
    };
    Ok(finish(g, p, &prov(p)[0]))
}
fn internal(a: IpAddr) -> bool {
    ipaddr::is_private(a) || a.is_loopback() || ipaddr::is_link_local(a) || a.is_multicast() || ipaddr::is_reserved(a)
}
/// Locate a public address, or with None this computer's own. An error when lookups are off or fail.
pub fn lookup(ip: Option<&str>) -> R {
    if !allowed() {
        return Err(Ex::perm("IP location lookups are off. Turn them on in Settings."));
    }
    ask(ip)
}
fn ask(ip: Option<&str>) -> R {
    let p = provider();
    if p == "off" {
        return Err(Ex::perm("No geolocation provider is chosen."));
    }
    let ip = match ip {
        Some(s) => {
            let a = ipaddr::ip(s.trim())?;
            if internal(a) {
                bail!("internal and reserved addresses are never sent out");
            }
            a.to_string()
        }
        None => String::new(),
    };
    if prov(&p)[3] == "required" && key().is_empty() {
        return Err(Ex::perm(format!("{} needs an API key.", prov(&p)[0].as_str().unwrap())));
    }
    let url = address(&p, &ip)?;
    let mut a = Ask::get(&url, 4.0).head("Accept", "application/json").head("User-Agent", "AVT");
    a.max = MAX_BYTES + 1;
    let r = fetch::open(a).and_then(|r| {
        if r.body.len() as u64 > MAX_BYTES {
            bail!("the provider's answer was too large");
        }
        normalise(&p, &loads(&r.text())?)
    });
    let mut st = STATE.lock().unwrap();
    r.inspect(|_| {
        let n = st.i("lookups") + 1;
        st.merge(&json!({"last_ok": now(), "lookups": n, "last_error": ""}));
    }).map_err(|e| {
        let e = match &e.http {
            Some(h) => Ex::runtime(match h.0 {
                401 => "the provider refused the key".into(),
                403 => "the provider refused the request (check the key or plan)".into(),
                429 => "the provider's rate limit was reached".into(),
                c => format!("the provider answered HTTP {c}"),
            }),
            None if e.is_value() => e,
            None => Ex::runtime("the provider could not be reached"),
        };
        st.merge(&json!({"last_error": cut(&e.msg, 200), "last_error_at": now()}));
        e
    })
}
/// Settings button: one real lookup of this computer's public address with the chosen provider.
fn test() -> R {
    let (p, t0) = (provider(), now());
    if p == "off" {
        return Ok(json!({"ok": false, "note": "Choose a provider first."}));
    }
    Ok(match ask(None) {
        Ok(g) => {
            let place: Vec<&str> = ["city", "regionName", "country"].iter().map(|k| g.s(k)).filter(|v| !v.is_empty()).collect();
            let mut f: Vec<&String> = g.as_object().unwrap().keys().filter(|k| !matches!(k.as_str(), "provider" | "provider_label" | "approx" | "at" | "status" | "ip")).collect();
            f.sort();
            json!({"ok": true, "provider": p, "ms": round0((now() - t0) * 1000.0), "note": format!("{} answered over HTTPS: {}.", g.s("provider_label"), if place.is_empty() { "no location returned".into() } else { place.join(", ") }), "fields": f})
        }
        Err(e) => json!({"ok": false, "provider": p, "note": cut(&e.msg, 300)}),
    })
}

// ------------------------------------------------------------------ offline location database (DB-IP IP to City Lite, CC BY 4.0)
static GEO_DIR: LazyLock<PathBuf> = LazyLock::new(|| db::env("AVT_GEO_DIR").filter(|d| !d.is_empty()).map_or_else(|| db::BASE.join("data").join("geo"), PathBuf::from));
static DL: LazyLock<Mutex<Value>> = LazyLock::new(|| Mutex::new(T.g("DL").clone()));
fn dl(v: Value) {
    DL.lock().unwrap().merge(&v);
}

/// Minimal reader for the MaxMind DB format (the format DB-IP Lite is published in). Read only, memory-mapped.
struct Mmdb {
    b: memmap2::Mmap,
    data: usize,
    tree: usize,
    nodes: usize,
    rs: usize,
    v6: bool,
    v4: usize,
}
fn big(b: &[u8]) -> usize {
    b.iter().fold(0, |n, x| n << 8 | *x as usize)
}
impl Mmdb {
    fn open(path: &std::path::Path) -> R<Mmdb> {
        const MARK: &[u8] = b"\xab\xcd\xefMaxMind.com";
        let f = std::fs::File::open(path)?;
        // SAFETY: the file is only ever replaced by a rename, never written in place, so the mapping stays valid
        let b = unsafe { memmap2::Mmap::map(&f)? };
        let i = (0..b.len().saturating_sub(MARK.len() - 1)).rev().find(|i| b[*i..].starts_with(MARK)).ok_or_else(|| Ex::value("not a MaxMind DB file"))?;
        let mut d = Mmdb { b, data: 0, tree: 0, nodes: 0, rs: 0, v6: false, v4: 0 };
        let meta = d.dec(i + MARK.len(), 0)?.0;
        (d.nodes, d.rs, d.v6) = (meta.i("node_count") as usize, meta.i("record_size") as usize, meta.i("ip_version") == 6);
        if !matches!(d.rs, 24 | 28 | 32) {
            bail!("unsupported record size");
        }
        d.tree = d.nodes * d.rs / 4;
        d.data = d.tree + 16;
        if d.v6 {
            for _ in 0..96 {
                if d.v4 >= d.nodes {
                    break;
                }
                d.v4 = d.rec(d.v4, 0)?;
            }
        }
        Ok(d)
    }
    fn at(&self, o: usize, n: usize) -> R<&[u8]> {
        self.b.get(o..o + n).ok_or_else(Ex::index)
    }
    fn rec(&self, node: usize, bit: usize) -> R<usize> {
        let o = node * self.rs / 4;
        Ok(match self.rs {
            24 => big(self.at(o + bit * 3, 3)?),
            28 => {
                let b = self.at(o, 7)?;
                if bit == 0 { (b[3] as usize & 0xF0) << 20 | big(&b[..3]) } else { (b[3] as usize & 0x0F) << 24 | big(&b[4..]) }
            }
            _ => big(self.at(o + bit * 4, 4)?),
        })
    }
    /// One value and where the next one starts
    fn dec(&self, mut o: usize, depth: usize) -> R<(Value, usize)> {
        if depth > 32 {
            bail!("database too deeply nested");
        }
        let ctrl = self.at(o, 1)?[0] as usize;
        o += 1;
        let mut t = ctrl >> 5;
        if t == 1 {
            // pointer into the data section
            let (n, v) = ((ctrl >> 3 & 3) + 1, ctrl & 7);
            let raw = big(self.at(o, n)?);
            let p = match n {
                1 => v << 8 | raw,
                2 => (v << 16 | raw) + 2048,
                3 => (v << 24 | raw) + 526336,
                _ => raw,
            };
            return Ok((self.dec(self.data + p, depth + 1)?.0, o + n));
        }
        if t == 0 {
            t = 7 + self.at(o, 1)?[0] as usize;
            o += 1;
        }
        let mut size = ctrl & 0x1F;
        if size >= 29 {
            let n = size - 28;
            size = [29, 285, 65821][n - 1] + big(self.at(o, n)?);
            o += n;
        }
        let mut raw = || -> R<&[u8]> {
            let b = self.at(o, size)?;
            o += size;
            Ok(b)
        };
        let v = match t {
            2 => String::from_utf8_lossy(raw()?).into_owned().into(),
            3 => json!(f64::from_be_bytes(raw()?.try_into().map_err(|_| Ex::index())?)),
            4 => drop_bytes(raw()?),
            5 | 6 | 9 | 10 => json!(big(raw()?)),
            8 => {
                let b = raw()?;
                json!(if b.len() == 4 { big(b) as u32 as i32 as i64 } else { big(b) as i64 })
            }
            7 => {
                let mut m = Map::new();
                for _ in 0..size {
                    let (k, n) = self.dec(o, depth + 1)?;
                    let (v, n) = self.dec(n, depth + 1)?;
                    m.insert(pystr(&k), v);
                    o = n;
                }
                m.into()
            }
            11 => {
                let mut l = vec![];
                for _ in 0..size {
                    let (v, n) = self.dec(o, depth + 1)?;
                    l.push(v);
                    o = n;
                }
                l.into()
            }
            14 => json!(size > 0),
            15 => json!(f32::from_be_bytes(raw()?.try_into().map_err(|_| Ex::index())?) as f64),
            _ => bail!("unsupported data type {t}"),
        };
        Ok((v, o))
    }
    fn get(&self, a: IpAddr) -> R {
        let (bits, mut node) = match a {
            IpAddr::V6(_) if !self.v6 => return Ok(Value::Null),
            IpAddr::V6(a) => (a.octets().to_vec(), 0),
            IpAddr::V4(a) => (a.octets().to_vec(), self.v4),
        };
        for i in 0..bits.len() * 8 {
            if node >= self.nodes {
                break;
            }
            node = self.rec(node, (bits[i >> 3] >> (7 - (i & 7)) & 1) as usize)?;
        }
        if node <= self.nodes { Ok(Value::Null) } else { Ok(self.dec(self.tree + (node - self.nodes), 0)?.0) }
    }
}
/// Raw bytes have no JSON form; the city database has none in the fields AVT reads.
fn drop_bytes(_: &[u8]) -> Value {
    Value::Null
}
type Dbs = HashMap<u8, (SystemTime, Arc<Mmdb>)>;
static DBS: LazyLock<Mutex<Dbs>> = LazyLock::new(Default::default);
fn mmdb_path(v: u8) -> PathBuf {
    GEO_DIR.join(format!("dbip-city-ipv{v}.mmdb"))
}
fn database(v: u8) -> Option<Arc<Mmdb>> {
    let mut l = DBS.lock().unwrap();
    let f = mmdb_path(v);
    let Ok(at) = f.metadata().and_then(|m| m.modified()) else {
        l.remove(&v);
        return None;
    };
    if let Some((_, d)) = l.get(&v).filter(|d| d.0 == at) {
        return Some(d.clone());
    }
    let d = Arc::new(Mmdb::open(&f).ok()?);
    l.insert(v, (at, d.clone()));
    Some(d)
}
/// City-level location from the local database, or None. Internal and reserved addresses are never looked up.
pub fn offline(ip: &str) -> Option<Value> {
    static COUNTRIES: LazyLock<Value> = LazyLock::new(|| std::fs::read_to_string(db::BASE.join("web/assets/countries.json")).map_or(json!({}), |t| loads_or(&t, json!({}))));
    let a = ipaddr::ip(ip.trim()).ok().filter(|a| !internal(*a))?;
    let r = database(if a.is_ipv6() { 6 } else { 4 })?.get(a).ok().filter(|r| r.is_object())?;
    let cc = or_s(r.g("country_code"));
    let cc = cut(&cc, 2);
    let code = if cc.is_empty() { Value::Null } else { cc.into() };
    let g = json!({"ip": a.to_string(), "city": text(r.g("city"), 120), "regionName": text(r.g("state1"), 120), "country_code": code, "country": if COUNTRIES.t(cc) { COUNTRIES.g(cc) } else { &code }, "lat": num(r.g("latitude"), 90.0), "lon": num(r.g("longitude"), 180.0)});
    let mut g = finish(g, "dbip_offline", &json!("DB-IP Lite (offline)"));
    g.put("attribution", T.g("ATTRIB").clone());
    Some(g)
}
pub fn offline_status() -> R {
    let mut files = json!({});
    for v in [4, 6] {
        if let Ok(m) = mmdb_path(v).metadata() {
            let at = m.modified()?.duration_since(SystemTime::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64());
            files.put(&format!("ipv{v}"), json!({"bytes": m.len(), "updated": at}));
        }
    }
    let meta = std::fs::read_to_string(GEO_DIR.join("source.json")).map_or(json!({}), |t| loads_or(&t, json!({})));
    Ok(json!({"installed": truthy(&files), "files": files, "version": meta.str_or("version", ""), "verified": meta.str_or("integrity", ""), "download": *DL.lock().unwrap(), "attribution": T.g("ATTRIB"),
        "note": "Offline lookups never send an address anywhere. Accuracy is city level at best and points to a network, not a person."}))
}
fn audit(action: &str, result: &str, meta: Value) {
    let _ = auth::audit(action, "DB-IP Lite", result, meta);
}
fn copy(from: &mut impl Read, to: &mut impl Write, mut each: impl FnMut(&[u8]) -> R<()>) -> R<()> {
    let mut b = vec![0; 1 << 20];
    loop {
        let n = from.read(&mut b)?;
        if n == 0 {
            return Ok(());
        }
        each(&b[..n])?;
        to.write_all(&b[..n])?;
    }
}
fn download(tmp: &std::path::Path) -> R<String> {
    use sha2::Digest;
    std::fs::create_dir_all(&*GEO_DIR)?;
    let custom = db::env("AVT_GEO_REGISTRY").filter(|r| !r.is_empty()); // test stand-in only (operator-set)
    let reg = custom.clone().unwrap_or(T.s("REGISTRY").into());
    let head = || vec![("User-Agent".to_string(), "AVT".to_string()), ("Accept".into(), "application/json, application/octet-stream".into())];
    let u = format!("{reg}/{}/latest", T.s("PKG").replace('/', "%2f"));
    let meta = fetch::open(Ask { headers: head(), max: 1_000_000, ..Ask::get(&u, 30.0) })?.json()?;
    let dist = meta.g("dist");
    let (url, integ) = (dist.s("tarball"), dist.s("integrity"));
    if !(url.starts_with("https://") || custom.is_some()) || !integ.starts_with("sha512-") {
        return Err(Ex::runtime("the registry did not return a download address with a SHA-512 checksum"));
    }
    let version = cut(&meta.str_or("version", ""), 40).to_string();
    let guess = if dist.t("unpackedSize") { int(dist.g("unpackedSize"))? / 2 } else { 0 };
    dl(json!({"state": "downloading", "version": version, "got": 0, "total": guess}));
    let (size, mut body) = fetch::stream(Ask { headers: head(), ..Ask::get(url, 30.0) })?;
    dl(json!({"total": size.unwrap_or(guess)}));
    let (mut h, mut n) = (sha2::Sha512::new(), 0);
    copy(&mut body, &mut std::fs::File::create(tmp)?, |c| {
        n += c.len();
        if n > 400_000_000 {
            return Err(Ex::runtime("the download is larger than expected"));
        }
        h.update(c);
        dl(json!({"got": n}));
        Ok(())
    })?;
    if format!("sha512-{}", b64(h.finalize())) != integ {
        return Err(Ex::runtime("the checksum did not match, so the file was discarded"));
    }
    dl(json!({"state": "installing"}));
    let mut found = false;
    for e in tar::Archive::new(flate2::read::GzDecoder::new(std::fs::File::open(tmp)?)).entries()? {
        let mut e = e?;
        let (v, dst) = match e.path()?.to_str() {
            Some("package/dbip-city-ipv4.mmdb") => (4, mmdb_path(4)),
            Some("package/dbip-city-ipv6.mmdb") => (6, mmdb_path(6)),
            Some("package/DBIP-LICENSE") => (0, GEO_DIR.join("DBIP-LICENSE.txt")),
            _ => continue,
        };
        if !e.header().entry_type().is_file() || e.size() > 300_000_000 {
            return Err(Ex::runtime("unexpected file in the package"));
        }
        let part = dst.with_extension("part");
        copy(&mut e, &mut std::fs::File::create(&part)?, |_| Ok(()))?;
        if v > 0 {
            Mmdb::open(&part)?; // refuse a file that does not parse
        }
        let mut l = DBS.lock().unwrap();
        l.remove(&v);
        std::fs::rename(part, dst)?;
        found |= v == 4;
    }
    if !found {
        return Err(Ex::runtime("the package has no IPv4 database"));
    }
    std::fs::write(GEO_DIR.join("source.json"), dumps(&json!({"package": T.g("PKG"), "version": version, "integrity": integ, "at": now(), "attribution": T.g("ATTRIB")})))?;
    Ok(version)
}
fn offline_download() -> R {
    if matches!(DL.lock().unwrap().s("state"), "downloading" | "installing") {
        return offline_status();
    }
    dl(json!({"state": "starting", "error": "", "got": 0, "total": 0}));
    std::thread::spawn(|| {
        let tmp = GEO_DIR.join("download.tgz");
        match download(&tmp) {
            Ok(v) => {
                dl(json!({"state": "done", "error": "", "at": now()}));
                plus::forget_intel();
                audit("geo.offline_download", "ok", json!({"version": v}));
            }
            Err(e) => {
                let msg = if e.name == "RuntimeError" { e.msg } else { format!("the download failed ({})", e.name) };
                let msg = cut(&msg, 200);
                dl(json!({"state": "failed", "error": msg, "at": now()}));
                audit("geo.offline_download", "failed", json!({"error": msg}));
            }
        }
        let _ = std::fs::remove_file(tmp);
    });
    offline_status()
}
fn offline_remove() -> R {
    DBS.lock().unwrap().clear();
    for f in [mmdb_path(4), mmdb_path(6), GEO_DIR.join("source.json")] {
        let _ = std::fs::remove_file(f);
    }
    dl(json!({"state": "idle", "error": ""}));
    audit("geo.offline_remove", "ok", json!({}));
    offline_status()
}

pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x"]) || s.len() < 3 {
        return Ok(None);
    }
    ok(match (m, s[2]) {
        ("GET", "geodb") => offline_status()?,
        (_, "geodb") => match d.str_or("action", "").as_str() {
            "download" => offline_download()?,
            "remove" => offline_remove()?,
            "lookup" => {
                let g = offline(&d.str_or("ip", ""));
                json!({"found": g.is_some(), "geo": g})
            }
            _ => bail!("unknown action"),
        },
        ("GET", "geo") => public()?,
        ("POST", "geo") => save(d)?,
        ("POST", "geotest") => test()?,
        _ => return Ok(None),
    })
}
