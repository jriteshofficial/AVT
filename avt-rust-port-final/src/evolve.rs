//! avt_evolve.py: source-verified intelligence from CISA KEV, NIST NVD and MITRE ATT&CK. Records are validated, stored as
//! versions with provenance, matched to AVT's own assets, and turned into recommendations that a person must approve.
//! Feed text is data only: never executed and never given to an AI agent as instructions.
use crate::fetch::{self, Ask, Got};
use crate::http::{Routed, ok};
use crate::py::*;
use crate::{auth, bail, core, db, q, q1, qn, rx, x};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Read;
use std::sync::{Condvar, LazyLock, Mutex};
use std::time::Duration;

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/evolve.json")).unwrap());
static BUSY: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
static WAKE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

fn source(id: &str) -> &'static Value {
    T.g("SOURCES").g(id)
}
fn source_ids() -> impl Iterator<Item = &'static String> {
    T.g("SOURCES").as_object().unwrap().keys()
}
pub fn init() -> R<()> {
    db::script("CREATE TABLE IF NOT EXISTS kb_source(id TEXT PRIMARY KEY, enabled INTEGER DEFAULT 0, last_try REAL, last_ok REAL, last_error TEXT DEFAULT '',
     etag TEXT DEFAULT '', modified TEXT DEFAULT '', version TEXT DEFAULT '', watermark TEXT DEFAULT '', fails INTEGER DEFAULT 0, next_try REAL DEFAULT 0, records INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS kb_fetch(id INTEGER PRIMARY KEY, source TEXT, ts REAL, ok INTEGER, http INTEGER, url TEXT, bytes INTEGER, sha256 TEXT,
     added INTEGER DEFAULT 0, changed INTEGER DEFAULT 0, unchanged INTEGER DEFAULT 0, invalid INTEGER DEFAULT 0, ms INTEGER, note TEXT DEFAULT '', trigger TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS kb_record(id INTEGER PRIMARY KEY, kind TEXT, ext_id TEXT, source TEXT, version INTEGER, current INTEGER, title TEXT, data TEXT,
     content_hash TEXT, fetch_id INTEGER, first_seen REAL, last_seen REAL, published TEXT, state TEXT, confidence TEXT, basis TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS kb_record_ver ON kb_record(source, ext_id, version);
CREATE INDEX IF NOT EXISTS kb_record_cur ON kb_record(source, current);
CREATE TABLE IF NOT EXISTS kb_invalid(id INTEGER PRIMARY KEY, fetch_id INTEGER, source TEXT, ext_id TEXT, why TEXT);
CREATE TABLE IF NOT EXISTS kb_match(id INTEGER PRIMARY KEY, cve TEXT, asset_id INTEGER, how TEXT, confidence TEXT, state TEXT, created REAL,
     reviewed_by TEXT DEFAULT '', reviewed_at REAL, note TEXT DEFAULT '', UNIQUE(cve, asset_id));
CREATE TABLE IF NOT EXISTS kb_reco(id INTEGER PRIMARY KEY, cve TEXT, match_id INTEGER, title TEXT, text TEXT, basis TEXT, state TEXT, created REAL,
     due TEXT DEFAULT '', reviewed_by TEXT DEFAULT '', reviewed_at REAL, note TEXT DEFAULT '', UNIQUE(cve, match_id));
CREATE TABLE IF NOT EXISTS asset_software(id INTEGER PRIMARY KEY, asset_id INTEGER, vendor TEXT, product TEXT, version TEXT, added_by TEXT, ts REAL);")?;
    for id in source_ids() {
        x!("INSERT OR IGNORE INTO kb_source(id) VALUES(?)", id)?;
    }
    Ok(())
}

// ------------------------------------------------------------------ fetching
fn override_url(id: &str) -> Option<String> {
    db::env(&format!("AVT_EVOLVE_URL_{}", id.to_uppercase())) // only for local tests
}
fn url_of(id: &str, i: usize) -> String {
    override_url(id).unwrap_or_else(|| pystr(&source(id).g("urls")[i]))
}
/// GET with a size cap and conditional headers. The answer is 304 or a success; its body is unpacked.
fn get(url: &str, headers: &[(&str, &str)], cap: i64) -> R<Got> {
    let host = url.split("://").nth(1).unwrap_or(url).split(['/', '?']).next().unwrap_or("");
    let mut a = Ask::get(url, 60.0).head("User-Agent", T.s("UA")).head("Accept", "application/json").head("Accept-Encoding", "gzip");
    a.max = cap as u64 + 1;
    for (k, v) in headers {
        a = a.head(k, v);
    }
    let mut r = fetch::send(a).map_err(|e| Ex::runtime(format!("Could not reach {host}: {}", fetch::reason(&e, 9999))))?;
    if r.status == 304 {
        r.body.clear();
        return Ok(r);
    }
    if !(200..300).contains(&r.status) {
        let more = if matches!(r.status, 403 | 429 | 503) { " (rate limited; will retry later)" } else { "" };
        return Err(Ex::runtime(format!("HTTP {} from {host}{more}", r.status)));
    }
    if r.body.len() as i64 > cap {
        bail!("The source sent more than {} MB; stopped for safety.", cap >> 20);
    }
    if r.h("Content-Encoding") == "gzip" {
        let mut b = vec![];
        flate2::read::MultiGzDecoder::new(&r.body[..]).read_to_end(&mut b)?;
        r.body = b;
    }
    Ok(r)
}
/// How many records were added, changed, unchanged and invalid
#[derive(Default)]
struct Count([i64; 4]);
impl Count {
    fn result(&self, version: Option<&Value>, note: String) -> Value {
        let mut v = json!({"added": self.0[0], "changed": self.0[1], "unchanged": self.0[2], "invalid": self.0[3]});
        if let Some(n) = version {
            v.put("version", n.clone());
        }
        v.put("note", note);
        v
    }
    fn invalid(&mut self, fid: i64, source: &str, id: &str, why: &str) -> R<()> {
        self.0[3] += 1;
        x!("INSERT INTO kb_invalid(fetch_id,source,ext_id,why) VALUES(?,?,?,?)", fid, source, id, why).map(|_| ())
    }
}
struct Record<'a> {
    source: &'a str,
    kind: &'a str,
    id: &'a str,
    title: &'a str,
    data: &'a Value,
    published: &'a str,
    state: &'a str,
    confidence: &'a str,
    basis: &'a str,
}
/// Deduplicate by content hash; a changed record becomes a new version and the old version is kept.
fn upsert(c: &mut Count, fid: i64, r: Record) -> R<()> {
    let (h, t) = (sha256(dumps_canon(r.data)), now());
    let cur = q1!("SELECT id, version, content_hash FROM kb_record WHERE source=? AND ext_id=? AND current=1", r.source, r.id)?;
    if let Some(old) = cur.as_ref().filter(|o| o.s("content_hash") == h) {
        x!("UPDATE kb_record SET last_seen=? WHERE id=?", t, old.g("id"))?;
        c.0[2] += 1;
        return Ok(());
    }
    let _l = db::lock();
    if let Some(old) = &cur {
        x!("UPDATE kb_record SET current=0 WHERE id=?", old.g("id"))?;
    }
    x!("INSERT INTO kb_record(kind,ext_id,source,version,current,title,data,content_hash,fetch_id,first_seen,last_seen,published,state,confidence,basis)
             VALUES(?,?,?,?,1,?,?,?,?,?,?,?,?,?,?)", r.kind, r.id, r.source, cur.as_ref().map_or(1, |o| o.i("version") + 1), cut(r.title, 300), dumps(r.data), h, fid, t, t, r.published, r.state, r.confidence, r.basis)?;
    c.0[cur.is_some() as usize] += 1;
    Ok(())
}
fn update_fetch(fid: i64, kv: Value) -> R<()> {
    let m = kv.as_object().unwrap(); // the names come from this file
    let set: Vec<String> = m.keys().map(|k| format!("{k}=?")).collect();
    let args = m.values().map(db::Bind::bind).chain([db::Bind::bind(&fid)]).collect();
    db::exec(&format!("UPDATE kb_fetch SET {} WHERE id=?", set.join(", ")), args).map(|_| ())
}
fn downloaded(fid: i64, url: &str, r: &Got) -> R<()> {
    update_fetch(fid, json!({"http": r.status, "url": url, "bytes": r.body.len(), "sha256": sha256(&r.body)}))
}
fn is_cve(s: &str) -> bool {
    rx!(r"\ACVE-\d{4}-\d{4,}\z").is_match(s)
}

// ------------------------------------------------------------------ CISA KEV
fn sync_kev(fid: i64, src: &Value) -> R {
    let cond: Vec<(&str, &str)> = if src.t("etag") { vec![("If-None-Match", src.s("etag"))] } else if src.t("modified") { vec![("If-Modified-Since", src.s("modified"))] } else { vec![] };
    let mut got = Err(Ex::index());
    let mut url = String::new();
    for i in 0..source("kev").arr("urls").len() {
        url = url_of("kev", i);
        got = get(&url, &cond, source("kev").i("cap"));
        let retry = got.as_ref().is_err_and(|e| e.name == "RuntimeError") && override_url("kev").is_none();
        if !retry {
            break;
        }
    }
    let r = got?;
    downloaded(fid, &url, &r)?;
    if r.status == 304 {
        return Ok(json!({"note": "Not changed since the last check (HTTP 304).", "version": src.g("version")}));
    }
    let d: Value = loads(&r.text())?;
    let list = d.g("vulnerabilities").as_array().ok_or_else(|| Ex::value("The KEV document has no vulnerabilities list."))?;
    let mut c = Count::default();
    db::transaction(|| {
        for v in list {
            let id = v.str_or("cveID", "");
            let why = if !is_cve(&id) {
                "cveID is missing or malformed"
            } else if !rx!(r"\A\d{4}-\d{2}-\d{2}\z").is_match(&v.str_or("dateAdded", "")) {
                "dateAdded is not a date"
            } else if !v.t("vendorProject") || !v.t("product") {
                "vendor or product is missing"
            } else {
                let title = v.or_str("vulnerabilityName", &id);
                upsert(&mut c, fid, Record { source: "kev", kind: "kev", id: &id, title: &title, data: v, published: v.s("dateAdded"), state: "confirmed", confidence: "high", basis: "CISA lists this vulnerability as exploited in the wild (Known Exploited Vulnerabilities catalog)." })?;
                continue;
            };
            c.invalid(fid, "kev", cut(&id, 40), why)?;
        }
        Ok(())
    })?;
    x!("UPDATE kb_source SET etag=?, modified=?, version=? WHERE id='kev'", r.h("ETag"), r.h("Last-Modified"), d.str_or("catalogVersion", ""))?;
    let version = if d.has("catalogVersion") { d.g("catalogVersion").clone() } else { "".into() };
    Ok(c.result(Some(&version), format!("Catalog {} released {}.", d.str_or("catalogVersion", "?"), d.str_or("dateReleased", "?"))))
}

// ------------------------------------------------------------------ NIST NVD: only CVEs that are in KEV, then changes by modification date
fn cvss(c: &Value) -> Value {
    for k in ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"] {
        for e in c.g("metrics").arr(k) {
            let d = e.g("cvssData");
            if !d.g("baseScore").is_null() {
                let sev = if d.t("baseSeverity") { d.g("baseSeverity").clone() } else { e.str_or("baseSeverity", "").into() };
                return json!({"version": d.str_or("version", k), "score": d.g("baseScore"), "severity": sev, "vector": d.str_or("vectorString", ""), "source": e.str_or("source", "")});
            }
        }
    }
    Value::Null
}
fn sync_nvd(fid: i64, src: &Value) -> R {
    let (base, t, wm, key) = (url_of("nvd", 0), now(), src.s("watermark"), db::env("AVT_NVD_API_KEY").unwrap_or_default());
    let mut params = vec![("hasKev", String::new()), ("resultsPerPage", "2000".into())];
    // the API allows at most 120 days per window
    let since = from_iso(wm).filter(|s| t - s < 119.0 * 86400.0);
    if let Some(s) = since {
        let at = |t: f64| strftime_utc("%Y-%m-%dT%H:%M:%S.000Z", t);
        params.extend([("lastModStartDate", at(s)), ("lastModEndDate", at(t))]);
    }
    let head = [("apiKey", &*key)];
    let (mut c, mut idx, mut total, mut pages, mut sha) = (Count::default(), 0, None, 0, <sha2::Sha256 as sha2::Digest>::new());
    while total.is_none_or(|n| idx < n) {
        let at = idx.to_string();
        let mut qs: Vec<(&str, &str)> = params.iter().map(|(k, v)| (*k, v.as_str())).collect();
        qs.push(("startIndex", &at));
        let r = get(&format!("{base}?{}", urlencode(&qs).replace("hasKev=&", "hasKev&")), if key.is_empty() { &[] } else { &head }, source("nvd").i("cap"))?;
        sha2::Digest::update(&mut sha, &r.body);
        pages += 1;
        let d = loads(&r.text())?;
        total = Some(if d.has("totalResults") { int(d.g("totalResults"))? } else { 0 });
        let items = d.arr("vulnerabilities");
        db::transaction(|| {
            for cv in items.iter().map(|i| i.g("cve")) {
                let id = cv.str_or("id", "");
                let desc = cv.arr("descriptions").iter().find(|d| d.s("lang") == "en");
                let why = match desc {
                    _ if !is_cve(&id) => "id is missing or malformed",
                    _ if !cv.t("published") => "published date is missing",
                    None => "no English description",
                    Some(desc) => {
                        let desc = desc.s("value");
                        let cwe: BTreeSet<&str> = cv.arr("weaknesses").iter().flat_map(|w| w.arr("description")).map(|w| w.s("value")).filter(|w| w.starts_with("CWE-")).collect();
                        let refs: Vec<&Value> = cv.arr("references").iter().take(20).map(|r| r.g("url")).collect();
                        let keep = json!({"id": id, "published": cv.g("published"), "lastModified": cv.g("lastModified"), "vulnStatus": cv.g("vulnStatus"), "description": desc, "cvss": cvss(cv), "cwe": cwe, "references": refs, "cisaExploitAdd": cv.g("cisaExploitAdd")});
                        upsert(&mut c, fid, Record { source: "nvd", kind: "cve", id: &id, title: cut(desc, 200), data: &keep, published: cut(cv.s("published"), 10), state: "source_reported", confidence: "medium", basis: "NIST NVD analysis (CVSS and weakness are NVD's assessment)." })?;
                        continue;
                    }
                };
                c.invalid(fid, "nvd", cut(&id, 40), why)?;
            }
            Ok(())
        })?;
        idx += items.len().max(1) as i64;
        if total.is_some_and(|n| idx < n) {
            sleep(if key.is_empty() { 6.5 } else { 0.7 }); // NVD: 5 requests / 30 s without a key, 50 with one
        }
    }
    update_fetch(fid, json!({"http": 200, "url": base, "bytes": 0, "sha256": hex(&sha2::Digest::finalize(sha))}))?;
    x!("UPDATE kb_source SET watermark=? WHERE id='nvd'", format!("{}.{:06}+00:00", strftime_utc("%Y-%m-%dT%H:%M:%S", t), (t.fract() * 1e6) as i64))?;
    let what = if since.is_some() { format!("changes since {}", cut(wm, 16).replace('T', " ")) } else { "full set of CVEs that are in KEV".into() };
    Ok(c.result(None, format!("{pages} page(s); {what}{}", if key.is_empty() { "; no NVD API key, so requests are slow" } else { "" })))
}

// ------------------------------------------------------------------ MITRE ATT&CK: download only when a new version is published
fn is_technique(s: &str) -> bool {
    rx!(r"\AT\d{4}(\.\d{3})?\z").is_match(s)
}
fn sync_attack(fid: i64, src: &Value) -> R {
    let index = url_of("attack", 0);
    let r = get(&index, &[], 1 << 20)?;
    let d = loads(&r.text())?;
    let col = d.arr("collections").iter().find(|c| c.s("name") == "Enterprise ATT&CK").and_then(|c| c.arr("versions").first());
    let latest = col.ok_or_else(|| Ex::value("The ATT&CK index has no Enterprise collection."))?;
    let version = latest.need("version")?;
    if version == src.g("version") && q1!("SELECT 1 FROM kb_record WHERE source='attack' LIMIT 1")?.is_some() {
        downloaded(fid, &index, &r)?;
        return Ok(json!({"note": format!("Version {} is already loaded.", pystr(version)), "version": version}));
    }
    let test = db::env("AVT_EVOLVE_URL_ATTACK_BUNDLE");
    let url = test.clone().unwrap_or_else(|| latest.s("url").into());
    if test.is_none() && !url.starts_with("https://raw.githubusercontent.com/mitre-attack/") {
        bail!("The index points outside the official MITRE repository; refused.");
    }
    let r = get(&url, &[], source("attack").i("cap"))?;
    downloaded(fid, &url, &r)?;
    let d = loads(&r.text())?;
    let (mut c, mut seen) = (Count::default(), HashSet::new());
    db::transaction(|| {
        for o in d.arr("objects").iter().filter(|o| o.s("type") == "attack-pattern" && !o.t("revoked") && !o.t("x_mitre_deprecated")) {
            let link = o.arr("external_references").iter().find(|r| r.s("source_name") == "mitre-attack").unwrap_or(&Value::Null);
            let id = link.s("external_id");
            if !is_technique(id) || !o.t("name") {
                c.invalid(fid, "attack", cut(id, 20), "no valid ATT&CK id or name")?;
                continue;
            }
            let mut tactics: Vec<&str> = o.arr("kill_chain_phases").iter().filter(|p| p.s("kill_chain_name") == "mitre-attack").map(|p| p.s("phase_name")).collect();
            tactics.sort();
            let keep = json!({"id": id, "name": o.g("name"), "tactics": tactics, "platforms": o.arr("x_mitre_platforms"), "subtechnique": o.t("x_mitre_is_subtechnique"), "url": link.s("url"), "modified": o.g("modified"), "stix_id": o.g("id"),
                "description": cut(o.s("description"), 1200), "attack_version": version});
            upsert(&mut c, fid, Record { source: "attack", kind: "technique", id, title: o.s("name"), data: &keep, published: cut(o.s("created"), 10), state: "confirmed", confidence: "high", basis: "Technique definition published by MITRE ATT&CK." })?;
            seen.insert(id);
        }
        Ok(())
    })?;
    let mut gone = 0;
    for r in q!("SELECT ext_id FROM kb_record WHERE source='attack' AND current=1")?.iter().filter(|r| !seen.contains(r.s("ext_id"))) {
        gone += 1;
        x!("UPDATE kb_record SET state='unknown', basis='No longer in the latest ATT&CK release (revoked or deprecated).' WHERE source='attack' AND ext_id=? AND current=1", r.g("ext_id"))?;
    }
    x!("UPDATE kb_source SET version=? WHERE id='attack'", version)?;
    Ok(c.result(Some(version), format!("ATT&CK {}: {} techniques; {gone} withdrawn since the previous release.", pystr(version), seen.len())))
}

// ------------------------------------------------------------------ one run for one source
fn log(action: &str, target: &str, result: &str, meta: &Value) {
    let keep = ["added", "changed", "unchanged", "invalid", "version", "error", "retry_in_s", "state", "note"];
    let meta: Map<String, Value> = meta.as_object().into_iter().flatten().filter(|(k, _)| keep.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect();
    let _ = auth::audit(action, target, result, meta.into());
}
/// Recorded in kb_fetch. Failures back off exponentially (5 minutes doubling, at most 6 hours).
fn sync(id: &str, trigger: &str) -> R {
    let run = match id {
        "kev" => sync_kev,
        "nvd" => sync_nvd,
        "attack" => sync_attack,
        _ => bail!("Unknown source."),
    };
    let Some(_busy) = BUSY.try_lock_for(Duration::from_secs(1)) else { bail!("Another sync is running. Try again in a moment.") };
    let (t0, src) = (now(), q1!("SELECT * FROM kb_source WHERE id=?", id)?.ok_or_else(Ex::index)?);
    let fid = x!("INSERT INTO kb_fetch(source,ts,ok,http,url,bytes,sha256,ms,trigger) VALUES(?,?,0,0,'',0,'',0,?)", id, t0, trigger)?;
    let ms = || ((now() - t0) * 1000.0) as i64;
    let work = || -> R {
        x!("UPDATE kb_source SET last_try=? WHERE id=?", t0, id)?;
        let mut r = run(fid, &src)?;
        let n = current(id)?;
        update_fetch(fid, json!({"ok": 1, "added": r.i("added"), "changed": r.i("changed"), "unchanged": r.i("unchanged"), "invalid": r.i("invalid"), "ms": ms(), "note": cut(r.s("note"), 300)}))?;
        x!("UPDATE kb_source SET last_ok=?, last_error='', fails=0, next_try=?, records=? WHERE id=?", now(), now() + source(id).f("every"), n, id)?;
        if id != "attack" {
            analyse()?;
        }
        log("evolve.sync", id, "ok", &r);
        r.merge(&json!({"ok": true, "source": id, "fetch": fid}));
        Ok(r)
    };
    work().or_else(|e| {
        let fails = src.i("fails") + 1;
        let delay = 300i64.saturating_mul(1 << (fails - 1).min(20)).min(6 * 3600);
        update_fetch(fid, json!({"ok": 0, "ms": ms(), "note": cut(&e.msg, 300)}))?;
        x!("UPDATE kb_source SET last_error=?, fails=?, next_try=? WHERE id=?", cut(&e.msg, 300), fails, now() + delay as f64, id)?;
        log("evolve.sync", id, "failed", &json!({"error": cut(&e.msg, 200), "retry_in_s": delay}));
        Ok(json!({"ok": false, "source": id, "fetch": fid, "error": cut(&e.msg, 300), "retry_in_s": delay}))
    })
}
pub fn health(r: &Value) -> R {
    let (id, on, fails, last) = (r.s("id"), r.t("enabled"), r.i("fails"), r.t("last_ok"));
    let s = T.g("SOURCES").need(id)?;
    let st = if !last && !r.t("last_try") {
        "never"
    } else if fails >= 3 {
        "failing"
    } else if last && now() - r.f("last_ok") > 2.0 * s.f("every") {
        "stale"
    } else if fails > 0 {
        "retrying"
    } else {
        "ok"
    };
    Ok(json!({"id": id, "name": s.g("name"), "kind": s.g("kind"), "trust": s.g("trust"), "url": s.g("urls")[0], "every_h": round(s.f("every") / 3600.0, 1), "enabled": on, "last_try": r.g("last_try"), "last_ok": r.g("last_ok"), "last_error": r.g("last_error"),
        "version": r.g("version"), "records": r.g("records"), "fails": fails, "next_try": if on { r.g("next_try") } else { &Value::Null }, "state": if on || st != "never" { st } else { "off" }}))
}
fn wake() {
    *WAKE.0.lock().unwrap() = true;
    WAKE.1.notify_all();
}
pub fn start() {
    std::thread::spawn(|| {
        loop {
            for r in q!("SELECT id FROM kb_source WHERE enabled=1 AND next_try<=?", now()).unwrap_or_default() {
                let _ = sync(r.s("id"), "schedule");
            }
            let g = WAKE.1.wait_timeout_while(WAKE.0.lock().unwrap(), Duration::from_secs(60), |on| !*on).unwrap();
            *{ g }.0 = false;
        }
    });
}

// ------------------------------------------------------------------ applicability and recommendations
fn tokens(s: &str) -> HashSet<String> {
    let s = s.to_lowercase();
    rx!(r"[a-z0-9]{3,}").find_iter(&s).map(|m| m.as_str().to_string()).filter(|t| !T.arr("STOP").iter().any(|s| s == t)).collect()
}
/// Match current KEV entries to AVT's own assets. Software inventory gives "likely", names and types only weak guesses; all
/// stay hypotheses until a person confirms.
fn analyse() -> R<()> {
    let meet = |a: &HashSet<String>, b: &HashSet<String>| !a.is_disjoint(b);
    let sw: Vec<_> = q!("SELECT s.*, a.name FROM asset_software s JOIN assets a ON a.id=s.asset_id")?.into_iter().map(|s| (tokens(s.s("vendor")), tokens(s.s("product")), s)).collect();
    let assets: Vec<_> = q!("SELECT id, name, type FROM assets")?.into_iter().map(|a| (tokens(&format!("{} {}", a.s("name"), a.s("type"))), a)).collect();
    for r in q!("SELECT ext_id, data FROM kb_record WHERE source='kev' AND current=1")? {
        let (cve, v) = (r.s("ext_id"), loads(r.s("data"))?);
        let (vendor, product) = (v.s("vendorProject"), v.s("product"));
        let (vt, pt) = (tokens(vendor), tokens(product));
        for (_, _, s) in sw.iter().filter(|(a, b, _)| meet(a, &vt) && meet(b, &pt)) {
            let what = format!("Software inventory: {} {} {}", s.s("vendor"), s.s("product"), s.s("version"));
            add_match(cve, s.g("asset_id"), &format!("{} matches KEV {vendor} {product}. Versions are not compared (KEV lists no version ranges): check the vendor advisory.", what.trim()), "likely")?;
        }
        for (_, a) in assets.iter().filter(|(at, _)| !pt.is_empty() && pt.is_subset(at) && (meet(&vt, at) || pt.len() >= 2)) {
            add_match(cve, a.g("id"), &format!("Device name/type '{} / {}' contains the product words '{product}'", a.s("name"), a.s("type")), "weak")?;
        }
    }
    for m in q!("SELECT * FROM kb_match WHERE state IN ('candidate','confirmed')")? {
        let (cve, id) = (m.s("cve"), m.g("id"));
        let Some(rec) = q1!("SELECT data, version FROM kb_record WHERE source='kev' AND ext_id=? AND current=1", cve)? else { continue };
        let v = loads(rec.s("data"))?;
        let a = q1!("SELECT name FROM assets WHERE id=?", m.g("asset_id"))?.map_or_else(|| format!("device {}", m.i("asset_id")), |a| pystr(a.g("name")));
        let basis = json!({"kev": {"cve": cve, "version": rec.g("version")}, "match": id, "how": m.g("how"), "confidence": m.g("confidence")});
        let text = format!("CISA's required action: {} Check the vendor advisory for {} {} and confirm the installed version first. {}AVT does not change any device by itself; after approval this becomes a task for your team.",
            v.s("requiredAction").trim(), v.s("vendorProject"), v.s("product"), if v.s("knownRansomwareCampaignUse") == "Known" { "Known to be used in ransomware campaigns. " } else { "" });
        x!("INSERT OR IGNORE INTO kb_reco(cve,match_id,title,text,basis,state,created,due) VALUES(?,?,?,?,?,'proposed',?,?)", cve, id, format!("Remediate {cve} on {a}"), text, dumps(&basis), now(), v.str_or("dueDate", ""))?;
    }
    Ok(())
}
fn add_match(cve: &str, aid: &Value, how: &str, conf: &str) -> R<()> {
    match q1!("SELECT id FROM kb_match WHERE cve=? AND asset_id=?", cve, aid)? {
        Some(cur) => x!("UPDATE kb_match SET how=?, confidence=CASE WHEN confidence='likely' THEN 'likely' ELSE ? END WHERE id=? AND state='candidate'", how, conf, cur.g("id")),
        None => x!("INSERT INTO kb_match(cve,asset_id,how,confidence,state,created) VALUES(?,?,?,?,'candidate',?)", cve, aid, how, conf, now()),
    }.map(|_| ())
}
fn review(kind: &str, d: &Value) -> R {
    let (who, note, st) = (auth::cur().map_or("local".into(), |u| u.str_or("username", "local")), or_s(d.g("note")), d.s("state"));
    let note = cut(note.trim(), 300);
    if kind == "match" {
        if !matches!(st, "confirmed" | "dismissed") {
            bail!("Choose confirmed or dismissed.");
        }
        let id = int(d.need("id")?)?;
        x!("UPDATE kb_match SET state=?, reviewed_by=?, reviewed_at=?, note=? WHERE id=?", st, who, now(), note, id)?;
        if st == "dismissed" {
            x!("UPDATE kb_reco SET state='withdrawn', note='The match was dismissed.' WHERE match_id=? AND state='proposed'", id)?;
        }
        auth::audit(&format!("evolve.match_{st}"), &format!("match {id}"), "ok", json!({"note": note}))?;
        analyse()?;
    } else {
        if !matches!(st, "approved" | "rejected") {
            bail!("Choose approved or rejected.");
        }
        if st == "rejected" && note.is_empty() {
            bail!("Write why the recommendation is rejected; it is kept for learning.");
        }
        let id = int(d.need("id")?)?;
        if q1!("SELECT 1 FROM kb_reco WHERE id=? AND state='proposed'", id)?.is_none() {
            bail!("Only proposed recommendations can be reviewed.");
        }
        x!("UPDATE kb_reco SET state=?, reviewed_by=?, reviewed_at=?, note=? WHERE id=?", st, who, now(), note, id)?;
        auth::audit(&format!("evolve.reco_{st}"), &format!("reco {id}"), "ok", json!({"note": note}))?;
    }
    Ok(json!({"ok": true}))
}
/// What AVT cannot know yet, and what would fix it
fn gaps() -> R<Vec<Value>> {
    let mut g = vec![];
    let mut add = |missing: &str, affects: &str, impact: &str, now: &str, fix: &str, improves: &str| g.push(json!({"missing": missing, "affects": affects, "impact": impact, "now": now, "fix": fix, "improves": improves}));
    let (nsw, nas) = (qn!("SELECT COUNT(*) n FROM asset_software")?, qn!("SELECT COUNT(*) n FROM assets")?);
    if nsw == 0 {
        add("Software inventory", "Which exploited vulnerabilities apply to your devices", "high", "Matches are guessed from device names and types only (weak).", "Add vendor and product per device below, or connect an inventory (osquery, Wazuh).", "Applicability becomes 'likely' instead of 'weak'.");
    } else if nsw < nas {
        add(&format!("Software inventory for {} more device(s)", nas - nsw), "Applicability for those devices", "medium", "Only listed devices are checked.", "Add their software.", "Fewer blind spots.");
    }
    for id in source_ids() {
        if q1!("SELECT last_ok FROM kb_source WHERE id=?", id)?.is_some_and(|r| !r.t("last_ok")) {
            let affects = match id.as_str() {
                "kev" => "Knowing which vulnerabilities are actively exploited",
                "nvd" => "Severity scores (CVSS) and weaknesses",
                _ => "Technique names and coverage",
            };
            let key = if id == "nvd" { " (set AVT_NVD_API_KEY for faster NVD sync)" } else { "" };
            add(source(id).s("name"), affects, if id == "kev" { "high" } else { "medium" }, "No data yet from this source.", &format!("Turn on scheduled collection or press Sync now{key}."), "Verified, dated records with provenance.");
        }
    }
    let c = coverage()?;
    if c.t("total") && c.i("covered") < c.i("total") {
        add("Detections for most ATT&CK techniques", "Detection coverage", "medium", &format!("AVT's {} rules cover {} of {} techniques ({}%).", c.i("rules"), c.i("covered"), c.i("total"), pystr(c.g("pct"))), "Phase 5 (detection engineering) adds tested rules.", "Measured coverage per tactic.");
    }
    if q1!("SELECT 1 FROM logs WHERE src IN ('winlog','auth','radius') LIMIT 1")?.is_none() {
        add("Authentication telemetry", "Credential abuse detections (T1110, T1078)", "high", "AVT cannot reliably confirm credential abuse.", "Send Windows security events or RADIUS accounting to AVT.", "Brute-force and valid-account rules see real sign-in events.");
    }
    Ok(g)
}
fn coverage() -> R {
    let mut mapped: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for r in core::RULES.iter() {
        let id = r.mitre.split(' ').next().unwrap_or("");
        if is_technique(id) {
            mapped.entry(id).or_default().push(&r.name);
        }
    }
    let tech = q!("SELECT ext_id, title, data FROM kb_record WHERE source='attack' AND current=1 AND state!='unknown'")?;
    let known: HashSet<&str> = tech.iter().map(|t| t.s("ext_id")).collect();
    let (total, mut covered, mut tactics) = (tech.len(), 0, BTreeMap::<String, (i64, i64)>::new());
    for t in &tech {
        let on = mapped.contains_key(t.s("ext_id")) as i64;
        covered += on;
        for ta in loads(t.s("data"))?.arr("tactics") {
            let b = tactics.entry(pystr(ta)).or_default();
            *b = (b.0 + 1, b.1 + on);
        }
    }
    Ok(json!({"total": total, "covered": covered, "rules": core::RULES.len(), "pct": if total > 0 { json!(round(100.0 * covered as f64 / total as f64, 1)) } else { json!(0) },
        "mapped": mapped.iter().map(|(k, v)| json!({"id": k, "rules": v, "known": known.contains(k)})).collect::<Vec<_>>(), "tactics": tactics.iter().map(|(k, v)| json!({"tactic": k, "techniques": v.0, "covered": v.1})).collect::<Vec<_>>()}))
}

// ------------------------------------------------------------------ what the page gets
fn current(source: &str) -> R<i64> {
    qn!("SELECT COUNT(*) n FROM kb_record WHERE source=? AND current=1", source)
}
fn overview() -> R {
    let src = q!("SELECT * FROM kb_source")?.iter().map(health).collect::<R<Vec<_>>>()?;
    let counts = json!({"kev": current("kev")?, "nvd": current("nvd")?, "attack": current("attack")?, "versions": qn!("SELECT COUNT(*) n FROM kb_record WHERE current=0")?, "matches": qn!("SELECT COUNT(*) n FROM kb_match WHERE state='candidate'")?,
        "recos": qn!("SELECT COUNT(*) n FROM kb_reco WHERE state='proposed'")?, "ransomware": qn!("SELECT COUNT(*) n FROM kb_record WHERE source='kev' AND current=1 AND json_extract(data,'$.knownRansomwareCampaignUse')='Known'")?});
    Ok(json!({"sources": src, "counts": counts, "fetches": q!("SELECT * FROM kb_fetch ORDER BY id DESC LIMIT 30")?, "gaps": gaps()?, "coverage": coverage()?,
        "states": {"confirmed": "Fact from an authoritative primary source", "corroborated": "Reported by two independent sources", "source_reported": "A claim made by one source", "hypothesis": "AVT's inference; needs a person to confirm", "unknown": "Not verified or withdrawn"}}))
}
fn kev_list(d: &Value) -> R {
    let (mut w, mut a) = (vec!["k.source='kev'", "k.current=1"], vec![]);
    let t = d.str_or("q", "");
    let t = cut(t.trim(), 60);
    if !t.is_empty() {
        w.push("(k.ext_id LIKE ? OR k.title LIKE ?)");
        a.extend([db::Bind::bind(&format!("%{t}%")), db::Bind::bind(&format!("%{t}%"))]);
    }
    if d.s("ransom") == "1" {
        w.push("json_extract(k.data,'$.knownRansomwareCampaignUse')='Known'");
    }
    if d.t("since") {
        w.push("k.published>=?");
        a.push(db::Bind::bind(cut(&pystr(d.g("since")), 10)));
    }
    let (w, per) = (w.join(" AND "), 25);
    let page = if d.t("page") { int(d.g("page"))?.max(0) } else { 0 };
    let total = db::count(&format!("SELECT COUNT(*) n FROM kb_record k WHERE {w}"), a.clone())?;
    a.extend([db::Bind::bind(&per), db::Bind::bind(&(page * per as i64))]);
    let rows = db::query(&format!("SELECT k.ext_id, k.title, k.published, k.version, k.state, k.data, n.data AS nvd FROM kb_record k
                 LEFT JOIN kb_record n ON n.source='nvd' AND n.ext_id=k.ext_id AND n.current=1 WHERE {w} ORDER BY k.published DESC, k.ext_id DESC LIMIT ? OFFSET ?"), a)?;
    let mut out = vec![];
    for r in rows {
        let v = loads(r.s("data"))?;
        let nv = if r.t("nvd") { loads(r.s("nvd"))? } else { Value::Null };
        out.push(json!({"cve": r.g("ext_id"), "title": r.g("title"), "vendor": v.g("vendorProject"), "product": v.g("product"), "added": r.g("published"), "due": v.str_or("dueDate", ""), "ransomware": v.s("knownRansomwareCampaignUse") == "Known",
            "version": r.g("version"), "state": if nv.is_null() { r.g("state").clone() } else { "corroborated".into() }, "cvss": nv.g("cvss"), "matches": qn!("SELECT COUNT(*) n FROM kb_match WHERE cve=? AND state!='dismissed'", r.g("ext_id"))?}));
    }
    Ok(json!({"rows": out, "total": total, "page": page, "per": per}))
}
fn with_asset(mut m: Value) -> R {
    let name = q1!("SELECT name FROM assets WHERE id=?", m.g("asset_id"))?.map_or("?".into(), |a| a.g("name").clone());
    m.put("asset", name);
    Ok(m)
}
fn record(id: &str) -> R {
    let id = cut(id, 40);
    let rows = q!("SELECT r.*, f.url, f.sha256, f.ts AS fetched FROM kb_record r LEFT JOIN kb_fetch f ON f.id=r.fetch_id WHERE r.ext_id=? ORDER BY r.source, r.version DESC", id)?;
    if rows.is_empty() {
        bail!("No record with that ID.");
    }
    let mut out = vec![];
    for r in &rows {
        out.push(json!({"source": r.g("source"), "source_name": source(r.s("source")).g("name"), "version": r.g("version"), "current": r.t("current"), "state": r.g("state"), "confidence": r.g("confidence"), "basis": r.g("basis"), "data": loads(r.s("data"))?,
            "first_seen": r.g("first_seen"), "last_seen": r.g("last_seen"), "provenance": {"fetch": r.g("fetch_id"), "url": r.g("url"), "sha256": r.g("sha256"), "retrieved": r.g("fetched")}}));
    }
    let cur = |s: &str| rows.iter().any(|r| r.t("current") && r.s("source") == s);
    let state = if cur("kev") && cur("nvd") { "corroborated" } else if cur("kev") || cur("attack") { "confirmed" } else { "source_reported" };
    let matches = q!("SELECT * FROM kb_match WHERE cve=?", id)?.into_iter().map(with_asset).collect::<R<Vec<_>>>()?;
    Ok(json!({"id": id, "sources": out, "verification": state, "matches": matches}))
}
fn matches() -> R<Vec<Value>> {
    let l = q!("SELECT * FROM kb_match ORDER BY CASE state WHEN 'candidate' THEN 0 WHEN 'confirmed' THEN 1 ELSE 2 END, CASE confidence WHEN 'likely' THEN 0 ELSE 1 END, id DESC LIMIT 200")?;
    l.into_iter().map(|m| {
        let mut m = with_asset(m)?;
        let title = q1!("SELECT title FROM kb_record WHERE source='kev' AND ext_id=? AND current=1", m.g("cve"))?.map_or("".into(), |r| r.g("title").clone());
        m.put("title", title);
        Ok(m)
    }).collect()
}
fn software() -> R {
    Ok(json!({"items": q!("SELECT s.*, a.name FROM asset_software s JOIN assets a ON a.id=s.asset_id ORDER BY a.name")?, "assets": q!("SELECT id, name FROM assets ORDER BY name")?}))
}
fn software_save(d: &Value) -> R {
    if d.t("delete") {
        x!("DELETE FROM asset_software WHERE id=?", int(d.g("delete"))?)?;
        auth::audit("evolve.software_removed", &pystr(d.g("delete")), "ok", json!({}))?;
        analyse()?;
        return software();
    }
    let id = if d.t("asset_id") { int(d.g("asset_id"))? } else { 0 };
    if q1!("SELECT 1 FROM assets WHERE id=?", id)?.is_none() {
        bail!("Choose a device.");
    }
    let field = |k: &str, n: usize| cut(d.str_or(k, "").trim(), n).to_string();
    let (v, p) = (field("vendor", 80), field("product", 120));
    if v.is_empty() || p.is_empty() {
        bail!("Enter the vendor and the product.");
    }
    let who = auth::cur().map_or("local".into(), |u| u.str_or("username", "local"));
    x!("INSERT INTO asset_software(asset_id,vendor,product,version,added_by,ts) VALUES(?,?,?,?,?,?)", id, v, p, field("version", 40), who, now())?;
    auth::audit("evolve.software_added", &format!("asset {id}"), "ok", json!({"state": format!("{v} {p}")}))?;
    analyse()?;
    software()
}
fn techniques() -> R {
    let mut c = coverage()?;
    let mut l = vec![];
    for r in q!("SELECT ext_id, title, data, state, version FROM kb_record WHERE source='attack' AND current=1 ORDER BY ext_id")? {
        l.push(json!({"id": r.g("ext_id"), "name": r.g("title"), "tactics": loads(r.s("data"))?.arr("tactics"), "state": r.g("state"), "version": r.g("version")}));
    }
    c.put("techniques", l);
    Ok(c)
}
fn recos() -> R {
    let mut l = q!("SELECT * FROM kb_reco ORDER BY CASE state WHEN 'proposed' THEN 0 ELSE 1 END, id DESC LIMIT 200")?;
    for r in &mut l {
        let b = loads(r.s("basis"))?;
        r.put("basis", b);
    }
    Ok(json!({"items": l}))
}
fn switch(d: &Value) -> R {
    let (id, on) = (d.str_or("source", ""), d.t("enabled"));
    if !T.g("SOURCES").has(&id) {
        bail!("Unknown source.");
    }
    x!("UPDATE kb_source SET enabled=?, next_try=? WHERE id=?", on, now(), id)?;
    wake();
    log(if on { "evolve.source_enabled" } else { "evolve.source_disabled" }, &id, "ok", &json!({}));
    overview()
}
pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x", "evolve"]) {
        return Ok(None);
    }
    ok(match (m, s.get(3).copied().unwrap_or("")) {
        ("GET", "") => overview()?,
        ("GET", "kev") => kev_list(d)?,
        ("GET", "rec") if s.len() > 4 => record(s[4])?,
        ("GET", "attack") => techniques()?,
        ("GET", "matches") => json!({"items": matches()?}),
        ("GET", "recos") => recos()?,
        ("GET", "software") => software()?,
        ("POST", "sync") => sync(&d.str_or("source", ""), "manual")?,
        ("POST", "source") => switch(d)?,
        ("POST", k @ ("match" | "reco")) => review(k, d)?,
        ("POST", "software") => software_save(d)?,
        _ => return Ok(None),
    })
}
