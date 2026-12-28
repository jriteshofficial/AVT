//! avt_evidence.py: chain of custody for digital evidence. Every piece gets a unique ID, a SHA-256 hash and a read-only copy
//! of the original bytes. Every action is written to a custody ledger in which each row carries the hash of the row before it.
use crate::db::Bind;
use crate::http::{Reply, Routed, ctx, ok, push};
use crate::os::is_device;
use crate::py::*;
use crate::{auth, bail, core, db, ops, plus, q, q1, qn, rx, sec, twin, x};
use std::io::Write;
use std::path::PathBuf;
use std::sync::LazyLock;

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/evidence.json")).unwrap());
static VAULT: LazyLock<PathBuf> = LazyLock::new(|| db::env("AVT_EVIDENCE_DIR").filter(|d| !d.is_empty()).map_or_else(|| db::DB_DIR.join("evidence"), PathBuf::from));
const MAX_UPLOAD: usize = 10 * 1024 * 1024;
pub const BODY_LIMIT: i64 = MAX_UPLOAD as i64 * 4 / 3 + 4096;

pub fn init() -> R<()> {
    db::script("CREATE TABLE IF NOT EXISTS evidence(n INTEGER PRIMARY KEY, eid TEXT UNIQUE NOT NULL, incident_id INTEGER, kind TEXT NOT NULL, title TEXT NOT NULL,
        description TEXT, source TEXT, method TEXT, origin TEXT NOT NULL, is_ai INTEGER NOT NULL DEFAULT 0, filename TEXT NOT NULL, mime TEXT,
        size INTEGER NOT NULL, sha256 TEXT NOT NULL, collected_by TEXT NOT NULL, collected_at REAL NOT NULL);
    CREATE INDEX IF NOT EXISTS evidence_inc ON evidence(incident_id);
    CREATE TABLE IF NOT EXISTS custody(seq INTEGER PRIMARY KEY, eid TEXT, ts REAL NOT NULL, actor TEXT NOT NULL, role TEXT NOT NULL, ip TEXT NOT NULL,
        action TEXT NOT NULL, detail TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS custody_eid ON custody(eid);
    CREATE TRIGGER IF NOT EXISTS evidence_no_update BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT, 'evidence records cannot be changed'); END;
    CREATE TRIGGER IF NOT EXISTS evidence_no_delete BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT, 'evidence records cannot be deleted'); END;
    CREATE TRIGGER IF NOT EXISTS custody_no_update BEFORE UPDATE ON custody BEGIN SELECT RAISE(ABORT, 'the custody ledger is append-only'); END;
    CREATE TRIGGER IF NOT EXISTS custody_no_delete BEFORE DELETE ON custody BEGIN SELECT RAISE(ABORT, 'the custody ledger is append-only'); END;")?;
    std::fs::create_dir_all(&*VAULT)?;
    Ok(())
}

// ------------------------------------------------------------------ who is acting
/// Name, role and address: the account that is signed in, or the investigator name the person typed in AVT.
fn who() -> (String, String, String) {
    let ip = sec::who_ip();
    if let Some(u) = auth::cur().filter(|_| auth::enabled()) {
        return (format!("{} ({})", u.s("name"), u.s("username")), auth::role_label(u.s("role")).into(), ip);
    }
    let req = ctx(|c| c.req.clone());
    let mut inv = req.h("X-AVT-Investigator").to_string();
    if inv.is_empty() {
        inv = parse_qsl(url_query(&req.target)).into_iter().find(|(k, _)| k == "inv").map_or(String::new(), |q| q.1); // links opened in a new tab
    }
    let inv = rx!(r"[^\w .@'-]").replace_all(&inv, "");
    let inv = cut(&inv, 60).trim();
    (if inv.is_empty() { "Unnamed investigator" } else { inv }.into(), if ops::is_admin() { "admin" } else { "user" }.into(), ip)
}

// ------------------------------------------------------------------ the ledger
#[allow(clippy::too_many_arguments)]
fn row_hash(prev: &str, seq: i64, eid: &str, ts: f64, actor: &str, role: &str, ip: &str, action: &str, detail: &str) -> String {
    sha256([prev, &seq.to_string(), eid, &format!("{ts:.6}"), actor, role, ip, action, detail].join("|"))
}
pub fn genesis() -> String {
    T.s("GENESIS").into()
}
pub fn hash_of(prev: &str, r: &Value) -> String {
    row_hash(prev, r.i("seq"), r.s("eid"), r.f("ts"), r.s("actor"), r.s("role"), r.s("ip"), r.s("action"), r.s("detail"))
}
fn log(eid: &str, action: &str, detail: &str) -> R<()> {
    let (actor, role, ip) = who();
    let detail = cut(detail, 500);
    {
        let _l = db::lock();
        let last = q1!("SELECT seq, hash FROM custody ORDER BY seq DESC LIMIT 1")?;
        let (prev, seq) = last.map_or((T.s("GENESIS").to_string(), 1), |r| (r.s("hash").into(), r.i("seq") + 1));
        let ts = now();
        let h = row_hash(&prev, seq, eid, ts, &actor, &role, &ip, action, detail);
        x!("INSERT INTO custody(seq,eid,ts,actor,role,ip,action,detail,prev,hash) VALUES(?,?,?,?,?,?,?,?,?,?)", seq, eid, ts, actor, role, ip, action, detail, prev, h)?;
    }
    let _ = sec::audit(&format!("Evidence {}: {action}", if eid.is_empty() { "ledger" } else { eid }));
    push("evidence", &json!({"eid": eid, "action": action}));
    Ok(())
}
/// Walk the whole ledger: is it intact, how many rows, the head hash and the first broken row if any.
pub fn ledger_check() -> R {
    let (mut prev, mut n) = (T.s("GENESIS").to_string(), 0);
    let broken = |n: i64, head: &str, at: i64, why: String| Ok(json!({"ok": false, "rows": n, "head": head, "broken_at": at, "why": why}));
    for r in q!("SELECT * FROM custody ORDER BY seq")? {
        n += 1;
        let seq = r.i("seq");
        if seq != n {
            return broken(n, &prev, n, format!("Row {n} is missing (the next row is {seq})."));
        }
        if r.s("prev") != prev {
            return broken(n, &prev, seq, format!("Row {seq} does not point to the row before it."));
        }
        if hash_of(&prev, &r) != r.s("hash") {
            return broken(n, &prev, seq, format!("Row {seq} was changed after it was written."));
        }
        prev = r.s("hash").into();
    }
    Ok(json!({"ok": true, "rows": n, "head": prev, "broken_at": null, "why": "Every ledger row is intact and in order."}))
}

// ------------------------------------------------------------------ storing evidence
fn safe_name(name: &str) -> String {
    let base = name.rsplit('/').next().unwrap_or("");
    let n = rx!(r"[^\w.\-]+").replace_all(base, "_");
    let n = cut(&n, 80).trim_matches(['.', '_']);
    if n.is_empty() { "evidence.bin".into() } else if is_device(n) { format!("file_{n}") } else { n.into() }
}
fn path_of(ev: &Value) -> PathBuf {
    VAULT.join(ev.s("eid")).join(ev.s("filename"))
}
struct Item<'a> {
    title: String,
    kind: &'a str,
    incident: Value,
    filename: String,
    mime: String,
    description: String,
    source: String,
    method: String,
    origin: &'a str,
}
fn store(data: &[u8], it: Item) -> R {
    if !T.g("KINDS").has(it.kind) {
        bail!("Unknown evidence type.");
    }
    if data.is_empty() {
        bail!("The evidence is empty.");
    }
    if data.len() > MAX_UPLOAD {
        bail!("Evidence files can be at most {} MB.", MAX_UPLOAD / 1024 / 1024);
    }
    let incident = if it.incident.is_null() || it.incident == "" { None } else { Some(int(&it.incident)?) };
    if let Some(i) = incident {
        if q1!("SELECT 1 FROM incidents WHERE id=?", i)?.is_none() {
            bail!("There is no incident {i}.");
        }
    }
    let ((actor, _, _), sha, name) = (who(), sha256(data), safe_name(&it.filename));
    let eid = {
        let _l = db::lock();
        let n = qn!("SELECT MAX(n) m FROM evidence")? + 1;
        let eid = format!("EV-{}-{n:05}", strftime("%Y%m%d", now()));
        let dir = VAULT.join(&eid);
        std::fs::create_dir_all(&*VAULT)?;
        std::fs::create_dir(&dir)?;
        let f = dir.join(&name);
        std::fs::File::create_new(&f)?.write_all(data)?;
        let mut mode = f.metadata()?.permissions();
        mode.set_readonly(true);
        let _ = std::fs::set_permissions(&f, mode);
        x!("INSERT INTO evidence(n,eid,incident_id,kind,title,description,source,method,origin,is_ai,filename,mime,size,sha256,collected_by,collected_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            n, eid, incident, it.kind, cut(&it.title, 120), cut(&it.description, 1000), cut(&it.source, 200), cut(&it.method, 200), it.origin, (it.kind == "ai_analysis") as i64, name, cut(&it.mime, 80), data.len() as i64, sha, actor, now())?;
        eid
    };
    let or = |s: &str| if s.is_empty() { "not given".to_string() } else { s.to_string() };
    log(&eid, "collected", &format!("{}; {} bytes; SHA-256 {sha}; source: {}; method: {}", T.g("KINDS").s(it.kind), data.len(), or(&it.source), or(&it.method)))?;
    get(&eid, true)
}
fn iso(ts: f64) -> String {
    strftime("%Y-%m-%dT%H:%M:%S", ts)
}
const UNICODE: Style = Style { ascii: false, ..PLAIN };
fn pretty(v: &Value) -> Vec<u8> {
    dumps_with(v, Style { item: ",", indent: 2, ..UNICODE }).into_bytes()
}
/// Collect evidence about an incident from what AVT holds.
fn collect(incident: &Value, kind: &Value) -> R {
    let kind = kind.as_str().unwrap_or("");
    if !matches!(kind, "incident_logs" | "incident_record" | "ai_analysis") {
        bail!("Choose log lines, incident record or AVT's analysis.");
    }
    let id = int(incident).map_err(|_| Ex::value("Choose an incident."))?;
    if q1!("SELECT 1 FROM incidents WHERE id=?", id)?.is_none() {
        bail!("There is no incident {id}.");
    }
    let i = core::inc(id)?;
    let a = q1!("SELECT name, source FROM assets WHERE id=?", i.g("asset_id"))?;
    let (dev, demo) = a.as_ref().map_or(("unknown device", false), |a| (a.s("name"), a.s("source") == "demo"));
    let item = |title: String, file: String, mime: &str, text: String, source: String, method: &str, origin: &'static str| Item { title, kind, incident: json!(id), filename: file, mime: mime.into(), description: text, source, method: method.into(), origin };
    match kind {
        "incident_logs" => {
            let rows = q!("SELECT id, ts, sev, src, msg FROM logs WHERE asset_id=? AND ts>=? ORDER BY id LIMIT 5000", i.g("asset_id"), i.f("ts") - 3600.0)?;
            if rows.is_empty() {
                bail!("AVT holds no log lines for this device around the incident.");
            }
            let sim = rows.iter().filter(|r| r.s("src") == "sim").count();
            let line = |r: &Value| dumps_with(&json!({"log_id": r.g("id"), "time": iso(r.f("ts")), "epoch": r.g("ts"), "severity": r.g("sev"), "source": r.g("src"), "device": dev, "message": r.g("msg")}), UNICODE);
            let body = rows.iter().map(line).collect::<Vec<_>>().join("\n");
            store(body.as_bytes(), item(format!("Log lines of {dev} for incident #{id}"), format!("incident{id}_{}_logs.jsonl", safe_name(dev)), "application/x-ndjson",
                format!("{} log line(s) from one hour before the incident until collection, exactly as AVT stored them.", rows.len()), format!("AVT log store, device {dev}"),
                "Exported from the AVT database by query on device and time; one JSON object per line.", if demo || sim * 2 > rows.len() { "simulated" } else { "recorded" }))
        }
        "incident_record" => {
            let mut r = i.clone();
            r.put("device", dev);
            store(&pretty(&r), item(format!("Incident #{id} record: {}", i.s("title")), format!("incident{id}_record.json"), "application/json", "The incident as AVT recorded it: rule, MITRE mapping, saved evidence lines, actions and notes.".into(), "AVT incident store".into(),
                "Exported from the AVT database.", if demo { "simulated" } else { "recorded" }))
        }
        _ => store(&pretty(&twin::analyze(id)?), item(format!("AVT analysis of incident #{id}"), format!("incident{id}_analysis.json"), "application/json",
            "AI-generated analysis: hypotheses, confidence and recommendations. It is an interpretation, not evidence of fact.".into(), "AVT analysis engine".into(), "Generated by AVT's explainable investigation engine at collection time.", "ai")),
    }
}
fn upload(d: &Value) -> R {
    let raw = or_s(d.g("data"));
    let body = if raw.starts_with("data:") && cut(&raw, 100).contains(',') { raw.split_once(',').unwrap().1 } else { &raw };
    let strict = body.len() % 4 == 0 && rx!(r"\A[A-Za-z0-9+/]*={0,2}\z").is_match(body);
    let data = unb64(body).ok().filter(|_| strict).ok_or_else(|| Ex::value("The file could not be read. Try again."))?;
    let title = if d.t("title") { d.s("title").into() } else { d.or_str("name", "Uploaded file") };
    store(&data, Item { title, kind: "upload", incident: d.g("incident_id").clone(), filename: d.or_str("name", "upload.bin"), mime: d.or_str("mime", "application/octet-stream"), description: d.str_or("description", ""),
        source: d.or_str("source", "Added by an investigator"), method: d.or_str("method", "Uploaded through the AVT evidence page"), origin: "manual" })
}

// ------------------------------------------------------------------ reading and checking
fn ev(eid: &str) -> R {
    q1!("SELECT * FROM evidence WHERE eid=?", eid)?.ok_or_else(|| Ex::value(format!("There is no evidence {eid}.")))
}
fn integrity(ev: &Value) -> R {
    let f = path_of(ev);
    if !f.exists() {
        return Ok(json!({"state": "missing", "ok": false, "text": "The stored file is missing.", "now": null}));
    }
    let sha = sha256(std::fs::read(f)?);
    Ok(if sha != ev.s("sha256") {
        json!({"state": "tampered", "ok": false, "text": "The file has changed since it was collected: its SHA-256 no longer matches.", "now": sha})
    } else {
        json!({"state": "intact", "ok": true, "text": "The file matches the SHA-256 recorded at collection.", "now": sha})
    })
}
fn custody_of(eid: &str) -> R<Vec<Value>> {
    q!("SELECT seq,ts,actor,role,ip,action,detail,hash FROM custody WHERE eid=? ORDER BY seq", eid)
}
fn get(eid: &str, quiet: bool) -> R {
    let mut e = ev(eid)?;
    let it = integrity(&e)?;
    if !quiet {
        log(eid, "viewed", &format!("integrity {}", it.s("state")))?;
    }
    let kind = T.g("KINDS").str_or(e.s("kind"), e.s("kind"));
    e.merge(&json!({"integrity": it, "custody": custody_of(eid)?, "kind_text": kind}));
    Ok(e)
}
fn verify(eid: &Value) -> R {
    let items = if truthy(eid) { vec![ev(&pystr(eid))?] } else { q!("SELECT * FROM evidence ORDER BY n")? };
    let (mut res, mut good) = (vec![], true);
    for e in items {
        let it = integrity(&e)?;
        good &= it.t("ok");
        res.push(json!({"eid": e.g("eid"), "title": e.g("title"), "state": it.g("state"), "text": it.g("text")}));
        let more = if it.t("ok") { String::new() } else { format!(" Recorded {}, found {}.", e.s("sha256"), it.or_str("now", "no file")) };
        log(e.s("eid"), "verified", &format!("{}: {}{more}", it.s("state"), it.s("text")))?;
    }
    let led = ledger_check()?;
    Ok(json!({"items": res, "ok": good && led.t("ok"), "ledger": led, "checked_at": now()}))
}
fn items(d: &Value) -> R {
    let lim = if d.t("limit") { int(d.g("limit"))?.clamp(1, 200) } else { 50 };
    let off = if d.t("offset") { int(d.g("offset"))?.max(0) } else { 0 };
    let (mut w, mut ints, mut text) = (vec![], None, None);
    if d.t("incident") {
        w.push("incident_id=?");
        ints = Some(int(d.g("incident"))?);
    }
    if d.t("kind") {
        w.push("kind=?");
        text = Some(pystr(d.g("kind")));
    }
    let args = || ints.iter().map(|i| i.bind()).chain(text.iter().map(|t| t.bind()));
    let cond = if w.is_empty() { String::new() } else { format!(" WHERE {}", w.join(" AND ")) };
    let total = db::count(&format!("SELECT COUNT(*) n FROM evidence{cond}"), args().collect())?;
    let mut rows = db::query(&format!("SELECT * FROM evidence{cond} ORDER BY n DESC LIMIT ? OFFSET ?"), args().chain([lim.bind(), off.bind()]).collect())?;
    for r in &mut rows {
        let eid = r.s("eid").to_string();
        let last = q1!("SELECT detail FROM custody WHERE eid=? AND action='verified' ORDER BY seq DESC LIMIT 1", eid)?;
        r.put("last_check", last.map_or("not checked".into(), |l| l.s("detail").split(':').next().unwrap().to_string()));
        r.put("events", qn!("SELECT COUNT(*) n FROM custody WHERE eid=?", eid)?);
    }
    let led = ledger_check()?;
    Ok(json!({"items": rows, "total": total, "limit": lim, "offset": off, "ledger": {"ok": led.g("ok"), "rows": led.g("rows"), "head": led.g("head"), "why": led.g("why")}, "incidents": q!("SELECT id,title,status FROM incidents ORDER BY id DESC LIMIT 60")?}))
}
fn note(eid: &Value, text: &Value) -> R {
    let eid = pystr(eid);
    ev(&eid)?;
    let t = or_s(text);
    if t.trim().is_empty() {
        bail!("Write the note first.");
    }
    log(&eid, "note", cut(t.trim(), 500))?;
    get(&eid, true)
}

// ------------------------------------------------------------------ exports
fn stored(eid: &str) -> R<(Value, Value)> {
    let e = ev(eid)?;
    let it = integrity(&e)?;
    if it.s("state") == "missing" {
        bail!("The stored file is missing.");
    }
    Ok((e, it))
}
fn download(eid: &str) -> R<Reply> {
    let (e, it) = stored(eid)?;
    log(eid, "exported", &format!("original file downloaded; integrity {}", it.s("state")))?;
    Ok(Reply::bytes(std::fs::read(path_of(&e))?, "application/octet-stream").with("Content-Disposition", format!("attachment; filename=\"{}_{}\"", e.s("eid"), e.s("filename"))))
}
fn package(eid: &str) -> R<Reply> {
    let (e, it) = stored(eid)?;
    log(eid, "exported", &format!("evidence package (zip) downloaded; integrity {}", it.s("state")))?;
    let (led, name) = (ledger_check()?, e.s("filename"));
    let mut man = json!({});
    for k in ["eid", "incident_id", "kind", "title", "description", "source", "method", "origin", "is_ai", "filename", "mime", "size", "sha256", "collected_by"] {
        man.put(k, e.g(k).clone());
    }
    man.merge(&json!({"collected_at": iso(e.f("collected_at")), "integrity_at_export": it.g("state"), "ledger_head": led.g("head"), "ledger_ok": led.g("ok")}));
    let custody: Vec<Value> = custody_of(eid)?.into_iter().map(|mut r| {
        let t = iso(r.f("ts"));
        r.put("time", t);
        r
    }).collect();
    let readme = format!("Evidence {}\r\n\r\nThe original file is in the folder 'original'. Check that it was not changed:\r\n  Windows:  certutil -hashfile \"original\\{name}\" SHA256\r\n  Linux/macOS:  sha256sum \"original/{name}\"\r\nThe result must be:\r\n  {}\r\n\r\ncustody.json lists every action on this evidence. Each row's hash covers the row before it.\r\nLedger head when exported: {}\r\n{}",
        e.s("eid"), e.s("sha256"), led.s("head"), if e.t("is_ai") { "This item is AI-generated analysis, not evidence of fact.\r\n" } else { "" });
    let zip = zip_files(&[(format!("original/{name}"), std::fs::read(path_of(&e))?), ("manifest.json".into(), dumps_indent(&man, 2).into_bytes()), ("custody.json".into(), dumps_indent(&custody.into(), 2).into_bytes()), ("README.txt".into(), readme.into_bytes())])?;
    Ok(Reply::bytes(zip, "application/zip").with("Content-Disposition", format!("attachment; filename=\"{}_package.zip\"", e.s("eid"))))
}
/// A zip archive with these files, compressed
pub fn zip_files(files: &[(String, Vec<u8>)]) -> R<Vec<u8>> {
    let bad = |e: zip::result::ZipError| Ex::runtime(e.to_string());
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(vec![]));
    let opt = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for (name, data) in files {
        z.start_file(name.as_str(), opt).map_err(bad)?;
        z.write_all(data)?;
    }
    Ok(z.finish().map_err(bad)?.into_inner())
}
fn section(ev: &Value) -> R<String> {
    let (it, e) = (integrity(ev)?, |k: &str| esc(&or_s(ev.g(k))));
    let rows: String = custody_of(ev.s("eid"))?.iter().map(|r| format!("<tr><td>{}</td><td>{}</td><td>{} ({}, {})</td><td>{}</td><td>{}</td><td class=mono>{}&hellip;</td></tr>", r.i("seq"), iso(r.f("ts")), esc(r.s("actor")), esc(r.s("role")), esc(r.s("ip")), esc(r.s("action")), esc(r.s("detail")), cut(r.s("hash"), 16))).collect();
    Ok(format!("<section><h3>{} &mdash; {}</h3><table class=kv><tr><th>Type</th><td>{}</td></tr><tr><th>Origin</th><td>{}</td></tr><tr><th>Collected</th><td>{} by {}</td></tr><tr><th>Source</th><td>{}</td></tr><tr><th>Method</th><td>{}</td></tr><tr><th>File</th><td>{}, {} bytes</td></tr><tr><th>SHA-256</th><td class=mono>{}</td></tr><tr><th>Integrity now</th><td class={}>{}: {}</td></tr></table><h4>Custody history</h4><table><tr><th>#</th><th>Time</th><th>Who</th><th>Action</th><th>Detail</th><th>Row hash</th></tr>{rows}</table></section>",
        e("eid"), e("title"), esc(&T.g("KINDS").str_or(ev.s("kind"), ev.s("kind"))), e("origin"), iso(ev.f("collected_at")), e("collected_by"), e("source"), e("method"), e("filename"), commas(ev.i("size")), ev.s("sha256"), if it.t("ok") { "ok" } else { "bad" }, esc(it.s("state")), esc(it.s("text"))))
}
/// Printable chain-of-custody report for one incident or one evidence item.
fn report(t: &str) -> R<String> {
    let (evs, head) = if t.to_uppercase().starts_with("EV-") {
        (vec![ev(t)?], format!("Evidence {}", esc(t)))
    } else {
        let id = t.parse::<i64>().ok().filter(|_| is_digits(t)).filter(|i| q1!("SELECT 1 FROM incidents WHERE id=?", *i).is_ok_and(|r| r.is_some())).ok_or_else(|| Ex::value(format!("There is no incident {t}.")))?;
        (q!("SELECT * FROM evidence WHERE incident_id=? ORDER BY n", id)?, format!("Incident #{id}: {}", esc(core::inc(id)?.s("title"))))
    };
    for e in &evs {
        log(e.s("eid"), "exported", "listed in a chain-of-custody report")?;
    }
    let (led, (actor, role, _), org) = (ledger_check()?, who(), esc(&or_s(plus::get().g("org"))));
    let table = |l: &[&Value]| -> R<String> {
        let out = l.iter().map(|e| section(e)).collect::<R<String>>()?;
        Ok(if out.is_empty() { "<p>None.</p>".into() } else { out })
    };
    let (ai, orig): (Vec<&Value>, Vec<&Value>) = evs.iter().partition(|e| e.t("is_ai"));
    let sim = if evs.iter().any(|e| e.s("origin") == "simulated") { "<p class=warn>Some items come from <b>simulated (demo) data</b>. They are not evidence from a real network.</p>" } else { "" };
    Ok(format!("<!doctype html><html lang=en><head><meta charset=utf-8><title>Chain of custody - {head}</title><style>
body{{font:14px/1.5 system-ui,Segoe UI,sans-serif;color:#111;max-width:60rem;margin:2rem auto;padding:0 1rem}}h1{{font-size:1.4rem}}h2{{margin-top:2rem;border-bottom:2px solid #222}}
table{{border-collapse:collapse;width:100%;margin:.4rem 0 1rem}}th,td{{border:1px solid #bbb;padding:.3rem .45rem;text-align:left;vertical-align:top;font-size:12px}}th{{background:#f1f1f1}}
.kv th{{width:9rem}}.mono{{font-family:Consolas,monospace;word-break:break-all}}.ok{{color:#05683a;font-weight:600}}.bad{{color:#b00020;font-weight:700}}.warn{{background:#fff4d6;border:1px solid #d9a300;padding:.5rem .7rem}}
@media print{{button{{display:none}}}}</style></head><body><button data-print>Print or save as PDF</button><script src=\"/js/print.js\"></script>
<h1>Chain-of-custody report</h1><p>{org}<br>{head}<br>Generated {} by {} ({}) with AVT {}</p>
{sim}
<h2>Ledger</h2><p class={}>{}</p><p>Rows: {}. Ledger head hash: <span class=mono>{}</span></p>
<p>Write the head hash down outside AVT. If it is ever found again in a later report, the ledger up to that point was not rewritten.</p>
<p>Investigator names are as entered in AVT; AVT has no user accounts.</p>
<h2>Original evidence ({})</h2>{}
<h2>AI-generated analysis ({})</h2><p>These are interpretations made by AVT. They are not evidence of fact and are kept apart from the original evidence.</p>{}
</body></html>", iso(now()), esc(&actor), esc(&role), esc(plus::VERSION), if led.t("ok") { "ok" } else { "bad" }, esc(led.s("why")), led.i("rows"), led.s("head"), orig.len(), table(&orig)?, ai.len(), table(&ai)?))
}

pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x"]) || s.len() < 3 {
        return Ok(None);
    }
    let arg = s.get(3).copied().filter(|a| !a.is_empty());
    match (m, s[2], arg) {
        ("GET", "ev", Some(a)) => ok(get(a, false)?),
        ("GET", "ev", None) => ok(items(d)?),
        ("GET", "evfile", Some(a)) => ok(download(a)?),
        ("GET", "evpkg", Some(a)) => ok(package(a)?),
        ("GET", "evreport", Some(a)) => ok(Reply::bytes(report(a)?, "text/html")),
        ("GET", "evledger", _) => ok(ledger_check()?),
        ("POST", "evcollect", _) => ok(collect(d.g("incident_id"), d.g("kind"))?),
        ("POST", "evupload", _) => ok(upload(d)?),
        ("POST", "evnote", _) => ok(note(d.g("eid"), d.g("text"))?),
        ("POST", "evverify", _) => ok(verify(d.g("eid"))?),
        _ => Ok(None),
    }
}
