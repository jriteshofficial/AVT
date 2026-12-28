//! avt_backup.py: encrypted backups with verified restoration. The archive (a consistent database copy, evidence files, vault
//! keyring, ingest key and a manifest of hashes) is encrypted in 1 MiB chunks with AES-256-GCM; the key comes from a
//! passphrase with scrypt. Each chunk is bound to its index and a "last chunk" flag. The file format is the Python version's.
use crate::evidence::zip_files;
use crate::http::{Reply, Routed, ok};
use crate::py::*;
use crate::{auth, bail, db, evidence, os, plus, vault};
use aes_gcm::aead::{Aead, Payload};
use sha2::Digest;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

const MAGIC: &[u8] = b"AVTBK2\n";
const CHUNK: usize = 1 << 20;
const EXTRA: [&str; 2] = [".avt_keys", ".ingest_key"];
static DBFILE: LazyLock<PathBuf> = LazyLock::new(|| db::DB_DIR.join(db::DB_PATH.file_name().unwrap_or_default()));
static EVDIR: LazyLock<PathBuf> = LazyLock::new(|| db::env("AVT_EVIDENCE_DIR").map_or_else(|| db::DB_DIR.join("evidence"), PathBuf::from));
pub static DIR: LazyLock<PathBuf> = LazyLock::new(|| db::env("AVT_BACKUP_DIR").map_or_else(|| db::DB_DIR.join("backups"), PathBuf::from));

fn long_enough(pw: &str) -> R<()> {
    if pw.chars().count() < 12 {
        bail!("Use a backup passphrase of at least 12 characters. Keep it somewhere safe: without it the backup cannot be opened.");
    }
    Ok(())
}
/// A folder of its own that is removed afterwards
struct Temp(PathBuf);
impl Temp {
    fn new(prefix: &str) -> R<Temp> {
        let d = std::env::temp_dir().join(format!("{prefix}{}", token_hex(8)));
        os::private_dir(&d)?;
        Ok(Temp(d))
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn files_in(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() { files_in(&p, out) } else { out.push(p) }
    }
}
fn build_zip() -> R<(Vec<u8>, Value)> {
    let tmp = Temp::new("avtbk_")?;
    let copy = tmp.0.join("avt.db");
    {
        // a consistent copy of the live database, safe while AVT is running
        let (from, mut to) = (db::lock(), rusqlite::Connection::open(&copy)?);
        rusqlite::backup::Backup::new(&from, &mut to)?.step(-1)?;
    }
    let mut files = vec![("avt.db".to_string(), std::fs::read(&copy)?)];
    for n in EXTRA {
        let f = db::DB_DIR.join(n);
        if f.exists() {
            files.push((format!("config/{n}"), std::fs::read(f)?));
        }
    }
    let mut ev = vec![];
    files_in(&EVDIR, &mut ev);
    ev.sort();
    for f in ev {
        files.push((format!("evidence/{}", os::slashes(f.strip_prefix(&*EVDIR).unwrap())), std::fs::read(&f)?));
    }
    let list: Map<String, Value> = files.iter().map(|(n, b)| (n.clone(), json!({"sha256": sha256(b), "size": b.len()}))).collect();
    let man = json!({"format": "AVT backup 2", "version": plus::VERSION, "created": now(), "host_db": DBFILE.file_name().unwrap_or_default().to_string_lossy(), "files": list, "checks": checks(&copy)?});
    files.push(("manifest.json".into(), dumps_indent(&man, 1).into_bytes()));
    Ok((zip_files(&files)?, man))
}
fn nonce(prefix: &[u8], i: u32) -> R<aes_gcm::Nonce<aes_gcm::aead::consts::U12>> {
    aes_gcm::Nonce::try_from(&[prefix, &i.to_be_bytes()].concat()[..]).map_err(|_| Ex::value("Nonce must be between 8 and 128 bytes"))
}
fn bound(head: &[u8], i: u32, last: bool) -> Vec<u8> {
    [head, &i.to_be_bytes(), &[last as u8]].concat()
}
fn encrypt(data: &[u8], pw: &str) -> R<Vec<u8>> {
    let (salt, prefix, n, r, p) = (token_bytes(16), token_bytes(8), 1u64 << 17, 8, 1);
    let hdr = dumps(&json!({"kdf": "scrypt", "salt": b64(&salt), "prefix": b64(&prefix), "chunk": CHUNK, "n": n, "r": r, "p": p}));
    long_enough(pw)?;
    let (key, hh) = (vault::cipher(&auth::scrypt_hash(pw.as_bytes(), &salt, n, r, p)?)?, sha2::Sha256::digest(&hdr));
    let mut out = [MAGIC, &(hdr.len() as u32).to_be_bytes(), hdr.as_bytes()].concat();
    let parts: Vec<&[u8]> = if data.is_empty() { vec![data] } else { data.chunks(CHUNK).collect() };
    for (i, part) in parts.iter().enumerate() {
        let (i, last) = (i as u32, i + 1 == parts.len());
        let ct = key.encrypt(&nonce(&prefix, i)?, Payload { msg: part, aad: &bound(&hh, i, last) }).map_err(|_| Ex::other("OverflowError", "Data or associated data too long."))?;
        out.extend((ct.len() as u32).to_be_bytes());
        out.push(last as u8);
        out.extend(ct);
    }
    Ok(out)
}
fn decrypt(blob: &[u8], pw: &str) -> R<Vec<u8>> {
    let short = || Ex::value("The backup file is incomplete or has extra data: it was truncated or changed.");
    let mut b = blob.strip_prefix(MAGIC).ok_or_else(|| Ex::value("This is not an AVT backup file."))?;
    fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (a, rest) = b.split_at_checked(n)?;
        *b = rest;
        Some(a)
    }
    let size = |b: &[u8]| u32::from_be_bytes(b[..4].try_into().unwrap()) as usize;
    let n = size(take(&mut b, 4).ok_or_else(short)?);
    let hdr = take(&mut b, n).ok_or_else(short)?;
    let h: Value = serde_json::from_slice(hdr)?;
    let hh = sha2::Sha256::digest(hdr);
    long_enough(pw)?;
    if h.i("n") > 1 << 20 || h.i("r") > 64 || h.i("p") > 16 {
        bail!("Invalid parameter combination for n, r, p, maxmem.");
    }
    let key = vault::cipher(&auth::scrypt_hash(pw.as_bytes(), &unb64(h.s("salt"))?, h.i("n") as u64, h.i("r") as u32, h.i("p") as u32)?)?;
    let (prefix, mut out, mut i, mut done) = (unb64(h.s("prefix"))?, vec![], 0u32, false);
    while !b.is_empty() && !done {
        let head = take(&mut b, 5).ok_or_else(short)?;
        let (n, last) = (size(head), head[4] != 0);
        let ct = take(&mut b, n).unwrap_or(&[]);
        let part = key.decrypt(&nonce(&prefix, i)?, Payload { msg: ct, aad: &bound(&hh, i, last) });
        out.extend(part.map_err(|_| Ex::value(format!("Wrong passphrase, or the backup file was changed or damaged{}.", if i > 0 { format!(" (chunk {i})") } else { String::new() })))?);
        i += 1;
        done = last;
    }
    if !done || !b.is_empty() {
        return Err(short());
    }
    Ok(out)
}
/// Integrity of a database file that is not the live one: SQLite's own check and both hash chains
fn checks(path: &Path) -> R {
    let c = rusqlite::Connection::open(path)?;
    let rows = |sql: &str| db::rows(&c, sql, vec![]);
    let tables: Vec<String> = rows("SELECT name FROM sqlite_master WHERE type='table'")?.iter().map(|r| r.s("name").into()).collect();
    let has = |t: &str| tables.iter().any(|n| n == t);
    let mut res = json!({"sqlite": rows("PRAGMA integrity_check")?.first().map_or(Value::Null, |r| r.g("integrity_check").clone()), "tables": tables.len()});
    let chain = |table: &str, genesis: String, hash: fn(&str, &Value) -> String| -> R {
        let (mut prev, mut n, mut good) = (genesis, 0, true);
        for r in rows(&format!("SELECT * FROM {table} ORDER BY seq"))? {
            n += 1;
            if r.s("prev") != prev || hash(&prev, &r) != r.s("hash") {
                good = false;
                break;
            }
            prev = r.s("hash").into();
        }
        Ok(json!({"ok": good, "rows": n, "head": prev}))
    };
    if has("audit_log") {
        res.put("audit_log", chain("audit_log", auth::GENESIS.into(), |p, r| auth::ahash(p, r.i("seq"), r))?);
    }
    if has("custody") {
        res.put("custody", chain("custody", evidence::genesis(), evidence::hash_of)?);
    }
    let mut n = json!({});
    for t in ["users", "incidents", "assets", "evidence", "logs"].into_iter().filter(|t| has(t)) {
        n.put(t, rows(&format!("SELECT COUNT(*) n FROM {t}"))?[0].g("n").clone());
    }
    if truthy(&n) {
        res.put("rows", n);
    }
    Ok(res)
}
/// Write an encrypted backup into the backups folder. Returns its name, size and the checks it contains.
pub fn create(pw: &str, label: &str) -> R {
    long_enough(pw)?; // the passphrase rule first, before any work
    let (data, man) = build_zip()?;
    let blob = encrypt(&data, pw)?;
    std::fs::create_dir_all(&*DIR)?;
    let tag: String = label.to_lowercase().chars().filter(|c| c.is_alphanumeric()).take(20).collect();
    let name = format!("{}{}.avtbk", strftime("avt-backup-%Y%m%d-%H%M%S", now()), if label.is_empty() { String::new() } else { format!("-{tag}") });
    let f = DIR.join(&name);
    std::fs::write(&f, &blob)?;
    os::owner_only(&f);
    Ok(json!({"name": name, "size": blob.len(), "files": man.g("files").as_object().unwrap().len(), "sha256": sha256(&blob), "checks": man.g("checks")}))
}
struct Opened {
    files: Vec<(String, Vec<u8>)>,
    man: Value,
    bad: Vec<String>,
    extra: Vec<String>,
}
fn open(blob: &[u8], pw: &str) -> R<Opened> {
    let broken = |e: zip::result::ZipError| Ex::other("BadZipFile", e.to_string());
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(decrypt(blob, pw)?)).map_err(broken)?;
    let (mut files, mut man) = (vec![], None);
    for i in 0..z.len() {
        let mut f = z.by_index(i).map_err(broken)?;
        let (name, mut b) = (f.name().map_err(broken)?.into_owned(), vec![]);
        f.read_to_end(&mut b)?;
        if name == "manifest.json" { man = Some(serde_json::from_slice::<Value>(&b)?) } else { files.push((name, b)) }
    }
    let man = man.ok_or_else(|| Ex::key("There is no item named 'manifest.json' in the archive"))?;
    let mut bad = vec![];
    for (n, i) in man.need("files")?.as_object().into_iter().flatten() {
        let (_, b) = files.iter().find(|f| f.0 == *n).ok_or_else(|| Ex::key(&format!("There is no item named '{n}' in the archive")))?;
        if sha256(b) != i.s("sha256") {
            bad.push(n.clone());
        }
    }
    let extra = files.iter().map(|f| f.0.clone()).filter(|n| !man.g("files").has(n)).collect();
    Ok(Opened { files, man, bad, extra })
}
fn chain_ok(c: &Value, k: &str) -> bool {
    !c.has(k) || c.g(k).t("ok")
}
pub fn verify(blob: &[u8], pw: &str) -> R {
    let o = open(blob, pw)?;
    let tmp = Temp::new("avtvf_")?;
    let f = tmp.0.join("avt.db");
    std::fs::write(&f, &o.files.iter().find(|f| f.0 == "avt.db").ok_or_else(|| Ex::key("avt.db"))?.1)?;
    let c = checks(&f)?;
    let good = o.bad.is_empty() && o.extra.is_empty() && c.s("sqlite") == "ok" && chain_ok(&c, "audit_log") && chain_ok(&c, "custody");
    let same = c.g("audit_log").g("head") == o.man.g("checks").g("audit_log").g("head");
    Ok(json!({"ok": good, "created": o.man.g("created"), "version": o.man.str_or("version", ""), "files": o.man.g("files").as_object().unwrap().len(), "changed_files": o.bad, "unexpected_files": o.extra, "checks": c, "same_as_when_made": same}))
}
fn renamed(p: &Path, end: &str) -> PathBuf {
    let mut n = p.file_name().unwrap_or_default().to_os_string();
    n.push(end);
    p.with_file_name(n)
}
/// Console only. AVT must be stopped. Keeps the current data next to it, then verifies what was written.
pub fn restore(path: &str, pw: &str) -> R {
    let blob = std::fs::read(path)?;
    let v = verify(&blob, pw)?;
    if !v.t("ok") {
        bail!("The backup did not pass verification; nothing was changed. {}", cut(&dumps(&v), 400));
    }
    let (o, stamp) = (open(&blob, pw)?, format!(".pre-restore-{}", strftime("%Y%m%d-%H%M%S", now())));
    let mut plan = vec![];
    for (n, b) in o.files.iter().filter(|f| o.man.g("files").has(&f.0)) {
        let to = if n == "avt.db" {
            DBFILE.clone()
        } else if let Some(c) = n.strip_prefix("config/").filter(|c| EXTRA.contains(c)) {
            db::DB_DIR.join(c)
        } else if let Some(e) = n.strip_prefix("evidence/") {
            if Path::new(e).components().any(|c| !matches!(c, std::path::Component::Normal(_))) {
                bail!("Unsafe path in backup: {n}"); // no writing outside the evidence folder
            }
            EVDIR.join(e)
        } else {
            continue;
        };
        plan.push((to, b));
    }
    let mut moved: Vec<PathBuf> = vec![];
    for f in [DBFILE.clone(), renamed(&DBFILE, "-wal"), renamed(&DBFILE, "-shm"), EVDIR.clone(), db::DB_DIR.join(".avt_keys")] {
        if f.exists() && (!f.ends_with(".avt_keys") || plan.iter().any(|p| p.0 == f)) {
            if let Err(e) = std::fs::rename(&f, renamed(&f, &stamp)) {
                for f in &moved {
                    let _ = std::fs::rename(renamed(f, &stamp), f); // all or nothing
                }
                return Err(e.into());
            }
            moved.push(f);
        }
    }
    for (to, b) in &plan {
        std::fs::create_dir_all(to.parent().unwrap())?;
        std::fs::write(to, b)?;
        if to.ends_with(".avt_keys") {
            os::owner_only(to);
        }
    }
    let after = checks(&DBFILE)?;
    let good = plan.iter().all(|(to, b)| std::fs::read(to).is_ok_and(|w| w == **b));
    Ok(json!({"ok": good && after.s("sqlite") == "ok", "restored_files": o.man.g("files").as_object().unwrap().len(), "kept_previous_as": stamp, "checks": after}))
}
fn listing() -> R {
    std::fs::create_dir_all(&*DIR)?;
    let mut l: Vec<PathBuf> = std::fs::read_dir(&*DIR)?.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "avtbk")).collect();
    l.sort();
    l.reverse();
    let mut out = vec![];
    for p in l.iter().take(50) {
        let m = p.metadata()?;
        out.push(json!({"name": p.file_name().unwrap().to_string_lossy(), "size": m.len(), "ts": m.modified()?.duration_since(std::time::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())}));
    }
    Ok(json!({"folder": DIR.to_string_lossy(), "crypto": true, "backups": out}))
}
fn file(name: &str) -> R<(PathBuf, String)> {
    let name = Path::new(name).file_name().and_then(|n| n.to_str()).unwrap_or(""); // never a path to another folder
    let f = DIR.join(name);
    if !name.ends_with(".avtbk") || name == ".avtbk" || !f.exists() {
        bail!("No such backup.");
    }
    Ok((f, name.into()))
}
pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x"]) || s.len() < 3 {
        return Ok(None);
    }
    let pw = d.str_or("passphrase", "");
    match (m, s[2]) {
        ("GET", "backups") => ok(listing()?),
        ("POST", "backup") => {
            let r = create(&pw, &d.str_or("label", ""))?;
            auth::audit("backup.created", r.s("name"), "ok", json!({"size": r.g("size"), "files": r.g("files")}))?;
            ok(r)
        }
        ("POST", "backupverify") => {
            let (f, name) = file(&pystr(d.g("name")))?;
            let r = verify(&std::fs::read(f)?, &pw);
            match &r {
                Ok(r) => drop(auth::audit("backup.verified", &name, if r.t("ok") { "ok" } else { "failed" }, json!({"files": r.g("files")}))?),
                Err(e) if e.is_value() => drop(auth::audit("backup.verified", &name, "failed", json!({"why": cut(&e.msg, 100)}))?),
                Err(_) => {}
            }
            ok(r?)
        }
        ("GET", "backupfile") if s.len() > 3 => {
            let (f, name) = file(s[3])?;
            auth::audit("backup.downloaded", &name, "ok", json!({}))?;
            ok(Reply::bytes(std::fs::read(f)?, "application/octet-stream").with("Content-Disposition", format!("attachment; filename=\"{name}\"")))
        }
        _ => Ok(None),
    }
}
