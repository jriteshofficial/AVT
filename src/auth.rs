//! avt_auth.py: accounts, sessions, e-mail verification, admin approval, two-step sign-in, the default-deny permission map
//! and the tamper-evident security audit log.
use crate::http::{Refusal, Reply, Req, Routed, ctx, ok};
use crate::py::*;
use crate::{bail, core, db, q, q1, qn, rx, x};
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/auth.json")).unwrap());
static SETUP_FILE: LazyLock<PathBuf> = LazyLock::new(|| db::DB_DIR.join(".setup_code"));
const COOKIE: &str = "avt_sid";
const IDLE: f64 = 2.0 * 3600.0; // session idle timeout
const ABSOLUTE: f64 = 12.0 * 3600.0; // and maximum age
const VERIFY_TTL: f64 = 24.0 * 3600.0;
const RESET_TTL: f64 = 30.0 * 60.0;
const INVITE_TTL: f64 = 72.0 * 3600.0;
const MFA_TTL: f64 = 5.0 * 60.0;
const RECOVER_TTL: f64 = 3600.0;
const LOCK_AFTER: i64 = 5; // wrong passwords before an account is locked
const LOCK_FOR: f64 = 15.0 * 60.0;
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Per address: sign-ins per 5 minutes, registrations and e-mail requests per hour. A test lab may raise these; they cannot be switched off.
fn limit(k: &str) -> usize {
    let n = match k {
        "login" => 20,
        "reg" => 10,
        _ => 5,
    };
    db::env(&format!("AVT_LIMIT_{}", k.to_uppercase())).and_then(|v| int_str(&v).ok()).unwrap_or(n).max(1) as usize
}

// ------------------------------------------------------------------ roles and permissions
pub struct Role {
    pub label: String,
    pub rank: i64,
    pub perms: BTreeSet<String>,
}
pub static ROLES: LazyLock<Vec<(String, Role)>> = LazyLock::new(|| {
    let role = |(k, v): (&String, &Value)| (k.clone(), Role { label: pystr(&v[0]), rank: v[1].as_i64().unwrap(), perms: v[2].as_array().unwrap().iter().map(pystr).collect() });
    T.g("ROLES").as_object().unwrap().iter().map(role).collect()
});
pub fn role(k: &str) -> Option<&'static Role> {
    ROLES.iter().find(|(n, _)| n == k).map(|(_, r)| r)
}
pub fn role_label(k: &str) -> &'static str {
    role(k).map_or("No role", |r| &r.label)
}
fn rank(k: &str) -> i64 {
    role(k).map_or(0, |r| r.rank)
}
fn requestable(k: &str) -> bool {
    T.arr("REQUESTABLE").iter().any(|r| r.as_str() == Some(k))
}
pub fn has_perm(p: &str, u: &Value) -> bool {
    !u.t("_mfa_setup") && role(u.s("role")).is_some_and(|r| r.perms.contains(p))
}
pub fn has(p: &str) -> bool {
    cur().is_some_and(|u| has_perm(p, &u))
}
/// The signed-in user of this request.
pub fn cur() -> Option<Arc<Value>> {
    ctx(|c| c.user.clone())
}
fn me_or_none() -> Value {
    cur().map_or(json!({}), |u| (*u).clone())
}

// ------------------------------------------------------------------ storage
pub fn init() -> R<()> {
    db::script("
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, uid TEXT UNIQUE, name TEXT, username TEXT UNIQUE COLLATE NOCASE, email TEXT UNIQUE COLLATE NOCASE,
  org TEXT, requested_role TEXT, role TEXT, status TEXT, email_verified REAL, pw TEXT, pw_changed REAL, mfa_secret TEXT DEFAULT '', mfa_on INTEGER DEFAULT 0,
  mfa_last INTEGER DEFAULT 0, failed INTEGER DEFAULT 0, locked_until REAL DEFAULT 0, created REAL, last_login REAL, approved_by TEXT, approved_at REAL, note TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS auth_tokens(hash TEXT PRIMARY KEY, uid TEXT, kind TEXT, created REAL, expires REAL, used REAL, extra TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, pub TEXT UNIQUE, uid TEXT, created REAL, last REAL, expires REAL, ip TEXT, ua TEXT, csrf TEXT,
  revoked REAL, reason TEXT DEFAULT '', mfa INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS role_history(id INTEGER PRIMARY KEY, ts REAL, uid TEXT, old TEXT, new TEXT, by_uid TEXT, by_name TEXT, reason TEXT);
CREATE TABLE IF NOT EXISTS mfa_recovery(id INTEGER PRIMARY KEY, uid TEXT, hash TEXT, created REAL, used REAL);
CREATE TABLE IF NOT EXISTS audit_log(seq INTEGER PRIMARY KEY, event_id TEXT UNIQUE, ts REAL, actor_uid TEXT, actor TEXT, role TEXT, ip TEXT, session TEXT,
  action TEXT, target TEXT, result TEXT, meta TEXT, prev TEXT, hash TEXT);
CREATE INDEX IF NOT EXISTS audit_log_action ON audit_log(action);
CREATE INDEX IF NOT EXISTS audit_log_target ON audit_log(target);
CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS role_history_no_update BEFORE UPDATE ON role_history BEGIN SELECT RAISE(ABORT, 'role history is append-only'); END;
CREATE TRIGGER IF NOT EXISTS role_history_no_delete BEFORE DELETE ON role_history BEGIN SELECT RAISE(ABORT, 'role history is append-only'); END;
")?;
    let _ = db::script("ALTER TABLE audit ADD COLUMN actor TEXT DEFAULT ''"); // already there
    Ok(())
}
pub fn policy() -> Value {
    let open = db::env("AVT_SIGNUPS").is_none_or(|v| v != "off"); // until an administrator chooses in the settings
    let mut p = json!({"mfa_required": ["super_admin", "admin"], "registration_open": open});
    if let Ok(Some(r)) = q1!("SELECT v FROM settings WHERE k='auth_policy'") {
        p.merge(&loads_or(r.s("v"), json!({})));
    }
    p
}
fn mfa_required(role: &str) -> bool {
    policy().arr("mfa_required").iter().any(|r| r.as_str() == Some(role))
}
/// True once the first Super Administrator exists.
fn set_up() -> R<bool> {
    Ok(q1!("SELECT 1 FROM users WHERE role='super_admin' AND status='ACTIVE' LIMIT 1")?.is_some())
}
/// Whether requests need a signed-in user: always, unless AVT runs with --no-login and has no accounts. If the database cannot tell, they do.
pub fn enabled() -> bool {
    !core::no_login() || set_up().unwrap_or(true)
}

// ------------------------------------------------------------------ password hashing
pub fn scrypt_hash(pw: &[u8], salt: &[u8], n: u64, r: u32, p: u32) -> R<Vec<u8>> {
    let bad = |_| Ex::value("Invalid parameter combination for n, r, p, maxmem.");
    if !n.is_power_of_two() || n < 2 {
        bail!("n must be a power of 2.");
    }
    let mut out = vec![0u8; 32];
    scrypt::scrypt(pw, salt, &scrypt::Params::new(n.trailing_zeros() as u8, r, p).map_err(|_| Ex::value("Invalid parameter combination for n, r, p, maxmem."))?, &mut out).map_err(|e| bad(e.to_string()))?;
    Ok(out)
}
fn hash_pw(pw: &str) -> R<String> {
    let salt = token_bytes(16);
    Ok(format!("scrypt$32768$8$1${}${}", hex(&salt), hex(&scrypt_hash(pw.as_bytes(), &salt, 1 << 15, 8, 1)?)))
}
fn check_pw(pw: &str, stored: &str) -> bool {
    let go = || -> R<bool> {
        let k: Vec<&str> = stored.split('$').collect();
        let part = |i: usize| k.get(i).copied().ok_or_else(Ex::index);
        Ok(match k[0] {
            "scrypt" => same(hex(&scrypt_hash(pw.as_bytes(), &unhex(part(4)?)?, int_str(part(1)?)? as u64, int_str(part(2)?)? as u32, int_str(part(3)?)? as u32)?).as_bytes(), part(5)?.as_bytes()),
            "pbkdf2" => {
                let mut d = [0u8; 32];
                pbkdf2::pbkdf2_hmac::<sha2::Sha256>(pw.as_bytes(), &unhex(part(2)?)?, int_str(part(1)?)? as u32, &mut d);
                same(hex(&d).as_bytes(), part(3)?.as_bytes())
            }
            _ => false,
        })
    };
    go().unwrap_or(false)
}
/// Spends the same time as a real check, so a wrong e-mail address cannot be told apart by timing.
fn dummy_check(pw: &str) {
    static DUMMY: LazyLock<String> = LazyLock::new(|| hash_pw(&token_hex(8)).unwrap_or_default());
    check_pw(pw, &DUMMY);
}
fn pw_problem(pw: &str, personal: &[&str]) -> Option<&'static str> {
    let (n, low) = (pw.chars().count(), pw.to_lowercase());
    let common = |s: &str| T.arr("COMMON").iter().any(|c| c.as_str() == Some(s));
    if n < 12 {
        return Some("Use at least 12 characters.");
    }
    if n > 128 {
        return Some("Use at most 128 characters.");
    }
    if common(&low) || common(&rx!(r"[\d!@#$%^&*._-]+$").replace(&low, "")) {
        return Some("This password is too common.");
    }
    if pw.chars().collect::<BTreeSet<_>>().len() < 5 {
        return Some("Use more different characters.");
    }
    for v in personal {
        let v = v.to_lowercase();
        let v = v.split('@').next().unwrap_or("");
        if v.chars().count() >= 4 && low.contains(v) {
            return Some("Do not put your name, username or e-mail in the password.");
        }
    }
    None
}
fn pw_check(pw: &str, u: &Value) -> R<()> {
    pw_problem(pw, &[u.s("name"), u.s("username"), u.s("email")]).map_or(Ok(()), |p| Err(Ex::value(p)))
}

// ------------------------------------------------------------------ TOTP (RFC 6238)
fn b32encode(b: &[u8]) -> String {
    const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bits: String = b.iter().map(|c| format!("{c:08b}")).collect();
    bits.as_bytes().chunks(5).map(|c| A[u8::from_str_radix(&format!("{:0<5}", std::str::from_utf8(c).unwrap()), 2).unwrap() as usize] as char).collect()
}
fn b32decode(s: &str) -> Vec<u8> {
    let (mut out, mut acc, mut n) = (vec![], 0u32, 0);
    for c in s.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => continue,
        };
        acc = (acc << 5 | v as u32) & 0xfff;
        n += 5;
        if n >= 8 {
            n -= 8;
            out.push((acc >> n) as u8);
        }
    }
    out
}
pub fn hmac_sha1(key: &[u8], msg: &[u8]) -> Vec<u8> {
    use hmac::{KeyInit, Mac};
    let mut m = hmac::Hmac::<sha1::Sha1>::new_from_slice(key).unwrap();
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    use hmac::{KeyInit, Mac};
    let mut m = hmac::Hmac::<sha2::Sha256>::new_from_slice(key).unwrap();
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}
fn totp(secret: &str, counter: i64) -> String {
    let d = hmac_sha1(&b32decode(secret), &(counter as u64).to_be_bytes());
    let o = (d[19] & 15) as usize;
    format!("{:06}", (u32::from_be_bytes(d[o..o + 4].try_into().unwrap()) & 0x7fffffff) % 1_000_000)
}
/// Reads vault values and the two formats of AVT 4.0.0 (f1: Fernet with .avt_secret, p0: plain).
pub fn unseal_mfa(s: &str) -> R<String> {
    if let Some(t) = s.strip_prefix("f1:") {
        return crate::vault::fernet_decrypt(&std::fs::read_to_string(db::DB_DIR.join(".avt_secret"))?, t);
    }
    match s.strip_prefix("p0:") {
        Some(t) => Ok(t.into()),
        None => crate::vault::unseal("mfa.secret", s),
    }
}
/// Accepts the code for now and one step either side; never the same step twice (replay).
fn totp_check(u: &Value, code: &Value) -> R<bool> {
    let code = rx!(r"\D").replace_all(&if truthy(code) { pystr(code) } else { String::new() }, "").into_owned();
    if code.chars().count() != 6 || !u.t("mfa_secret") {
        return Ok(false);
    }
    let (sec, t) = (unseal_mfa(u.s("mfa_secret"))?, (now() / 30.0) as i64);
    for c in t - 1..=t + 1 {
        if c > u.i("mfa_last") && same(totp(&sec, c).as_bytes(), code.as_bytes()) {
            x!("UPDATE users SET mfa_last=? WHERE uid=?", c, u.s("uid"))?;
            return Ok(true);
        }
    }
    Ok(false)
}

// ------------------------------------------------------------------ audit log (hash chained, append-only)
pub fn ahash(prev: &str, seq: i64, row: &Value) -> String {
    let mut t = format!("{prev}|{seq}");
    for k in ["event_id", "ts", "actor_uid", "actor", "role", "ip", "session", "action", "target", "result", "meta"] {
        t.push('|');
        t += &pystr(row.g(k));
    }
    sha256(t)
}
/// Writes one entry. `actor` None means the signed-in user; an empty object means "anonymous".
pub fn audit_as(action: &str, target: &str, result: &str, meta: Value, actor: Option<&Value>) -> R<String> {
    let u = actor.cloned().unwrap_or_else(me_or_none);
    let meta: Map<String, Value> = meta.as_object().into_iter().flatten().map(|(k, v)| (k.clone(), if rx!(i "pass|token|secret|code|csrf|cookie|key").is_match(k) { json!("[hidden]") } else { v.clone() })).collect(); // never write secrets to the log
    let (ip, spub) = ctx(|c| (c.ip.clone(), c.spub.clone()));
    let row = json!({"event_id": format!("AE-{}", token_hex(8)), "ts": round(now(), 6), "actor_uid": u.s("uid"), "actor": u.or_str("username", "anonymous"), "role": u.s("role"), "ip": if ip.is_empty() { "local" } else { &ip },
        "session": spub, "action": action, "target": cut(target, 120), "result": result, "meta": cut(&dumps_sorted(&meta.into()), 2000)});
    let _l = db::lock();
    let last = q1!("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")?;
    let (prev, seq) = last.as_ref().map_or((GENESIS, 1), |l| (l.s("hash"), l.i("seq") + 1));
    x!("INSERT INTO audit_log(seq,event_id,ts,actor_uid,actor,role,ip,session,action,target,result,meta,prev,hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        seq, row.g("event_id"), row.g("ts"), row.g("actor_uid"), row.g("actor"), row.g("role"), row.g("ip"), row.g("session"), row.g("action"), row.g("target"), row.g("result"), row.g("meta"), prev, ahash(prev, seq, &row))?;
    Ok(row.s("event_id").into())
}
pub fn audit(action: &str, target: &str, result: &str, meta: Value) -> R<String> {
    audit_as(action, target, result, meta, None)
}
pub fn console_actor() -> Value {
    json!({"uid": "console", "username": "console", "role": "system"})
}
pub fn audit_check() -> R {
    let (mut prev, mut n) = (GENESIS.to_string(), 0);
    for r in q!("SELECT * FROM audit_log ORDER BY seq")? {
        n += 1;
        if r.s("prev") != prev || ahash(&prev, r.i("seq"), &r) != r.s("hash") {
            return Ok(json!({"ok": false, "rows": n, "broken_at": r.g("seq")}));
        }
        prev = r.s("hash").into();
    }
    Ok(json!({"ok": true, "rows": n, "head": prev}))
}

// ------------------------------------------------------------------ e-mail links and one-time tokens
/// Never built from the request's Host header (that would allow link poisoning).
pub fn public_url() -> String {
    if let Some(u) = db::env("AVT_PUBLIC_URL") {
        return u.trim_end_matches('/').into();
    }
    let c = core::cfg();
    format!("http://{}:{}", if matches!(c.host.as_str(), "127.0.0.1" | "localhost" | "0.0.0.0") { "localhost" } else { &c.host }, c.port)
}
fn send_mail(to: &str, subject: &str, body: &str, kind: &str) -> R<()> {
    let st = crate::mail::send(to, subject, body, kind)?;
    audit(&format!("email.{st}"), to, "ok", json!({"kind": kind, "via": crate::mail::mode()}))?;
    Ok(())
}
fn new_token(uid: &str, kind: &str, ttl: f64) -> R<String> {
    let t = token_urlsafe(32);
    x!("UPDATE auth_tokens SET used=? WHERE uid=? AND kind=? AND used IS NULL", now(), uid, kind)?; // only the newest link of a kind works
    x!("INSERT INTO auth_tokens(hash,uid,kind,created,expires,used,extra) VALUES(?,?,?,?,?,NULL,?)", sha256(&t), uid, kind, now(), now() + ttl, "")?;
    Ok(t)
}
fn find_token(d: &Value, key: &str, kind: &str) -> R<Option<Value>> {
    q1!("SELECT * FROM auth_tokens WHERE hash=? AND kind=?", sha256(d.str_or(key, "")), kind)
}
fn use_token(d: &Value, kind: &str) -> R {
    let r = q1!("SELECT * FROM auth_tokens WHERE hash=? AND kind=?", sha256(d.or_str("token", "")), kind)?.ok_or_else(|| Ex::value("This link is not valid."))?;
    if r.t("used") {
        bail!("This link was already used. Ask for a new one.");
    }
    if r.f("expires") < now() {
        bail!("This link has expired. Ask for a new one.");
    }
    if crate::xn!("UPDATE auth_tokens SET used=? WHERE hash=? AND used IS NULL AND expires>=?", now(), r.g("hash"), now())? != 1 {
        bail!("This link is no longer valid.");
    }
    Ok(r)
}

// ------------------------------------------------------------------ users
pub fn user(uid: &str) -> R<Option<Value>> {
    q1!("SELECT * FROM users WHERE uid=?", uid)
}
fn by_login(l: &str) -> R<Option<Value>> {
    q1!("SELECT * FROM users WHERE email=? OR username=?", l, l)
}
fn need_user(uid: &str) -> R {
    user(uid)?.ok_or_else(|| Ex::typ("'NoneType' object is not subscriptable"))
}
fn public(u: &Value, full: bool) -> Value {
    let mut d = json!({"uid": u.g("uid"), "name": u.g("name"), "username": u.g("username"), "email": u.g("email"), "org": u.s("org"), "role": u.s("role"), "role_label": role_label(u.s("role")), "requested_role": u.s("requested_role"),
        "status": u.g("status"), "email_verified": u.t("email_verified"), "mfa": u.t("mfa_on"), "created": u.g("created"), "last_login": u.g("last_login")});
    if full {
        d.merge(&json!({"approved_by": u.s("approved_by"), "approved_at": u.g("approved_at"), "note": u.s("note"), "locked": u.f("locked_until") > now()}));
    }
    d
}
fn clean(d: &Value, k: &str, n: usize, rx: Option<&regex::Regex>, need: bool) -> R<String> {
    let v = cut(rx!(r"\s+").replace_all(&d.or_str(k, ""), " ").trim(), n).to_string();
    if need && v.is_empty() {
        bail!("Please fill in: {}.", k.replace('_', " "));
    }
    if !v.is_empty() && rx.is_some_and(|r| !r.is_match(&v)) {
        bail!("This {} is not valid.", k.replace('_', " "));
    }
    Ok(v)
}
fn role_change(uid: &str, old: &str, new: &str, by: &Value, reason: &str) -> R<()> {
    x!("INSERT INTO role_history(ts,uid,old,new,by_uid,by_name,reason) VALUES(?,?,?,?,?,?,?)", now(), uid, old, new, by.g("uid"), by.g("username"), cut(reason, 200))?;
    Ok(())
}
/// None when the e-mail address already has an account; the caller answers generically so accounts cannot be discovered.
fn create_user(d: &Value, status: &str, role: Option<&str>, verified: bool, by: Option<&Value>) -> R<Option<Value>> {
    let name = clean(d, "name", 80, None, true)?;
    let username = clean(d, "username", 32, Some(rx!(r"\A[A-Za-z0-9._-]{3,32}\z")), true)?;
    let email = clean(d, "email", 254, Some(rx!(r#"\A[^@\s<>"']{1,64}@[A-Za-z0-9.-]{1,180}\.[A-Za-z]{2,24}\z"#)), true)?.to_lowercase();
    let pw = d.or_str("password", "");
    if status != "INVITED" {
        if pw != d.str_or("confirm", &pw) {
            bail!("The two passwords are not the same.");
        }
        if let Some(p) = pw_problem(&pw, &[&name, &username, &email]) {
            bail!("{p}");
        }
    }
    if by_login(&username)?.is_some() {
        bail!("This username is taken.");
    }
    if by_login(&email)?.is_some() {
        return Ok(None);
    }
    let (req, uid) = (d.or_str("requested_role", "viewer"), format!("U-{}", token_hex(4).to_uppercase()));
    let org = clean(d, "org", 80, None, false)?;
    let hash = if pw.is_empty() { String::new() } else { hash_pw(&pw)? };
    x!("INSERT INTO users(uid,name,username,email,org,requested_role,role,status,email_verified,pw,pw_changed,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        uid, name, username, email, org, if requestable(&req) { &req } else { "viewer" }, role, status, verified.then(now), hash, now(), now())?;
    if let Some(r) = role {
        role_change(&uid, "", r, by.unwrap_or(&json!({"uid": "system", "username": "setup"})), "initial")?;
    }
    user(&uid)
}

// ------------------------------------------------------------------ sessions
fn cookie(tok: &str) -> String {
    let sec = if db::env("AVT_COOKIE_SECURE").as_deref() == Some("1") { "; Secure" } else { "" };
    format!("{COOKIE}={tok}; Path=/; HttpOnly; SameSite=Strict{sec}; Max-Age={}", if tok.is_empty() { 0 } else { ABSOLUTE as i64 })
}
fn start_session(u: &Value, ip: &str, ua: &str, mfa: bool) -> R<String> {
    let (tok, spub, csrf) = (token_urlsafe(32), format!("S-{}", token_hex(5)), token_urlsafe(24));
    x!("INSERT INTO sessions(id,pub,uid,created,last,expires,ip,ua,csrf,revoked,mfa) VALUES(?,?,?,?,?,?,?,?,?,NULL,?)", sha256(&tok), spub, u.g("uid"), now(), now(), now() + ABSOLUTE, ip, cut(ua, 160), csrf, mfa)?;
    x!("UPDATE users SET last_login=?, failed=0, locked_until=0 WHERE uid=?", now(), u.g("uid"))?;
    ctx(|c| c.spub = spub);
    Ok(tok)
}
fn revoke_all(uid: &str, reason: &str) -> R<()> {
    x!("UPDATE sessions SET revoked=?, reason=? WHERE revoked IS NULL AND uid=?", now(), reason, uid)?;
    Ok(())
}
fn revoke_others(uid: &str, spub: &str, reason: &str) -> R<()> {
    x!("UPDATE sessions SET revoked=?, reason=? WHERE revoked IS NULL AND uid=? AND pub!=?", now(), reason, uid, spub)?;
    Ok(())
}
/// The user behind the session cookie, and the session row. A session without a user has ended.
pub fn session_user(h: &Req) -> R<(Option<Value>, Option<Value>)> {
    let tok = h.h("Cookie").split(';').find_map(|p| p.trim().split_once('=').filter(|(k, _)| *k == COOKIE).map(|(_, v)| v)).unwrap_or("");
    if tok.is_empty() {
        return Ok((None, None));
    }
    let Some(s) = q1!("SELECT * FROM sessions WHERE id=?", sha256(tok))? else { return Ok((None, None)) };
    if s.t("revoked") || s.f("expires") < now() || s.f("last") + IDLE < now() {
        return Ok((None, Some(s)));
    }
    let Some(mut u) = user(s.s("uid"))?.filter(|u| u.s("status") == "ACTIVE" && role(u.s("role")).is_some()) else {
        x!("UPDATE sessions SET revoked=?, reason=? WHERE revoked IS NULL AND id=?", now(), "account no longer active", s.g("id"))?;
        return Ok((None, Some(s)));
    };
    if now() - s.f("last") > 30.0 {
        x!("UPDATE sessions SET last=? WHERE id=?", now(), s.g("id"))?;
    }
    if !u.t("mfa_on") && mfa_required(u.s("role")) {
        u.put("_mfa_setup", true); // policy: must enrol two-step sign-in before doing anything else
    }
    Ok((Some(u), Some(s)))
}

pub fn rate(key: &str, n: usize, per: f64) -> bool {
    static RL: LazyLock<Mutex<HashMap<String, Vec<f64>>>> = LazyLock::new(Default::default);
    let mut all = RL.lock().unwrap();
    let t = all.entry(key.into()).or_default();
    t.retain(|v| now() - v < per);
    let free = t.len() < n;
    if free {
        t.push(now());
    }
    free
}

// ------------------------------------------------------------------ permission map: every API path -> one permission (default deny)
/// The one permission this request needs. Anything not listed needs system.admin.
fn need(m: &str, p: &str) -> String {
    let s: Vec<&str> = p.trim_matches('/').split('/').collect();
    let w = if m == "GET" { 0 } else { 1 };
    let get = m == "GET";
    let entry = |t: &Value| t[w].as_str().unwrap_or("system.admin").to_string();
    let fixed = match p {
        "/api/stream" | "/api/state" => "dashboard.view",
        "/api/config" => "settings.view", // the ingest key in it is hidden without settings.manage
        _ if s.starts_with(&["api", "report"]) => "reports.view",
        "/api/ingest" | "/api/sim/toggle" => "settings.manage",
        _ if s.starts_with(&["api", "assets"]) => if get { "network.view" } else { "assets.manage" },
        "/api/simulate" => "lab.run",
        _ if m == "POST" && s.starts_with(&["api", "incidents"]) && s.len() == 4 && matches!(s[3], "action" | "note") => "incidents.update", // containment is checked again in action()
        "/api/ask" => "ai.use",
        _ => "",
    };
    if !fixed.is_empty() {
        return fixed.into();
    }
    if s.starts_with(&["api", "v1"]) && s.len() >= 3 {
        for k in [s[2..s.len().min(4)].join("/"), s[2].into()] {
            if T.g("V1_MAP").has(&k) {
                return entry(T.g("V1_MAP").g(&k));
            }
        }
    }
    if s.starts_with(&["api", "x", "evolve"]) {
        return if get { "threat_intelligence.view" } else {
            match s.get(3).copied().unwrap_or("") {
                "sync" | "source" => "intel.manage",
                "match" | "reco" => "intel.review",
                "software" => "assets.manage",
                _ => "system.admin",
            }
        }.into();
    }
    if s.starts_with(&["api", "x"]) && s.len() >= 3 && T.g("X_MAP").has(s[2]) {
        return entry(T.g("X_MAP").g(s[2]));
    }
    "system.admin".into()
}

pub fn guard(h: &Req, m: &str, p: &str) -> R<Refusal> {
    ctx(|c| {
        c.user = None;
        c.spub.clear();
        c.ip = h.ip.clone();
        c.forbid = false;
    });
    if !enabled() || !p.starts_with("/api/") {
        return Ok(None); // pages and /assets are handled before this
    }
    let (u, s) = session_user(h)?;
    if let (Some(u), Some(s)) = (&u, &s) {
        ctx(|c| {
            c.user = Some(Arc::new(u.clone()));
            c.spub = s.s("pub").into();
        });
    }
    let account = p.strip_prefix("/api/auth/");
    let open = |k: &str| T.arr("AUTH_OPEN").iter().any(|o| o.as_str() == Some(k));
    if account.is_some_and(|r| open(r.split('/').next().unwrap_or(""))) {
        return Ok(None);
    }
    if m == "POST" && (matches!(p, "/api/ingest" | "/api/x/wifi") && same(h.h("X-Ingest-Key").as_bytes(), core::ingest_key().as_bytes()) || p.starts_with("/api/x/hubin/") || p.starts_with("/api/x/connin/")) {
        return Ok(None); // machine keys; the routes check the tokens of the last two
    }
    if crate::oncall::open_path(h, m, p) {
        return Ok(None); // signed-token links and webhooks: verified in the route itself
    }
    let Some(u) = u else {
        audit_as("auth.denied", p, "denied", json!({"method": m, "why": if s.is_none() { "not signed in" } else { "session ended" }}), Some(&json!({})))?;
        return Ok(Some((401, if s.is_none() { "Please sign in." } else { "Your session has ended. Please sign in again." }.into())));
    };
    if m != "GET" && !same(h.h("X-AVT-CSRF").as_bytes(), s.unwrap_or_default().s("csrf").as_bytes()) {
        audit("auth.csrf_denied", p, "denied", json!({"method": m}))?;
        return Ok(Some((403, "Refused: missing security token. Reload the page.".into())));
    }
    if account.is_some() {
        return Ok(None); // account and admin routes check their own permissions
    }
    if u.t("_mfa_setup") {
        audit("access.denied", p, "denied", json!({"method": m, "why": "MFA setup required"}))?;
        return Ok(Some((403, "Your role requires two-step sign-in. Set it up under My account first.".into())));
    }
    let n = need(m, p);
    let r = role(u.s("role")).unwrap();
    if !r.perms.contains(&n) {
        audit("access.denied", p, "denied", json!({"method": m, "needs": n}))?;
        return Ok(Some((403, format!("Your role ({}) does not have permission for this ({n}).", r.label))));
    }
    Ok(None)
}

// ------------------------------------------------------------------ account routes
pub fn forbid<X>(msg: impl Into<String>) -> R<X> {
    ctx(|c| c.forbid = true);
    Err(Ex::perm(msg))
}
pub fn require(p: &str) -> R<()> {
    if has(p) {
        return Ok(());
    }
    audit("access.denied", &ctx(|c| c.path.clone()), "denied", json!({"needs": p}))?;
    forbid(format!("Your role does not have permission for this ({p})."))
}
fn deny<X>(action: &str, target: &str, why: &str, meta: Value) -> R<X> {
    let mut meta = meta;
    meta.put("why", why);
    audit(action, target, "denied", meta)?;
    forbid(why)
}
fn say(msg: &str) -> R {
    Ok(json!({"ok": true, "message": msg}))
}
fn login_fail(u: Option<&Value>, why: &str, login: &str) -> R<()> {
    let none = json!({});
    let a = u.unwrap_or(&none);
    audit_as("auth.login", if a.t("uid") { a.s("uid") } else { cut(login, 60) }, "failed", json!({"why": why}), Some(a))?;
    if let Some(u) = u {
        let f = u.i("failed") + 1;
        x!("UPDATE users SET failed=?, locked_until=? WHERE uid=?", f, if f >= LOCK_AFTER { now() + LOCK_FOR } else { u.f("locked_until") }, u.g("uid"))?;
        if f >= LOCK_AFTER {
            audit_as("auth.locked", u.s("uid"), "ok", json!({"minutes": 15}), Some(u))?;
            crate::sec::login_locked(u.s("username"), &ctx(|c| c.ip.clone()))?;
        }
    }
    Ok(())
}
type SignIn = R<(Value, Option<String>)>;

fn login(d: &Value, ip: &str, ua: &str) -> SignIn {
    let lg = if d.t("login") { d.str_or("login", "") } else { d.str_or("email", "") };
    let (lg, pw) = (cut(lg.trim(), 254).to_string(), d.or_str("password", ""));
    if !rate(&format!("login:{ip}"), limit("login"), 300.0) {
        return Err(Ex::perm("Too many sign-in attempts from this address. Wait a few minutes."));
    }
    let u = if lg.is_empty() { None } else { by_login(&lg)? };
    let wrong = || Ex::perm("The e-mail/username or password is wrong.");
    if let Some(u) = u.as_ref().filter(|u| u.f("locked_until") > now()) {
        audit_as("auth.login", u.s("uid"), "denied", json!({"why": "locked"}), Some(u))?;
        return Err(Ex::perm("This account is locked for a few minutes after too many wrong passwords."));
    }
    let Some(u) = u.as_ref().filter(|u| u.t("pw")) else {
        dummy_check(&pw);
        login_fail(u.as_ref(), if u.is_none() { "unknown account" } else { "no password set" }, &lg)?;
        return Err(wrong());
    };
    if !check_pw(&pw, u.s("pw")) {
        login_fail(Some(u), "wrong password", &lg)?;
        return Err(wrong());
    }
    let st = u.s("status");
    if st != "ACTIVE" || role(u.s("role")).is_none() {
        audit_as("auth.login", u.s("uid"), "denied", json!({"why": st}), Some(u))?;
        return Err(Ex::perm(match st {
            "PENDING_EMAIL_VERIFICATION" => "Please confirm your e-mail address first. Use the link we sent you.".into(),
            "PENDING_APPROVAL" => "Your e-mail is confirmed. An administrator still has to approve your account.".into(),
            "NEEDS_INFO" => format!("An administrator asked for more information: {}", u.or_str("note", "please contact them.")),
            "SUSPENDED" => "This account is suspended.".into(),
            "REJECTED" => "This registration was not approved.".into(),
            _ => "This account cannot sign in.".to_string(),
        }));
    }
    if u.t("mfa_on") {
        let t = new_token(u.s("uid"), "mfa_login", MFA_TTL)?;
        audit_as("auth.login", u.s("uid"), "mfa_required", json!({}), Some(u))?;
        return Ok((json!({"mfa": true, "ticket": t}), None));
    }
    let tok = start_session(u, ip, ua, false)?;
    audit_as("auth.login", u.s("uid"), "ok", json!({"mfa": false}), Some(u))?;
    Ok((json!({"ok": true, "user": public(u, false)}), Some(tok)))
}

// ------------------------------------------------------------------ recovery codes (shown once, stored as scrypt hashes, single use)
fn rc_hash(code: &str, salt: &[u8]) -> R<String> {
    Ok(format!("{}${}", hex(salt), hex(&scrypt_hash(code.as_bytes(), salt, 1 << 14, 8, 1)?)))
}
/// 10 codes of 10 characters (about 49 bits each). Older codes stop working.
fn new_recovery_codes(uid: &str) -> R<Vec<String>> {
    let abc: Vec<char> = T.s("RC_ALPHA").chars().collect();
    let codes: Vec<String> = (0..10).map(|_| (0..10).map(|_| *choice(&abc)).collect()).collect();
    x!("DELETE FROM mfa_recovery WHERE uid=?", uid)?;
    for c in &codes {
        x!("INSERT INTO mfa_recovery(uid,hash,created,used) VALUES(?,?,?,NULL)", uid, rc_hash(c, &token_bytes(16))?, now())?;
    }
    Ok(codes.iter().map(|c| format!("{}-{}", &c[..5], &c[5..])).collect())
}
fn recovery_left(uid: &str) -> R<i64> {
    qn!("SELECT COUNT(*) n FROM mfa_recovery WHERE uid=? AND used IS NULL", uid)
}
fn use_recovery_code(u: &Value, code: &Value) -> R<bool> {
    let c = rx!(r"[^A-Z0-9]").replace_all(&pystr(code).to_uppercase(), "").into_owned();
    if c.len() != 10 {
        return Ok(false);
    }
    for r in q!("SELECT * FROM mfa_recovery WHERE uid=? AND used IS NULL", u.g("uid"))? {
        let salt = r.s("hash").split('$').next().unwrap_or("");
        if same(rc_hash(&c, &unhex(salt)?)?.as_bytes(), r.s("hash").as_bytes()) {
            x!("UPDATE mfa_recovery SET used=? WHERE id=? AND used IS NULL", now(), r.g("id"))?;
            return Ok(true);
        }
    }
    Ok(false)
}
fn mfa_login(d: &Value, ip: &str, ua: &str) -> SignIn {
    if !rate(&format!("mfa:{ip}"), limit("login"), 300.0) {
        return Err(Ex::perm("Too many attempts. Wait a few minutes."));
    }
    let r = find_token(d, "ticket", "mfa_login")?.filter(|r| !r.t("used") && r.f("expires") >= now()).ok_or_else(|| Ex::perm("The sign-in step expired. Start again."))?;
    let u = user(r.s("uid"))?.filter(|u| u.s("status") == "ACTIVE").ok_or_else(|| Ex::perm("This account cannot sign in."))?;
    let used_rc = d.t("recovery_code");
    if used_rc {
        if !use_recovery_code(&u, d.g("recovery_code"))? {
            login_fail(Some(&u), "wrong recovery code", u.s("username"))?;
            return Err(Ex::perm("That recovery code is not right or was already used."));
        }
    } else if !totp_check(&u, d.g("code"))? {
        login_fail(Some(&u), "wrong MFA code", u.s("username"))?;
        return Err(Ex::perm("That code is not right."));
    }
    if crate::xn!("UPDATE auth_tokens SET used=? WHERE hash=? AND used IS NULL AND expires>=?", now(), r.g("hash"), now())? != 1 {
        bail!("This link is no longer valid.");
    }
    let tok = start_session(&u, ip, ua, true)?;
    audit_as("auth.login", u.s("uid"), "ok", json!({"mfa": true, "recovery_code": used_rc}), Some(&u))?;
    let mut res = json!({"ok": true, "user": public(&u, false)});
    if used_rc {
        let left = recovery_left(u.s("uid"))?;
        res.put("recovery_left", left);
        audit_as("auth.recovery_code_used", u.s("uid"), "ok", json!({"left": left}), Some(&u))?;
        send_mail(u.s("email"), "AVT: a recovery code was used", &format!("Someone signed in to your account with a recovery code from {ip}. {left} code(s) are left.\nIf this was not you, contact your administrator now."), "recovery_used")?;
    }
    Ok((res, Some(tok)))
}

const GENERIC_REG: &str = "If this e-mail can be registered, we sent a confirmation link to it. Open it to continue.";

fn register(d: &Value, ip: &str) -> R {
    if !policy().t("registration_open") {
        return Err(Ex::perm("Self-registration is turned off. Ask an administrator for an invitation."));
    }
    if !rate(&format!("reg:{ip}"), limit("reg"), 3600.0) {
        return Err(Ex::perm("Too many registrations from this address. Try again later."));
    }
    if !d.t("terms") {
        bail!("Please accept the terms of use.");
    }
    let rr = d.or_str("requested_role", "viewer");
    if !requestable(&rr) {
        audit_as("auth.register", cut(&d.str_or("email", ""), 60), "denied", json!({"requested_role": cut(&rr, 30), "why": "privileged role requested at registration"}), Some(&json!({})))?;
        bail!("Privileged roles cannot be requested here. Choose one of the listed roles; an administrator decides.");
    }
    let Some(u) = create_user(d, "PENDING_EMAIL_VERIFICATION", None, false, None)? else {
        audit_as("auth.register", &clean(d, "email", 254, None, true)?.to_lowercase(), "duplicate", json!({}), Some(&json!({})))?;
        return say(GENERIC_REG);
    };
    let t = new_token(u.s("uid"), "verify", VERIFY_TTL)?;
    send_mail(u.s("email"), "Confirm your AVT account", &format!("Hello {},\n\nOpen this link to confirm your e-mail address (valid for 24 hours, works once):\n{}/login#verify={t}\n\nAfter that an administrator reviews your account.\nIf you did not register, ignore this message.", u.s("name"), public_url()), "verify")?;
    audit_as("auth.register", u.s("uid"), "ok", json!({"requested_role": u.g("requested_role")}), Some(&u))?;
    say(GENERIC_REG)
}
fn confirm_owner(u: &Value) -> R {
    if u.s("role") != "super_admin" || u.s("status") != "ACTIVE" {
        bail!("Only the administrator who set up AVT can request this message.");
    }
    if crate::mail::mode() == "outbox" {
        bail!("Configure SMTP, SendGrid or Resend in the e-mail settings first.");
    }
    if !rate(&format!("confirm-owner:{}", u.s("uid")), 3, 900.0) {
        bail!("Please wait before requesting another confirmation.");
    }
    let token = new_token(u.s("uid"), "owner_email", VERIFY_TTL)?;
    send_mail(u.s("email"), "Verify your AVT administrator email",
        &format!("Open the following link to verify your administrator email. It expires in 24 hours and works once.\n\n{}/login#owner={token}\n\nIgnore this email if you did not request it.", public_url()), "verify")?;
    say("Verification queued. Open the link in your inbox within 24 hours.")
}
fn verify(d: &Value) -> R {
    if d.t("owner") {
        let r = use_token(d, "owner_email")?;
        let u = need_user(r.s("uid"))?;
        if u.s("role") != "super_admin" || u.s("status") != "ACTIVE" {
            bail!("This link is no longer valid.");
        }
        x!("UPDATE users SET email_verified=? WHERE uid=?", now(), u.s("uid"))?;
        audit_as("auth.email_verified", u.s("uid"), "ok", json!({"method":"owner_link"}), Some(&u))?;
        return say("Administrator email verified. You can return to AVT.");
    }
    let r = use_token(d, "verify")?;
    let u = user(r.s("uid"))?.filter(|u| u.s("status") == "PENDING_EMAIL_VERIFICATION").ok_or_else(|| Ex::value("This link is not valid any more."))?;
    x!("UPDATE users SET email_verified=?, status='PENDING_APPROVAL' WHERE uid=?", now(), u.g("uid"))?;
    audit_as("auth.email_verified", u.s("uid"), "ok", json!({}), Some(&u))?;
    say("Your e-mail is confirmed. An administrator will now review your account; you can sign in once it is approved.")
}
fn resend(d: &Value, ip: &str) -> R {
    if !rate(&format!("resend:{ip}"), limit("mail"), 3600.0) {
        return Err(Ex::perm("Too many requests. Try again later."));
    }
    if let Some(u) = by_login(&d.str_or("email", "").trim().to_lowercase())?.filter(|u| u.s("status") == "PENDING_EMAIL_VERIFICATION") {
        let t = new_token(u.s("uid"), "verify", VERIFY_TTL)?;
        send_mail(u.s("email"), "Confirm your AVT account", &format!("Open this link to confirm your e-mail address (valid for 24 hours, works once):\n{}/login#verify={t}", public_url()), "verify")?;
    }
    say("If that account is waiting for confirmation, a new link is on its way.")
}
fn forgot(d: &Value, ip: &str) -> R {
    if !rate(&format!("forgot:{ip}"), limit("mail"), 3600.0) {
        return Err(Ex::perm("Too many requests. Try again later."));
    }
    match by_login(&d.str_or("email", "").trim().to_lowercase())?.filter(|u| matches!(u.s("status"), "ACTIVE" | "PENDING_APPROVAL") && u.t("pw") && u.t("email_verified")) {
        Some(u) => {
            let t = new_token(u.s("uid"), "reset", RESET_TTL)?;
            send_mail(u.s("email"), "Reset your AVT password", &format!("Open this link to choose a new password. It works once and expires in 30 minutes:\n{}/login#reset={t}\n\nIf you did not ask for this, ignore this message; your password stays the same.", public_url()), "reset")?;
            audit_as("auth.reset_requested", u.s("uid"), "ok", json!({}), Some(&u))?;
        }
        None => drop(audit_as("auth.reset_requested", cut(&d.str_or("email", ""), 60), "no_account", json!({}), Some(&json!({})))?),
    }
    say("If an account uses that e-mail, we sent a reset link. It expires in 30 minutes.")
}
/// The checks shared by the reset, invitation and recovery links: look at the new password first, only then use the link up.
fn token_password(d: &Value, kind: &str) -> R<(Value, String)> {
    let pw = d.str_or("password", "");
    if let Some(r) = find_token(d, "token", kind)? {
        if let Some(u) = user(r.s("uid"))? {
            pw_check(&pw, &u)?;
            if kind == "reset" && pw != d.str_or("confirm", &pw) {
                bail!("The two passwords are not the same.");
            }
        }
    }
    Ok((use_token(d, kind)?, pw))
}
fn reset(d: &Value) -> R {
    let (r, pw) = token_password(d, "reset")?;
    let u = need_user(r.s("uid"))?;
    x!("UPDATE users SET pw=?, pw_changed=?, failed=0, locked_until=0 WHERE uid=?", hash_pw(&pw)?, now(), u.g("uid"))?;
    revoke_all(u.s("uid"), "password reset")?;
    audit_as("auth.password_reset", u.s("uid"), "ok", json!({}), Some(&u))?;
    say("Your password was changed and every session was signed out. Sign in with the new password.")
}
fn invite_accept(d: &Value) -> R {
    let (r, pw) = token_password(d, "invite")?;
    let u = user(r.s("uid"))?.filter(|u| u.s("status") == "INVITED").ok_or_else(|| Ex::value("This invitation is not valid any more."))?;
    x!("UPDATE users SET pw=?, pw_changed=?, status='ACTIVE', email_verified=? WHERE uid=?", hash_pw(&pw)?, now(), now(), u.g("uid"))?;
    audit_as("auth.invite_accepted", u.s("uid"), "ok", json!({}), Some(&u))?;
    say("Your account is ready. Sign in now.")
}

/// Break-glass recovery, run on the AVT computer only (--recover-admin NAME). Every administrator is told by e-mail.
pub fn issue_recovery(login: &str) -> R<String> {
    let u = by_login(login)?.filter(|u| u.s("role") == "super_admin").ok_or_else(|| Ex::value("No Super Administrator with that username or e-mail."))?;
    let t = new_token(u.s("uid"), "recover", RECOVER_TTL)?;
    audit_as("auth.recovery_issued", u.s("uid"), "ok", json!({"source": "console on the AVT computer"}), Some(&console_actor()))?;
    for a in q!("SELECT email FROM users WHERE role IN ('super_admin','admin') AND status='ACTIVE'")? {
        send_mail(a.s("email"), "AVT: Super Administrator recovery started", &format!("Someone at the AVT computer started account recovery for {}. The link expires in one hour.\nIf nobody in your team did this, check who has access to that computer.", u.s("username")), "recovery_alert")?;
    }
    Ok(format!("{}/login#recover={t}", public_url()))
}
fn recover(d: &Value, ip: &str) -> R {
    if !rate(&format!("recover:{ip}"), 5, 600.0) {
        return Err(Ex::perm("Too many attempts. Wait ten minutes."));
    }
    let (r, pw) = token_password(d, "recover")?;
    let u = need_user(r.s("uid"))?;
    x!("UPDATE users SET pw=?, pw_changed=?, failed=0, locked_until=0, mfa_on=0, mfa_secret='', mfa_last=0, status='ACTIVE' WHERE uid=?", hash_pw(&pw)?, now(), u.g("uid"))?;
    x!("DELETE FROM mfa_recovery WHERE uid=?", u.g("uid"))?;
    revoke_all(u.s("uid"), "account recovered")?;
    audit_as("auth.recovered", u.s("uid"), "ok", json!({"mfa_reset": true}), Some(&u))?;
    say("The account is recovered. Sign in with the new password and set up two-step sign-in again.")
}
fn setup(d: &Value, ip: &str) -> R {
    if set_up()? {
        return Err(Ex::perm("Accounts are already set up."));
    }
    if !rate(&format!("setup:{ip}"), 5, 600.0) {
        return Err(Ex::perm("Too many attempts. Wait ten minutes."));
    }
    let st = q1!("SELECT v FROM settings WHERE k='setup_code'")?.map(|r| loads(r.s("v"))).transpose()?;
    let code = rx!(r"[\s-]").replace_all(&d.str_or("code", ""), "").to_uppercase();
    if !st.is_some_and(|s| !code.is_empty() && same(sha256(&code).as_bytes(), s.s("h").as_bytes()) && s.f("exp") >= now()) {
        audit_as("auth.setup", "super_admin", "denied", json!({"why": "wrong or expired setup code"}), Some(&json!({})))?;
        return Err(Ex::perm("The setup code is wrong or expired. Restart AVT to get a new one."));
    }
    let u = create_user(d, "ACTIVE", Some("super_admin"), false, None)?.ok_or_else(|| Ex::value("This e-mail is already used."))?;
    x!("DELETE FROM settings WHERE k='setup_code'")?;
    let _ = std::fs::remove_file(&*SETUP_FILE);
    audit_as("auth.setup", u.s("uid"), "ok", json!({"role": "super_admin"}), Some(&u))?;
    crate::sec::audit("Accounts turned on: Super Administrator created")?;
    if crate::mail::mode() != "outbox" && confirm_owner(&u).is_ok() {
        return say("Account ready. Check your inbox for a verification link, then sign in and set up your authenticator.");
    }
    say("The Super Administrator account is ready. Sign in now. Your role requires two-step sign-in, which you set up right after.")
}
/// One-time code that only the person with access to the AVT computer can read.
fn setup_code() -> R<Option<String>> {
    if set_up()? {
        return Ok(None);
    }
    let code = (0..4).map(|_| token_hex(2).to_uppercase()).collect::<Vec<_>>().join("-");
    x!("INSERT OR REPLACE INTO settings(k,v) VALUES('setup_code',?)", dumps(&json!({"h": sha256(code.replace('-', "")), "exp": now() + 86400.0})))?;
    if std::fs::write(&*SETUP_FILE, format!("{code}\n")).is_ok() {
        crate::os::owner_only(&SETUP_FILE);
    }
    Ok(Some(code))
}

// --- signed-in user
fn me(u: &Value) -> R {
    let spub = ctx(|c| c.spub.clone());
    let s = q1!("SELECT csrf, pub FROM sessions WHERE pub=?", spub)?;
    let setup = u.t("_mfa_setup");
    let perms: Vec<&String> = if setup { vec![] } else { role(u.s("role")).into_iter().flat_map(|r| &r.perms).collect() };
    let roles: Map<String, Value> = ROLES.iter().map(|(k, r)| (k.clone(), json!(r.label))).collect();
    Ok(json!({"accounts": true, "user": public(u, false), "perms": perms, "mfa_setup_required": setup, "csrf": s.map_or(json!(""), |s| s.g("csrf").clone()), "session": spub, "roles": roles, "mail": crate::mail::mode(),
        "mfa_required": mfa_required(u.s("role")), "recovery_left": recovery_left(u.s("uid"))?}))
}
fn change_password(u: &Value, d: &Value) -> R {
    if !check_pw(&d.str_or("current", ""), u.s("pw")) {
        audit("auth.password_change", u.s("uid"), "failed", json!({"why": "wrong current password"}))?;
        return Err(Ex::perm("The current password is wrong."));
    }
    let pw = d.str_or("password", "");
    pw_check(&pw, u)?;
    x!("UPDATE users SET pw=?, pw_changed=? WHERE uid=?", hash_pw(&pw)?, now(), u.g("uid"))?;
    revoke_others(u.s("uid"), &ctx(|c| c.spub.clone()), "password changed")?;
    audit("auth.password_change", u.s("uid"), "ok", json!({"other_sessions_signed_out": true}))?;
    say("Password changed. Your other sessions were signed out.")
}
fn profile(u: &Value, d: &Value) -> R {
    let (name, org) = (clean(d, "name", 80, None, true)?, clean(d, "org", 80, None, false)?);
    x!("UPDATE users SET name=?, org=? WHERE uid=?", name, org, u.g("uid"))?;
    audit("account.profile", u.s("uid"), "ok", json!({"fields": ["name", "org"]}))?;
    Ok(json!({"ok": true, "user": public(&need_user(u.s("uid"))?, false)}))
}
fn mfa_start(u: &Value) -> R {
    if u.t("mfa_on") {
        bail!("Two-step sign-in is already on.");
    }
    let sec = b32encode(&token_bytes(20));
    x!("UPDATE users SET mfa_secret=?, mfa_last=0 WHERE uid=?", crate::vault::seal("mfa.secret", &sec)?, u.g("uid"))?;
    audit("auth.mfa_enrol_started", u.s("uid"), "ok", json!({}))?;
    Ok(json!({"secret": sec, "uri": format!("otpauth://totp/{}?secret={sec}&issuer=AVT&digits=6&period=30", quote(&format!("AVT:{}", u.s("email")), "/")), "encrypted": true}))
}
fn mfa_confirm(u: &Value, d: &Value) -> R {
    let u = need_user(u.s("uid"))?;
    if u.t("mfa_on") || !u.t("mfa_secret") {
        bail!("Start the setup first.");
    }
    if !totp_check(&u, d.g("code"))? {
        audit("auth.mfa_enabled", u.s("uid"), "failed", json!({"why": "wrong code"}))?;
        bail!("That code is not right. Check the time on your phone and try again.");
    }
    x!("UPDATE users SET mfa_on=1 WHERE uid=?", u.g("uid"))?;
    x!("UPDATE sessions SET mfa=1 WHERE pub=?", ctx(|c| c.spub.clone()))?;
    let codes = new_recovery_codes(u.s("uid"))?;
    audit("auth.mfa_enabled", u.s("uid"), "ok", json!({"recovery_codes": codes.len()}))?;
    Ok(json!({"ok": true, "message": "Two-step sign-in is on. Save your recovery codes now: they are shown only once.", "recovery_codes": codes}))
}
fn both_factors(u: &Value, d: &Value, action: &str) -> R<()> {
    if check_pw(&d.str_or("password", ""), u.s("pw")) && totp_check(u, d.g("code"))? {
        return Ok(());
    }
    audit(action, u.s("uid"), "failed", json!({}))?;
    Err(Ex::perm("The password or code is wrong."))
}
fn mfa_new_codes(u: &Value, d: &Value) -> R {
    let u = need_user(u.s("uid"))?;
    if !u.t("mfa_on") {
        bail!("Turn on two-step sign-in first.");
    }
    both_factors(&u, d, "auth.recovery_codes_regenerated")?;
    let codes = new_recovery_codes(u.s("uid"))?;
    audit("auth.recovery_codes_regenerated", u.s("uid"), "ok", json!({"count": codes.len()}))?;
    Ok(json!({"ok": true, "recovery_codes": codes, "message": "New recovery codes. The old ones no longer work."}))
}
fn mfa_disable(u: &Value, d: &Value) -> R {
    let u = need_user(u.s("uid"))?;
    if mfa_required(u.s("role")) {
        return Err(Ex::perm("Your role requires two-step sign-in, so it cannot be turned off."));
    }
    both_factors(&u, d, "auth.mfa_disabled")?;
    x!("UPDATE users SET mfa_on=0, mfa_secret='' WHERE uid=?", u.g("uid"))?;
    x!("DELETE FROM mfa_recovery WHERE uid=?", u.g("uid"))?;
    audit("auth.mfa_disabled", u.s("uid"), "ok", json!({}))?;
    say("Two-step sign-in is off.")
}
fn sessions_of(uid: &str) -> R {
    let spub = ctx(|c| c.spub.clone());
    let row = |s: &Value| json!({"id": s.g("pub"), "created": s.g("created"), "last": s.g("last"), "ip": s.g("ip"), "ua": s.g("ua"), "current": s.s("pub") == spub, "mfa": s.t("mfa"),
        "state": if s.t("revoked") { "revoked" } else if s.f("expires") < now() || s.f("last") + IDLE < now() { "expired" } else { "active" }, "reason": s.s("reason")});
    Ok(q!("SELECT * FROM sessions WHERE uid=? ORDER BY last DESC LIMIT 30", uid)?.iter().map(row).collect())
}
fn logins_of(uid: &str) -> R {
    let row = |r: &Value| {
        let m = loads_or(r.s("meta"), json!({}));
        json!({"ts": r.g("ts"), "result": r.g("result"), "ip": r.g("ip"), "why": if m.has("why") { m.g("why").clone() } else { json!("") }, "mfa": m.g("mfa")})
    };
    Ok(q!("SELECT * FROM audit_log WHERE action='auth.login' AND target=? ORDER BY seq DESC LIMIT ?", uid, 30)?.iter().map(row).collect())
}

// --- administration
/// You may only act on accounts below your own rank, never on yourself.
fn can_manage(actor: &Value, target: &Value, action: &str) -> Option<String> {
    if target.g("uid") == actor.g("uid") {
        return Some("You cannot change your own role or status.".into());
    }
    if target.t("role") && rank(target.s("role")) >= rank(actor.s("role")) {
        return Some(format!("You cannot {action} an account with a role equal to or above your own."));
    }
    None
}
fn can_grant(actor: &Value, r: &str) -> Option<String> {
    let Some(new) = role(r) else { return Some("Unknown role.".into()) };
    if r == "super_admin" {
        return Some("The Super Administrator role is only created through the secure setup on the AVT computer.".into());
    }
    if new.rank >= rank(actor.s("role")) {
        return Some("You can only assign roles below your own.".into());
    }
    if !role(actor.s("role")).is_some_and(|a| new.perms.is_subset(&a.perms)) {
        return Some("That role has permissions you do not have.".into());
    }
    None
}
fn set_role(actor: &Value, t: &Value, role: &str, reason: &str) -> R<()> {
    x!("UPDATE users SET role=? WHERE uid=?", role, t.g("uid"))?;
    role_change(t.s("uid"), t.s("role"), role, actor, reason)
}
fn pick(rows: Vec<Value>, keys: &[&str]) -> Vec<Value> {
    rows.iter().map(|r| Value::Object(keys.iter().map(|k| (k.to_string(), r.g(k).clone())).collect())).collect()
}
fn admin_users(actor: &Value) -> R {
    require("users.view")?;
    let all = q!("SELECT * FROM users ORDER BY created DESC")?;
    let tally = |k: &str, v: &str| json!(all.iter().filter(|u| u.s(k) == v).count());
    let st: Map<String, Value> = T.arr("STATUSES").iter().map(|k| (pystr(k), tally("status", k.as_str().unwrap()))).collect();
    let by: Map<String, Value> = ROLES.iter().map(|(k, _)| (k.clone(), tally("role", k))).collect();
    let roles: Map<String, Value> = ROLES.iter().map(|(k, r)| (k.clone(), json!({"label": r.label, "rank": r.rank, "perms": r.perms}))).collect();
    Ok(json!({"users": all.iter().map(|u| public(u, true)).collect::<Vec<_>>(), "total": all.len(), "by_status": st, "unverified": all.iter().filter(|u| !u.t("email_verified")).count(), "by_role": by, "roles": roles, "perm_help": T.g("PERMS"),
        "grantable": ROLES.iter().map(|(k, _)| k).filter(|k| can_grant(actor, k).is_none()).collect::<Vec<_>>(), "recent_roles": q!("SELECT * FROM role_history ORDER BY id DESC LIMIT 12")?,
        "recent_logins": pick(q!("SELECT * FROM audit_log WHERE action='auth.login' ORDER BY seq DESC LIMIT 12")?, &["ts", "actor", "target", "result", "ip"]), "mail": crate::mail::mode(), "policy": policy()}))
}
fn admin_user(uid: &str) -> R {
    require("users.view")?;
    let t = user(uid)?.ok_or_else(|| Ex::value("No such user."))?;
    audit("users.viewed", uid, "ok", json!({}))?;
    Ok(json!({"user": public(&t, true), "sessions": sessions_of(uid)?, "logins": logins_of(uid)?, "roles": q!("SELECT * FROM role_history WHERE uid=? ORDER BY id DESC", uid)?,
        "history": pick(q!("SELECT * FROM audit_log WHERE target=? AND action NOT IN ('auth.login') ORDER BY seq DESC LIMIT 40", uid)?, &["ts", "actor", "action", "result", "meta"])}))
}
fn admin_action(actor: &Value, a: &str, d: &Value) -> R {
    let n = match a {
        "approve" | "reject" | "needinfo" => "users.approve",
        "role" => "roles.assign",
        "suspend" | "reactivate" | "revoke" | "resetmfa" => "users.suspend",
        _ => bail!("Unknown action."),
    };
    if !has(n) {
        // check permission before looking anything up
        let act = if a == "role" { "roles.assign".into() } else { format!("users.{a}") };
        return deny(&act, cut(&d.str_or("uid", ""), 20), &format!("Your role does not have permission for this ({n})."), json!({"role": cut(&d.str_or("role", ""), 30)}));
    }
    let t = user(&d.str_or("uid", ""))?.ok_or_else(|| Ex::value("No such user."))?;
    let (uid, status, email) = (t.s("uid"), t.s("status"), t.s("email"));
    let reason = cut(d.or_str("reason", "").trim(), 200).to_string();
    let waiting = matches!(status, "PENDING_APPROVAL" | "NEEDS_INFO");
    let new_role = d.str_or("role", "");
    match a {
        "approve" => {
            if !waiting {
                bail!("This account is not waiting for approval.");
            }
            if !t.t("email_verified") {
                return deny("users.approve", uid, "The e-mail address is not confirmed yet.", json!({}));
            }
            if let Some(w) = can_grant(actor, &new_role) {
                return deny("roles.assign", uid, &w, json!({"role": new_role}));
            }
            set_role(actor, &t, &new_role, if reason.is_empty() { "approved registration" } else { &reason })?;
            x!("UPDATE users SET status='ACTIVE', approved_by=?, approved_at=?, note='' WHERE uid=?", actor.g("username"), now(), uid)?;
            audit("users.approved", uid, "ok", json!({"role": new_role, "requested": t.g("requested_role")}))?;
            send_mail(email, "Your AVT account is approved", &format!("Your account was approved with the role {}.\nSign in at {}/login", role_label(&new_role), public_url()), "approved")?;
        }
        "reject" => {
            if !waiting && status != "PENDING_EMAIL_VERIFICATION" {
                bail!("Only pending registrations can be rejected.");
            }
            x!("UPDATE users SET status='REJECTED', note=? WHERE uid=?", reason, uid)?;
            audit("users.rejected", uid, "ok", json!({"reason": reason}))?;
        }
        "needinfo" => {
            if !waiting {
                bail!("This account is not waiting for approval.");
            }
            if reason.is_empty() {
                bail!("Write what information you need.");
            }
            x!("UPDATE users SET status='NEEDS_INFO', note=? WHERE uid=?", reason, uid)?;
            audit("users.more_info_requested", uid, "ok", json!({"reason": reason}))?;
            send_mail(email, "AVT: more information needed", &format!("An administrator reviewing your account asks:\n\n{reason}\n\nPlease reply to them directly."), "needinfo")?;
        }
        "role" => {
            if let Some(w) = can_manage(actor, &t, "change the role of").or_else(|| can_grant(actor, &new_role)) {
                return deny("roles.assign", uid, &w, json!({"role": cut(&new_role, 30), "old": t.g("role")}));
            }
            if status != "ACTIVE" {
                bail!("Approve or reactivate the account first.");
            }
            if t.s("role") == "super_admin" {
                return deny("roles.assign", uid, "Super Administrator accounts cannot be changed here.", json!({}));
            }
            set_role(actor, &t, &new_role, if reason.is_empty() { "role changed" } else { &reason })?;
            audit("roles.assigned", uid, "ok", json!({"old": t.g("role"), "new": new_role, "reason": reason}))?;
        }
        "resetmfa" => {
            if let Some(w) = can_manage(actor, &t, "reset two-step sign-in of") {
                return deny("users.resetmfa", uid, &w, json!({}));
            }
            if !t.t("mfa_on") {
                bail!("Two-step sign-in is not on for this account.");
            }
            x!("UPDATE users SET mfa_on=0, mfa_secret='', mfa_last=0 WHERE uid=?", uid)?;
            x!("DELETE FROM mfa_recovery WHERE uid=?", uid)?;
            revoke_all(uid, "two-step sign-in reset by an administrator")?;
            audit("users.resetmfa", uid, "ok", json!({"reason": reason}))?;
            send_mail(email, "AVT: your two-step sign-in was reset", &format!("{} reset two-step sign-in on your account. At your next sign-in, set it up again.\nIf you did not ask for this, contact your administrator.", actor.s("name")), "mfa_reset")?;
        }
        _ => {
            if let Some(w) = can_manage(actor, &t, a) {
                return deny(&format!("users.{a}"), uid, &w, json!({}));
            }
            match a {
                "suspend" => {
                    if status != "ACTIVE" {
                        bail!("Only active accounts can be suspended.");
                    }
                    x!("UPDATE users SET status='SUSPENDED', note=? WHERE uid=?", reason, uid)?;
                    revoke_all(uid, "account suspended")?;
                }
                "reactivate" => {
                    if status != "SUSPENDED" {
                        bail!("Only suspended accounts can be reactivated.");
                    }
                    x!("UPDATE users SET status='ACTIVE', note='' WHERE uid=?", uid)?;
                }
                _ => revoke_all(uid, "signed out by an administrator")?,
            }
            audit(&format!("users.{a}"), uid, "ok", json!({"reason": reason}))?;
        }
    }
    Ok(json!({"ok": true, "user": public(&need_user(uid)?, true)}))
}
fn admin_invite(actor: &Value, d: &Value) -> R {
    require("users.create")?;
    let r = d.str_or("role", "");
    if let Some(w) = can_grant(actor, &r) {
        return deny("users.invite", cut(&d.str_or("email", ""), 60), &w, json!({"role": cut(&r, 30)}));
    }
    let mut d = d.clone();
    d.put("requested_role", if requestable(&r) { &r } else { "viewer" });
    let t = create_user(&d, "INVITED", Some(&r), false, Some(actor))?.ok_or_else(|| Ex::value("An account with this e-mail already exists."))?;
    x!("UPDATE users SET approved_by=?, approved_at=? WHERE uid=?", actor.g("username"), now(), t.g("uid"))?;
    let tok = new_token(t.s("uid"), "invite", INVITE_TTL)?;
    send_mail(t.s("email"), "You are invited to AVT", &format!("{} invited you to AVT as {}.\nChoose your password here (valid for 72 hours, works once):\n{}/login#invite={tok}", actor.s("name"), role_label(&r), public_url()), "invite")?;
    audit("users.invited", t.s("uid"), "ok", json!({"role": r}))?;
    Ok(json!({"ok": true, "user": public(&need_user(t.s("uid"))?, true)}))
}
fn int_or(d: &Value, k: &str, default: i64) -> R<i64> {
    if d.t(k) { int(d.g(k)) } else { Ok(default) }
}
fn audit_view(d: &Value) -> R {
    use db::Bind;
    require("audit_logs.view")?;
    let (mut w, mut a) = (vec![], vec![]);
    for k in ["action", "actor", "result", "target"] {
        let v = cut(d.or_str(k, "").trim(), 60).to_string();
        if !v.is_empty() {
            w.push(format!("{k} LIKE ?"));
            a.push(if k == "action" { format!("{v}%") } else { format!("%{v}%") }.bind());
        }
    }
    let (n, off) = (int_or(d, "limit", 100)?.clamp(1, 200), int_or(d, "offset", 0)?.max(0));
    let sql = if w.is_empty() { String::new() } else { format!(" WHERE {}", w.join(" AND ")) };
    let total = db::count(&format!("SELECT COUNT(*) AS n FROM audit_log{sql}"), a.clone())?;
    a.extend([n.bind(), off.bind()]);
    let rows = db::query(&format!("SELECT * FROM audit_log{sql} ORDER BY seq DESC LIMIT ? OFFSET ?"), a)?;
    Ok(json!({"rows": rows, "total": total, "chain": audit_check()?, "actions": q!("SELECT DISTINCT action FROM audit_log ORDER BY action")?.iter().map(|r| r.g("action").clone()).collect::<Vec<_>>()}))
}
fn set_policy(d: &Value) -> R {
    require("system.admin")?;
    let mut p = policy();
    if d.has("mfa_required") {
        let mut r: BTreeSet<&str> = d.arr("mfa_required").iter().filter_map(|r| r.as_str()).filter(|r| role(r).is_some()).collect();
        r.insert("super_admin"); // the top role always needs two-step sign-in
        p.put("mfa_required", json!(r));
    }
    if d.has("registration_open") {
        p.put("registration_open", d.t("registration_open"));
    }
    x!("INSERT OR REPLACE INTO settings(k,v) VALUES('auth_policy',?)", dumps(&p))?;
    audit("policy.changed", "auth_policy", "ok", p.clone())?;
    Ok(p)
}

/// Permission-aware search over incidents, devices, evidence and users.
fn search(d: &Value) -> R {
    let t = cut(d.str_or("q", "").trim(), 60).to_string();
    let mut out: Vec<Value> = vec![];
    if t.chars().count() < 2 {
        return Ok(json!({"results": out}));
    }
    let (like, open) = (format!("%{t}%"), !enabled());
    if open || has("incidents.view") {
        out.extend(q!("SELECT id,title,sev FROM incidents WHERE title LIKE ? OR CAST(id AS TEXT)=? ORDER BY updated DESC LIMIT 6", like, t.trim_start_matches('#'))?.iter().map(|r| json!({"kind": "Incident", "id": r.g("id"), "title": format!("#{} {}", r.i("id"), pystr(r.g("title"))), "sub": r.g("sev")})));
    }
    if open || has("network.view") {
        out.extend(q!("SELECT id,name,ip,dept FROM assets WHERE name LIKE ? OR ip LIKE ? LIMIT 6", like, like)?.iter().map(|r| json!({"kind": "Device", "id": r.g("id"), "title": r.g("name"), "sub": format!("{} {}", r.s("ip"), r.s("dept"))})));
    }
    if open || has("forensics.view") {
        out.extend(q!("SELECT eid,title,incident_id FROM evidence WHERE title LIKE ? OR eid LIKE ? LIMIT 5", like, like)?.iter().map(|r| json!({"kind": "Evidence", "id": r.g("eid"), "title": format!("{} {}", r.s("eid"), r.s("title")), "sub": format!("incident #{}", r.or_str("incident_id", "-"))})));
    }
    if !open && has("users.view") {
        out.extend(q!("SELECT uid,name,email FROM users WHERE name LIKE ? OR email LIKE ? OR username LIKE ? LIMIT 5", like, like, like)?.iter().map(|r| json!({"kind": "User", "id": r.g("uid"), "title": r.g("name"), "sub": r.g("email")})));
    }
    Ok(json!({"results": out}))
}

pub fn routes(h: &Req, m: &str, p: &str, s: &[&str], d: &Value) -> Routed {
    if m == "GET" && s.starts_with(&["api", "x", "search"]) {
        return ok(search(d)?);
    }
    if !s.starts_with(&["api", "auth"]) || s.len() < 3 {
        return Ok(None);
    }
    match account_routes(h, m, p, s, d) {
        Err(e) if e.kind == Kind::Permission => ok(Reply::from(json!({"error": e.msg})).with("X-AVT-Status", "403")),
        r => r,
    }
}
fn account_routes(h: &Req, m: &str, p: &str, s: &[&str], d: &Value) -> Routed {
    let (r, ip, ua) = (s[2], h.ip.as_str(), h.h("User-Agent"));
    let post = m == "POST";
    if r == "status" && m == "GET" {
        let req: Map<String, Value> = T.arr("REQUESTABLE").iter().map(|k| (pystr(k), json!(role_label(k.as_str().unwrap())))).collect();
        return ok(json!({"accounts": set_up()?, "setup_needed": !set_up()?, "login_required": enabled(), "registration_open": policy().g("registration_open"), "mail": crate::mail::mode(), "requestable": req, "signed_in": cur().is_some()}));
    }
    if post && matches!(r, "login" | "mfa_login" | "register" | "verify" | "resend" | "forgot" | "reset" | "invite" | "recover") {
        if !set_up()? {
            return Err(Ex::perm("Accounts are not set up yet."));
        }
        if matches!(r, "login" | "mfa_login") {
            let (res, tok) = if r == "login" { login(d, ip, ua)? } else { mfa_login(d, ip, ua)? };
            return ok(match tok {
                Some(t) => Reply::from(res).with("Set-Cookie", cookie(&t)),
                None => res.into(),
            });
        }
        return ok(match r {
            "register" => register(d, ip),
            "verify" => verify(d),
            "resend" => resend(d, ip),
            "forgot" => forgot(d, ip),
            "reset" => reset(d),
            "invite" => invite_accept(d),
            _ => recover(d, ip),
        }?);
    }
    if post && r == "setup" {
        return ok(setup(d, ip)?);
    }
    if !enabled() {
        return if r == "me" { ok(json!({"accounts": false, "setup_needed": true})) } else { Ok(None) };
    }
    let u = cur().ok_or_else(|| Ex::perm("Please sign in."))?;
    let (uid, spub) = (u.s("uid"), ctx(|c| c.spub.clone()));
    match (m, r) {
        ("GET", "me") => return ok(me(&u)?),
        ("POST", "logout") => {
            x!("UPDATE sessions SET revoked=?, reason=? WHERE revoked IS NULL AND pub=?", now(), "signed out", spub)?;
            audit("auth.logout", uid, "ok", json!({}))?;
            return ok(Reply::from(json!({"ok": true})).with("Set-Cookie", cookie("")));
        }
        ("POST", "password") => return ok(change_password(&u, d)?),
        ("POST", "profile") => return ok(profile(&u, d)?),
        ("POST", "confirm_email") => {
            require("system.admin")?;
            return ok(confirm_owner(&u)?);
        }
        ("POST", "mfa") if s.len() > 3 => {
            return ok(match s[3] {
                "start" => mfa_start(&u),
                "confirm" => mfa_confirm(&u, d),
                "disable" => mfa_disable(&u, d),
                "codes" => mfa_new_codes(&u, d),
                k => Err(Ex::key(k)),
            }?);
        }
        ("GET", "sessions") => return ok(json!({"sessions": sessions_of(uid)?, "logins": logins_of(uid)?})),
        ("POST", "sessions") => {
            if d.t("all_others") {
                revoke_others(uid, &spub, "signed out from another session")?;
                audit("auth.sessions_revoked", uid, "ok", json!({"scope": "others"}))?;
            } else {
                let id = d.str_or("id", "");
                x!("UPDATE sessions SET revoked=?, reason=? WHERE revoked IS NULL AND uid=? AND pub=?", now(), "signed out from another session", uid, id)?;
                audit("auth.session_revoked", uid, "ok", json!({"session": cut(&id, 20)}))?;
            }
            return ok(json!({"sessions": sessions_of(uid)?}));
        }
        _ => {}
    }
    if u.t("_mfa_setup") {
        return Err(Ex::perm("Set up two-step sign-in under My account first."));
    }
    if r == "admin" && s.len() > 3 {
        match (m, s[3]) {
            ("GET", "users") => return ok(admin_users(&u)?),
            ("GET", "user") if s.len() > 4 => return ok(admin_user(s[4])?),
            ("POST", "invite") => return ok(admin_invite(&u, d)?),
            ("GET", "audit") => return ok(audit_view(d)?),
            ("GET", "policy") if has("users.view") => return ok(policy()),
            (_, "policy") => return ok(set_policy(d)?),
            ("POST", k @ ("approve" | "reject" | "needinfo" | "role" | "suspend" | "reactivate" | "revoke" | "resetmfa")) => return ok(admin_action(&u, k, d)?),
            _ => {}
        }
    }
    deny("access.denied", p, "Not allowed.", json!({}))
}

// ------------------------------------------------------------------ hooks into earlier layers
pub fn state() -> R {
    let mut st = core::state0()?;
    if enabled() && !has("logs.view") {
        st.put("logs", json!([])); // raw log lines only for roles with logs.view
        st.put("blocked", json!([]));
    }
    Ok(st)
}
/// core.action as every caller sees it: the permission check, then the twin's snapshot, then the action itself.
pub fn action(iid: i64, act: &str, detail: &str) -> R {
    let on = enabled();
    if on && matches!(act, "block_ip" | "isolate" | "disable_account") && !has("response.approve") {
        audit("access.denied", &format!("incident {iid}"), "denied", json!({"action": act, "needs": "response.approve"}))?;
        return forbid(format!("Containment ({act}) needs the response.approve permission."));
    }
    let r = crate::twin::action(iid, act, detail)?;
    if on {
        audit("incident.action", &format!("incident {iid}"), "ok", json!({"action": act}))?;
    }
    Ok(r)
}
/// The permission each of Maya's tools needs; a tool without an entry is denied.
pub fn tool_perm(name: &str) -> String {
    T.g("TOOL_PERM").str_or(name, "system.admin")
}

/// What the terminal says about signing in when AVT starts
pub fn welcome(url: &str) -> R<String> {
    Ok(match setup_code()? {
        None => "  Sign in with your account".into(),
        Some(code) if enabled() => format!("\n  Create your account first (this link works once, for 24 hours):\n      {url}/login#setup={code}\n  The code is also in {}", SETUP_FILE.display()),
        Some(_) => format!("  No login: anyone using this computer can open AVT. To create an account, use {url}/login and the code in {}", SETUP_FILE.display()),
    })
}
