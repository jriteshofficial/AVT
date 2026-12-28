//! avt_vault.py: encrypts stored credentials at rest, with versioned keys, rotation and revocation.
//!
//! Ciphertext format  enc:1:<key id>:<base64(12-byte nonce + AES-256-GCM ciphertext and tag)>. The field name is bound to each
//! value, so a value cannot be moved to another field. Keyring and ciphertexts are interchangeable with the Python version.
use crate::http::{Routed, ok};
use crate::py::*;
use crate::{auth, bail, db, os, q, q1, qn, x};
use aes_gcm::{Aes256Gcm, KeyInit, aead::{Aead, Payload}};
use parking_lot::ReentrantMutex;
use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::LazyLock;

static KEYFILE: LazyLock<PathBuf> = LazyLock::new(|| db::env("AVT_KEY_FILE").map(PathBuf::from).unwrap_or_else(|| db::DB_DIR.join(".avt_keys")));
const PREFIX: &str = "enc:1:";
static KR: LazyLock<ReentrantMutex<RefCell<Option<Value>>>> = LazyLock::new(Default::default);

pub fn cipher(key: &[u8]) -> R<Aes256Gcm> {
    Aes256Gcm::new_from_slice(key).map_err(|_| Ex::value("AESGCM key must be 128, 192, or 256 bits."))
}
/// nonce + ciphertext + tag
pub fn encrypt(key: &[u8], msg: &[u8], aad: &[u8]) -> R<Vec<u8>> {
    let mut n = token_bytes(12);
    let nonce = aes_gcm::Nonce::try_from(&n[..]).unwrap();
    n.extend(cipher(key)?.encrypt(&nonce, Payload { msg, aad }).map_err(|_| Ex::other("OverflowError", "Data or associated data too long."))?);
    Ok(n)
}
pub fn decrypt(key: &[u8], raw: &[u8], aad: &[u8]) -> R<Vec<u8>> {
    let bad = || Ex::other("InvalidTag", "");
    if raw.len() < 28 {
        return Err(bad());
    }
    let nonce = aes_gcm::Nonce::try_from(&raw[..12]).unwrap();
    cipher(key)?.decrypt(&nonce, Payload { msg: &raw[12..], aad }).map_err(|_| bad())
}
fn master() -> R<Option<Vec<u8>>> {
    let Some(m) = db::env("AVT_MASTER_KEY").map(|m| m.trim().to_string()).filter(|m| !m.is_empty()) else { return Ok(None) };
    let k = unb64(&m)?;
    if k.len() != 32 {
        bail!("AVT_MASTER_KEY must be 32 random bytes in base64 (python -c \"import os,base64;print(base64.b64encode(os.urandom(32)).decode())\")");
    }
    Ok(Some(k))
}
fn read_ring() -> R {
    if !KEYFILE.exists() {
        return Ok(json!({"active": "", "keys": {}, "revoked": []}));
    }
    let mut raw = std::fs::read(&*KEYFILE)?;
    if let Some(sealed) = raw.strip_prefix(b"AVTKR1") {
        let mk = master()?.ok_or_else(|| Ex::runtime("The keyring is protected by AVT_MASTER_KEY, which is not set in this environment."))?;
        raw = decrypt(&mk, sealed, b"avt-keyring")?;
    }
    Ok(serde_json::from_slice(&raw)?)
}
/// Work on the keyring; it is read from disk the first time.
fn ring<X>(f: impl FnOnce(&mut Value) -> R<X>) -> R<X> {
    let g = KR.lock();
    let mut kr = g.borrow_mut();
    if kr.is_none() {
        *kr = Some(read_ring()?);
    }
    f(kr.as_mut().unwrap())
}
fn save(kr: &Value) -> R<()> {
    let mut raw = dumps_indent(kr, 1).into_bytes();
    if let Some(mk) = master()? {
        raw = [b"AVTKR1".to_vec(), encrypt(&mk, &raw, b"avt-keyring")?].concat();
    }
    let tmp = KEYFILE.with_extension("tmp");
    std::fs::write(&tmp, raw)?;
    os::owner_only(&tmp);
    Ok(std::fs::rename(tmp, &*KEYFILE)?)
}
fn new_key() -> R<String> {
    ring(|kr| {
        let id = format!("k{}-{}", strftime("%Y%m%d", now()), token_hex(3));
        let old = kr.s("active").to_string();
        let keys = kr.map_mut().unwrap()["keys"].as_object_mut().unwrap();
        keys.insert(id.clone(), json!({"k": b64(token_bytes(32)), "created": now(), "state": "active"}));
        if let Some(k) = keys.get_mut(&old) {
            k.put("state", "retired");
        }
        kr.put("active", id.as_str());
        save(kr)?;
        Ok(id)
    })
}
fn key(id: &str) -> R<Option<Vec<u8>>> {
    ring(|kr| if kr.g("keys").has(id) { unb64(kr.g("keys").g(id).s("k")).map(Some) } else { Ok(None) })
}

/// The id of the key in use; one is made when there is none.
pub fn active() -> R<String> {
    let id = ring(|kr| Ok(kr.s("active").to_string()))?;
    if id.is_empty() { new_key() } else { Ok(id) }
}
pub fn is_sealed(v: &str) -> bool {
    v.starts_with(PREFIX)
}
/// Encrypt one stored secret. Empty and already sealed values stay as they are.
pub fn seal(name: &str, v: &str) -> R<String> {
    if v.is_empty() || is_sealed(v) {
        return Ok(v.into());
    }
    let _l = KR.lock();
    let id = match ring(|kr| Ok(kr.s("active").to_string()))? {
        a if a.is_empty() => new_key()?,
        a => a,
    };
    let k = key(&id)?.ok_or_else(|| Ex::key(&id))?;
    Ok(format!("{PREFIX}{id}:{}", b64(encrypt(&k, v.as_bytes(), name.as_bytes())?)))
}
pub fn unseal(name: &str, v: &str) -> R<String> {
    if !is_sealed(v) {
        return Ok(v.into());
    }
    let (id, blob) = v[PREFIX.len()..].split_once(':').ok_or_else(|| Ex::value("not enough values to unpack (expected 4, got 3)"))?;
    let k = key(id)?.ok_or_else(|| Ex::runtime(format!("The key {id} that protects {name} was revoked or is missing. Enter this secret again.")))?;
    Ok(String::from_utf8(decrypt(&k, &unb64(blob)?, name.as_bytes())?)?)
}
fn key_of(v: &str) -> &str {
    if is_sealed(v) { v.split(':').nth(2).unwrap_or("") } else { "" }
}
/// Fernet tokens, only to read two-step sign-in secrets stored by AVT 4.0.0
pub fn fernet_decrypt(key: &str, token: &str) -> R<String> {
    use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
    let bad = || Ex::other("InvalidToken", "");
    let std = |s: &str| unb64(&s.trim().replace('-', "+").replace('_', "/"));
    let (k, t) = (std(key)?, std(token)?);
    if k.len() != 32 || t.len() < 73 || t[0] != 0x80 {
        return Err(bad());
    }
    let (body, mac) = t.split_at(t.len() - 32);
    if !same(&auth::hmac_sha256(&k[..16], body), mac) {
        return Err(bad());
    }
    let d = cbc::Decryptor::<aes::Aes128>::new_from_slices(&k[16..], &body[9..25]).map_err(|_| bad())?;
    Ok(String::from_utf8(d.decrypt_padded_vec::<Pkcs7>(&body[25..]).map_err(|_| bad())?)?)
}

// ------------------------------------------------------------------ where secrets live (one place to list them all)
pub struct Place {
    pub name: String,
    pub get: Box<dyn Fn() -> R<String>>,
    pub put: Box<dyn Fn(&str) -> R<()>>,
}
/// A secret inside the JSON of one settings row
fn setting(row: &'static str, field: &'static str, name: &str) -> Place {
    let read = move || -> R { Ok(q1!("SELECT v FROM settings WHERE k=?", row)?.map_or(json!({}), |r| loads_or(r.s("v"), json!({})))) };
    Place {
        name: name.into(),
        get: Box::new(move || Ok(read()?.s(field).into())),
        put: Box::new(move |v| {
            let mut d = read()?;
            d.put(field, v);
            x!("INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)", row, dumps(&d))?;
            Ok(())
        }),
    }
}
fn places() -> R<Vec<Place>> {
    let mut l: Vec<Place> = vec![];
    for f in ["ai", "voice"] {
        // memory keeps the plain value for use; the store writes it sealed with the active key
        let name = format!("{f}.key");
        let n = name.clone();
        l.push(Place {
            name,
            get: Box::new(move || Ok(q1!("SELECT v FROM settings WHERE k='avt'")?.map_or(json!({}), |r| loads_or(r.s("v"), json!({}))).g(f).s("key").into())),
            put: Box::new(move |v| crate::net::put_key(f, &unseal(&n, v)?)),
        });
    }
    if db::has_table("live_cfg") && qn!("SELECT COUNT(*) FROM live_cfg WHERE k='key'")? > 0 {
        l.push(Place {
            name: "realtime.key".into(),
            get: Box::new(|| Ok(q1!("SELECT v FROM live_cfg WHERE k='key'")?.map_or(String::new(), |r| pystr(&loads_or(r.s("v"), json!("")))))),
            put: Box::new(|v| x!("INSERT OR REPLACE INTO live_cfg(k,v) VALUES('key',?)", dumps(&json!(v))).map(drop)),
        });
    }
    if db::has_table("hub") {
        for r in q!("SELECT id FROM hub WHERE hval!=''")? {
            let id = r.i("id");
            l.push(Place {
                name: "hub.hval".into(),
                get: Box::new(move || Ok(q1!("SELECT hval FROM hub WHERE id=?", id)?.ok_or_else(Ex::index)?.s("hval").into())),
                put: Box::new(move |v| x!("UPDATE hub SET hval=? WHERE id=?", v, id).map(drop)),
            });
        }
    }
    if db::has_table("users") {
        for r in q!("SELECT uid FROM users WHERE mfa_secret!=''")? {
            let (a, b) = (r.s("uid").to_string(), r.s("uid").to_string());
            l.push(Place {
                name: "mfa.secret".into(),
                get: Box::new(move || Ok(q1!("SELECT mfa_secret FROM users WHERE uid=?", a)?.ok_or_else(Ex::index)?.s("mfa_secret").into())),
                put: Box::new(move |v| x!("UPDATE users SET mfa_secret=? WHERE uid=?", v, b).map(drop)),
            });
        }
    }
    let geo = setting("geo", "key", "geo.key");
    if !(geo.get)()?.is_empty() {
        l.push(geo);
    }
    if q1!("SELECT 1 FROM settings WHERE k='mail'")?.is_some() {
        l.push(setting("mail", "secret", "mail.secret"));
    }
    l.extend(crate::connect::secret_places().unwrap_or_default());
    l.extend(crate::app::more_secret_places().unwrap_or_default());
    Ok(l)
}

/// Decrypt every stored secret and encrypt it again with the active key.
fn reseal_all(reason: &str) -> R {
    let (mut done, mut plain_left, mut unreadable) = (0, 0, 0);
    let _l = db::lock();
    for p in places()? {
        let v = (p.get)()?;
        if v.is_empty() {
            continue;
        }
        let legacy = p.name == "mfa.secret" && (v.starts_with("f1:") || v.starts_with("p0:"));
        // key missing or revoked: leave the value as it is and report it
        let Ok(pv) = (if legacy { auth::unseal_mfa(&v) } else { unseal(&p.name, &v) }) else {
            unreadable += 1;
            continue;
        };
        let nv = seal(&p.name, &pv)?;
        if nv != v {
            (p.put)(&nv)?;
            done += 1;
        }
        plain_left += !is_sealed(&nv) as i64;
    }
    if unreadable > 0 {
        println!("\n  WARNING: {unreadable} stored secret(s) cannot be decrypted: the vault key is missing or was revoked. Restore .avt_keys from a backup or enter those secrets again.");
    }
    Ok(json!({"resealed": done, "not_encrypted": plain_left, "unreadable": unreadable, "reason": reason}))
}
pub fn status() -> R {
    let (mut using, mut plain) = (Map::new(), vec![]);
    for p in places()? {
        let v = (p.get)()?;
        if is_sealed(&v) {
            let n = using.i(key_of(&v)) + 1;
            using.insert(key_of(&v).into(), n.into());
        } else if !v.is_empty() {
            plain.push(p.name);
        }
    }
    ring(|kr| {
        let mut keys: Vec<(&String, &Value)> = kr.g("keys").as_object().unwrap().iter().collect();
        keys.sort_by(|a, b| a.1.f("created").total_cmp(&b.1.f("created")));
        let keys: Vec<Value> = keys.into_iter().map(|(k, v)| json!({"id": k, "created": v.g("created"), "state": v.g("state"), "in_use": using.i(k)})).collect();
        Ok(json!({"crypto": true, "algorithm": "AES-256-GCM", "keyring": KEYFILE.file_name().map(|n| n.to_string_lossy().into_owned()), "keyring_protected": db::env("AVT_MASTER_KEY").is_some(), "active": kr.s("active"),
            "keys": keys, "revoked": kr.arr("revoked"), "plaintext": plain}))
    })
}
pub fn rotate() -> R {
    let (old, new) = {
        let _l = KR.lock();
        (ring(|kr| Ok(kr.g("active").clone()))?, new_key()?)
    };
    let mut r = reseal_all("rotation")?;
    r.put("old", old);
    r.put("new", new);
    Ok(r)
}
/// Delete a retired key. Refused while any stored value still uses it, so nothing becomes unreadable by surprise.
pub fn revoke(id: &str) -> R {
    let (known, active) = ring(|kr| Ok((kr.g("keys").has(id), kr.s("active") == id)))?;
    if !known {
        bail!("No such key.");
    }
    if active {
        bail!("The active key cannot be revoked. Rotate first, then revoke the old key.");
    }
    let mut users = vec![];
    for p in places()? {
        if key_of(&(p.get)()?) == id {
            users.push(p.name);
        }
    }
    if !users.is_empty() {
        let n = users.len();
        users.sort();
        users.dedup();
        bail!("{n} stored secret(s) still use this key ({}). Rotate first.", users.join(", "));
    }
    ring(|kr| {
        let m = kr.map_mut().unwrap();
        m["keys"].as_object_mut().unwrap().shift_remove(id);
        m["revoked"].as_array_mut().unwrap().push(json!({"id": id, "ts": now()}));
        save(kr)
    })?;
    Ok(json!({"revoked": id}))
}

/// Called before any module reads a stored secret: overwrite deleted pages, so old plaintext does not linger in the file.
pub fn hooks() -> R<()> {
    x!("PRAGMA secure_delete=ON").map(drop)
}
/// At start: encrypt any value still stored in plain text, then compact the file so the old plaintext pages are gone.
pub fn install() -> R<()> {
    crate::net::reload();
    let plain = !status()?.arr("plaintext").is_empty();
    reseal_all("migration")?;
    if plain {
        db::script("VACUUM")?;
    }
    Ok(())
}
pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x", "vault"]) {
        return Ok(None);
    }
    if m == "GET" {
        return ok(status()?);
    }
    let r = match d.s("action") {
        "rotate" => {
            let r = rotate()?;
            auth::audit("vault.key_rotated", r.s("new"), "ok", json!({"old": r.g("old"), "resealed": r.g("resealed")}))?;
            r
        }
        "revoke" => {
            let id = d.str_or("kid", "");
            match revoke(&id) {
                Ok(r) => {
                    auth::audit("vault.key_revoked", &id, "ok", json!({}))?;
                    r
                }
                Err(e) => {
                    if e.is_value() {
                        auth::audit("vault.key_revoked", cut(&id, 30), "denied", json!({"why": cut(&e.msg, 120)}))?;
                    }
                    return Err(e);
                }
            }
        }
        _ => bail!("Unknown action."),
    };
    let mut st = status()?;
    st.put("result", r);
    ok(st)
}
