//! Who may use AVT
mod common;
use common::{Avt, wait};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use std::process::Command;

const PASSWORD: &str = "a long enough passphrase 7!";

/// The code an authenticator app shows for this secret
fn totp(secret: &str) -> String {
    let bits: String = secret.bytes().map(|c| format!("{:05b}", if c >= b'A' { c - b'A' } else { c - b'2' + 26 })).collect();
    let key: Vec<u8> = bits.as_bytes().chunks_exact(8).map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 2).unwrap()).collect();
    let step = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 30;
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(&key).unwrap();
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let at = (h[19] & 15) as usize;
    format!("{:06}", (u32::from_be_bytes(h[at..at + 4].try_into().unwrap()) & 0x7fff_ffff) % 1_000_000)
}
/// Creates the first account with the code from the AVT folder
fn create_account(avt: &Avt) {
    let code = std::fs::read_to_string(avt.dir.join(".setup_code")).unwrap();
    avt.post("/api/auth/setup", json!({"code": code.trim(), "name": "Sam Root", "username": "root1", "email": "root@lab.test", "password": PASSWORD}));
}
/// Signs in; gives the session cookie
fn sign_in(avt: &Avt) -> String {
    let (status, head, body) = avt.raw("POST", "/api/auth/login", "", json!({"login": "root1", "password": PASSWORD}));
    assert_eq!(status, 200, "{body}");
    let cookie = head.lines().find_map(|l| l.strip_prefix("set-cookie: ")).unwrap();
    assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
    cookie.split(';').next().unwrap().into()
}

#[test]
fn nothing_opens_without_an_account() {
    let avt = Avt::start("closed", &[]);
    for path in ["/api/state", "/api/config", "/api/stream", "/api/x/security", "/api/x/overview", "/api/x/ev", "/api/x/users", "/api/x/not-a-page", "/api/v1/ai/predict"] {
        assert_eq!(avt.raw("GET", path, "", json!({})).0, 401, "{path}");
    }
    for path in ["/api/simulate", "/api/x/settings", "/api/x/backup", "/api/assets", "/api/x/analyse", "/api/x/blockip"] {
        assert_eq!(avt.raw("POST", path, "", json!({})).0, 401, "{path}");
    }
    let (status, head, _) = avt.raw("GET", "/", "", json!({}));
    assert!(status == 302 && head.contains("location: /login"), "{status} {head}");
    assert_eq!(avt.raw("GET", "/login", "", json!({})).0, 200);
    let st = avt.get("/api/auth/status");
    assert_eq!((&st["setup_needed"], &st["login_required"]), (&json!(true), &json!(true)));
    // a stranger without the code cannot create the first account
    let (status, _, body) = avt.raw("POST", "/api/auth/setup", "", json!({"code": "0000-0000-0000-0000", "name": "Eve Il", "username": "eve", "email": "eve@lab.test", "password": PASSWORD}));
    assert!(status == 403 && body.contains("setup code"), "{status} {body}");
}

#[test]
fn log_senders_need_the_real_key() {
    let avt = Avt::start("key", &[]);
    let send = |key: &str, path: &str| avt.raw("POST", path, &if key.is_empty() { String::new() } else { format!("X-Ingest-Key: {key}\r\n") }, json!({"asset": "10.1.1.1", "msg": "mimikatz", "user": "eve", "event": "online"})).0;
    let key = std::fs::read_to_string(avt.dir.join(".ingest_key")).unwrap();
    let check = || {
        for path in ["/api/ingest", "/api/x/wifi"] {
            assert_eq!((send("", path), send("wrong", path), send(&key, path)), (401, 401, 200), "{path}");
        }
        assert_eq!(avt.raw("GET", "/api/state", &format!("X-Ingest-Key: {key}\r\n"), json!({})).0, 401, "the key only sends logs");
    };
    check();
    create_account(&avt);
    check();
}

#[test]
fn the_first_account_signs_in_with_two_steps() {
    let avt = Avt::start("account", &[]);
    create_account(&avt);
    assert!(!avt.dir.join(".setup_code").exists(), "the code works once");
    assert_eq!(avt.raw("GET", "/api/state", "", json!({})).0, 401);
    let cookie = format!("Cookie: {}\r\n", sign_in(&avt));
    let me = |cookie: &str| serde_json::from_str::<Value>(&avt.raw("GET", "/api/auth/me", cookie, json!({})).2).unwrap();
    let signed = format!("{cookie}X-AVT-CSRF: {}\r\n", me(&cookie)["csrf"].as_str().unwrap());
    let (status, _, body) = avt.raw("GET", "/api/state", &cookie, json!({}));
    assert!(status == 403 && body.contains("two-step"), "{status} {body}");
    let start: Value = serde_json::from_str(&avt.raw("POST", "/api/auth/mfa/start", &signed, json!({})).2).unwrap();
    let (status, _, body) = avt.raw("POST", "/api/auth/mfa/confirm", &signed, json!({"code": totp(start["secret"].as_str().unwrap())}));
    assert_eq!(status, 200, "{body}");
    assert_eq!(avt.raw("GET", "/api/state", &cookie, json!({})).0, 200);
    assert_eq!(avt.raw("POST", "/api/simulate", &cookie, json!({"scenario": "scan"})).0, 403, "changes need the page's own token");
    assert_eq!(avt.raw("POST", "/api/simulate", &signed, json!({"scenario": "scan"})).0, 200);
    assert_eq!(avt.raw("POST", "/api/auth/logout", &signed, json!({})).0, 200);
    assert_eq!(avt.raw("GET", "/api/state", &cookie, json!({})).0, 401);
}

#[test]
fn guessing_passwords_locks_the_account_and_alerts() {
    let avt = Avt::start("guess", &[]);
    create_account(&avt);
    for _ in 0..5 {
        assert_eq!(avt.raw("POST", "/api/auth/login", "", json!({"login": "root1", "password": "wrong"})).0, 403);
    }
    let (status, _, body) = avt.raw("POST", "/api/auth/login", "", json!({"login": "root1", "password": PASSWORD}));
    assert!(status == 403 && body.contains("locked"), "{status} {body}");
    wait("the alert", || avt.sent("/webhook", "too many wrong passwords for root1"));
}

#[test]
fn no_login_is_for_this_computer_only() {
    let avt = Avt::open("open");
    assert_eq!(avt.get("/api/auth/status")["login_required"], false);
    avt.get("/api/state");
    // the first account closes it
    create_account(&avt);
    assert_eq!(avt.raw("GET", "/api/state", "", json!({})).0, 401);
    let out = Command::new(env!("CARGO_BIN_EXE_avt")).args(["--no-login", "--host", "0.0.0.0", "--no-browser"]).env("AVT_DB", avt.dir.join("other.db")).output().unwrap();
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("only works on this computer"));
}


#[test]
fn owner_email_requires_delivery_and_a_single_confirmation() {
    let avt = Avt::with_mail("owner-mail", &[], true);
    create_account(&avt);
    let cookie = format!("Cookie: {}\r\n", sign_in(&avt));
    let verified = || {
        let me: Value = serde_json::from_str(&avt.raw("GET", "/api/auth/me", &cookie, json!({})).2).unwrap();
        me["user"]["email_verified"].as_bool().unwrap()
    };
    assert!(!verified());
    let message = wait("owner email", || avt.sent("/emails", "root@lab.test"));
    let payload: Value = serde_json::from_str(&message[message.find('{').unwrap()..]).unwrap();
    let link = payload["text"].as_str().unwrap().lines().find_map(|line| line.strip_prefix("https://avt.lab.test/login#owner=")).unwrap();
    let body = json!({"owner": true, "token": link});
    avt.post("/api/auth/verify", body.clone());
    assert!(verified());
    assert_ne!(avt.raw("POST", "/api/auth/verify", "", body).0, 200);
}