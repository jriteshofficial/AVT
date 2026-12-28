//! avt_selfscan.py: a read-only security posture check that AVT runs against its own configuration and state. It reports
//! findings with a severity and a suggested fix; it changes nothing.
use crate::http::{Routed, ok};
use crate::py::*;
use crate::{auth, connect, core, db, integrity, ipaddr, q, q1};

/// Severity, detail and suggested fix
type Found = (&'static str, String, &'static str);
type Check = (&'static str, &'static str, fn() -> R<Found>, &'static str);

fn loopback() -> bool {
    matches!(core::cfg().host.as_str(), "127.0.0.1" | "localhost" | "::1")
}
fn good(s: &str) -> R<Found> {
    Ok(("ok", s.into(), ""))
}
fn accounts() -> R<Found> {
    if auth::enabled() {
        return good("Accounts are enabled; access is gated by sign-in and role permissions.");
    }
    Ok(("warn", "AVT is in local no-login mode. Anyone who can reach this port has full access.".into(), "Create the Super Administrator at /login to turn on sign-in, roles and the audit trail."))
}
fn binding() -> R<Found> {
    let host = core::cfg().host;
    if loopback() {
        return good("Bound to localhost; not reachable from other machines.");
    }
    Ok(if auth::enabled() {
        ("info", format!("Bound to {host}; sign-in is required, which is the expected setup for shared access."), "")
    } else {
        ("high", format!("AVT is bound to {host} (reachable from the network) with no sign-in required."), "Either bind to 127.0.0.1, or create the Super Administrator so every request needs authentication.")
    })
}
fn setup_code() -> R<Found> {
    let Some(r) = q1!("SELECT v FROM settings WHERE k='setup_code'")? else { return good("No pending setup code.") };
    if loads(r.s("v"))?.f("exp") > now() {
        return Ok(("warn", "A Super-Administrator setup code is still live.".into(), "Finish setup and sign in; the code is single-use and expires, but close it out so it cannot be claimed."));
    }
    good("The setup code has expired.")
}
fn audit_chain() -> R<Found> {
    let r = auth::audit_check()?;
    if r.t("ok") {
        return good(&format!("The hash chain verifies across {} entries.", r.i("rows")));
    }
    Ok(("high", format!("The audit hash chain breaks at entry {}. The log may have been tampered with.", pystr(r.g("broken_at"))), "Preserve the database as evidence and investigate how the row was altered."))
}
fn vault() -> R<Found> {
    if crate::vault::active().is_ok() {
        return good("Stored API keys and tokens are encrypted with the vault (AES-GCM).");
    }
    Ok(("warn", "The vault module is not active; stored secrets may be kept in clear text.".into(), "Enable the vault (install 'cryptography') to encrypt secrets at rest."))
}
fn master_key() -> R<Found> {
    if db::env("AVT_MASTER_KEY").is_some_and(|k| !k.is_empty()) {
        return good("A master key is supplied by the environment, so the key is not only on disk next to the database.");
    }
    Ok(("info", "No AVT_MASTER_KEY in the environment: the vault key lives in a file beside the database.".into(), "If someone could copy both the database and the key file, they get the secrets. Set AVT_MASTER_KEY in the service environment to separate them."))
}
fn cookie_secure() -> R<Found> {
    if !loopback() && db::env("AVT_COOKIE_SECURE").as_deref() != Some("1") {
        return Ok(("warn", "AVT is reachable off-box but the session cookie is not marked Secure.".into(), "Serve AVT over HTTPS and set AVT_COOKIE_SECURE=1 so the session cookie is sent only over TLS."));
    }
    good("Session cookie carries HttpOnly and SameSite=Strict; Secure is set or not needed on localhost.")
}
fn admin_mfa() -> R<Found> {
    let rank = |r: &str| auth::role(r).map_or(0, |r| r.rank);
    let rows = q!("SELECT username, role, mfa_on FROM users WHERE status='ACTIVE'")?;
    let admins: Vec<&Value> = rows.iter().filter(|r| rank(r.s("role")) >= rank("admin")).collect();
    let weak: Vec<&str> = admins.iter().filter(|r| !r.t("mfa_on")).map(|r| r.s("username")).collect();
    if !weak.is_empty() {
        let names = weak[..weak.len().min(5)].join(", ");
        return Ok(("warn", format!("{} admin-level account(s) have no two-factor: {names}{}.", weak.len(), if weak.len() > 5 { "..." } else { "" }), "Ask those users to enable two-factor from My account."));
    }
    if admins.is_empty() { Ok(("info", "No admin-level accounts found.".into(), "")) } else { good("Every admin-level account has two-factor enabled.") }
}
fn login_limit() -> R<Found> {
    let lim = db::env("AVT_LIMIT_LOGIN").unwrap_or_default();
    if is_digits(&lim) && lim.parse::<i64>().unwrap_or(i64::MAX) >= 1000 {
        return Ok(("warn", format!("The login rate limit is set very high ({lim})."), "Lower AVT_LIMIT_LOGIN for production; the high value is meant for tests."));
    }
    good("Login attempts are rate limited.")
}
/// Plain http to a host other than this computer
fn offbox_http(u: &Value) -> bool {
    let u = pystr(u);
    let (scheme, host, _) = connect::split_url(&u);
    scheme == "http" && !host.is_empty() && host != "localhost" && ipaddr::ip(&host).map_or(true, |a| !a.is_loopback())
}
fn http_targets() -> R<Found> {
    let mut n = q!("SELECT url FROM hub WHERE url IS NOT NULL").unwrap_or_default().iter().filter(|r| offbox_http(r.g("url"))).count();
    for r in q!("SELECT cfg FROM connectors").unwrap_or_default() {
        let Ok(cfg) = loads(&r.or_str("cfg", "{}")) else { break };
        n += ["url", "api_url", "idx_url", "token_url"].iter().filter(|k| cfg.t(k) && offbox_http(cfg.g(k))).count();
    }
    if n > 0 {
        return Ok(("warn", format!("{n} monitored address(es) use plain HTTP to a non-local host, which can be read or spoofed on the network."), "Switch those targets to HTTPS. New targets are already required to use HTTPS off-box."));
    }
    good("No off-box plain-HTTP monitoring targets.")
}
fn own_files() -> R<Found> {
    let r = integrity::check()?;
    if r.g("ok").is_null() {
        return Ok(("info", r.str_or("note", ""), "Seal an integrity baseline from a known-good state to enable tamper detection."));
    }
    if r.t("ok") {
        return good(&format!("All {} monitored files match the sealed baseline.", r.i("total")));
    }
    let n: usize = ["changed", "added", "removed"].iter().map(|k| r.arr(k).len()).sum();
    Ok(("high", format!("{n} of AVT's own files differ from the sealed baseline (changed/added/removed)."), "If you did not make these changes, treat this instance as suspect: investigate, then re-seal the baseline from a clean copy."))
}
/// Id, title, the check, and what is said when it cannot run
const CHECKS: [Check; 11] = [
    ("accounts", "User accounts and RBAC", accounts, "Could not determine account state"),
    ("binding", "Network exposure", binding, "Could not check"),
    ("setup_code", "One-time setup code", setup_code, "Could not check"),
    ("audit", "Audit-log integrity", audit_chain, "Could not verify the audit chain"),
    ("vault", "Secrets at rest", vault, "Could not check"),
    ("master_key", "Vault master key", master_key, "Could not check"),
    ("cookie_secure", "Session cookie flag", cookie_secure, "Could not check"),
    ("admin_mfa", "Two-factor for privileged accounts", admin_mfa, "Could not check"),
    ("ratelimit", "Login rate limit", login_limit, "Could not check"),
    ("http_targets", "Plain-HTTP monitoring targets", http_targets, "Could not check"),
    ("self_integrity", "AVT code integrity", own_files, "Could not check"),
];
fn scan() -> Value {
    let mut counts = json!({"high": 0, "warn": 0, "info": 0, "ok": 0});
    let (mut score, mut found) = (100, vec![]);
    for (id, title, check, failed) in CHECKS {
        let (sev, detail, fix) = check().unwrap_or_else(|e| ("info", format!("{failed} ({}).", e.name), ""));
        counts.put(sev, counts.i(sev) + 1);
        score -= match sev {
            "high" => 25,
            "warn" => 8,
            _ => 0,
        };
        found.push(json!({"id": id, "title": title, "severity": sev, "detail": detail, "fix": fix}));
    }
    found.sort_by_key(|f| ["high", "warn", "info", "ok"].iter().position(|s| *s == f.s("severity")));
    json!({"ts": now(), "score": score.clamp(0, 100), "counts": counts, "findings": found, "note": "Read-only self-check. AVT reports issues and suggested fixes but never changes anything on its own; applying a fix is always your decision."})
}
pub fn routes(m: &str, s: &[&str], _: &Value) -> Routed {
    if m == "GET" && s.starts_with(&["api", "x", "selfscan"]) { ok(scan()) } else { Ok(None) }
}
