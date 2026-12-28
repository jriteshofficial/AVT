//! app.py: puts the modules together. The Python version lets later modules replace functions of earlier ones and append to
//! hook lists while it starts; here the resulting order is written down once.
use crate::http::{Refusal, Req, Routed};
use crate::py::*;
use crate::vault::Place;
use crate::*;

/// Every module's routes, newest first: the first one that answers wins.
pub fn routes(h: &Req, m: &str, p: &str, s: &[&str], d: &Value) -> Routed {
    macro_rules! first {
        ($($e:expr),* $(,)?) => { $(if let Some(r) = $e? { return Ok(Some(r)); })* };
    }
    first!(
        obs::routes(m, s, d),
        evolve::routes(m, s, d),
        vault::routes(m, s, d),
        backup::routes(m, s, d),
        integrity::routes(m, s, d),
        triage::routes(m, s, d),
        selfscan::routes(m, s, d),
        oncall::routes(m, p, s, d),
        origin::routes(m, s, d),
        nx54::phone_routes(h, m, p, d),
        nx54::routes(m, s, d),
        nextgen::routes(m, s, d),
        analyze::routes(m, s, d),
        honey::routes(m, s, d),
        winpack::routes(m, s, d),
        nx53::routes(m, s, d),
        nx52::routes(m, s, d),
        connect::routes(m, s, d),
        nx5::routes(m, s, d),
        geo::routes(m, s, d),
        mail::routes(m, s, d),
        auth::routes(h, m, p, s, d),
        ui::routes(m, s, d),
        evidence::routes(m, s, d),
        maya::routes(m, s, d),
        twin::routes(m, s, d),
        live::routes(m, s, d),
        hub::routes(m, s, d),
        team::routes(m, s, d),
        ops::routes(m, s, d),
        xm::routes(m, s, d),
        sec::routes(m, s, d),
        plus::routes(m, s, d),
        net::routes(m, s, d),
    );
    Ok(None)
}
/// Checks before a request is handled; the first refusal is the answer. A paired phone signs its own requests.
pub fn guards(h: &Req, m: &str, p: &str) -> R<Refusal> {
    if let Some(r) = connect::guard(h, m, p) {
        return Ok(Some(r));
    }
    if let Some(r) = sec::guard(h, m, p)? {
        return Ok(Some(r));
    }
    if nx54::is_phone(p) {
        return Ok(None);
    }
    if let Some(r) = auth::guard(h, m, p)? {
        return Ok(Some(r));
    }
    Ok(if auth::enabled() { None } else { ops::guard(h, m, p) })
}
pub fn body_limit(p: &str) -> i64 {
    match p {
        "/api/x/evupload" => evidence::BODY_LIMIT,
        "/api/x/analyse" => 55_928_149,
        "/api/x/phish" => 20_975_616,
        "/api/x/backup" => 4096,
        _ => 1_000_000,
    }
}
const ON_INCIDENT: [fn(i64) -> R<()>; 6] = [core::alert, net::autopilot, team::dispatch, nextgen::auto_route, nx54::on_incident, oncall::on_incident];
/// What happens when an incident opens; each in a thread of its own.
pub fn on_incident(iid: i64) {
    for f in ON_INCIDENT {
        std::thread::spawn(move || f(iid));
    }
}
pub fn more_secret_places() -> R<Vec<Place>> {
    nx53::secret_places()
}

/// Tables, stored settings and migrations, in the order the Python version installs its modules
fn install() -> R<()> {
    vault::hooks()?;
    for init in [core::init, net::init, sec::init, ops::init, team::init, hub::init, live::init, twin::init, evidence::init, auth::init, mail::init, nx5::init, connect::init, nx52::init, nx53::init, honey::init, analyze::init, nextgen::init, nx54::init, oncall::init, evolve::init] {
        init()?;
    }
    plus::install()?;
    net::install()?;
    team::install()?;
    twin::install()?;
    obs::install();
    migrate::run()?;
    integrity::install();
    vault::install()
}
fn start() {
    for start in [plus::start, net::start, sec::start, xm::start, ops::start, hub::start, mail::start, connect::start, nx52::start, honey::start, nx54::start, oncall::start, evolve::start] {
        start();
    }
}

// ------------------------------------------------------------------ the command line
const USAGE: &str = "usage: avt [-h] [--host HOST] [--port PORT] [--syslog-port SYSLOG_PORT] [--no-seed] [--no-sim] [--no-browser] [--no-login]";
const HELP: &str = "
  avt [--host 0.0.0.0] [--port 8080]   start AVT
  avt --no-login                        start without accounts; only this computer can connect
  avt --selftest                        check this computer
  avt --reset-pin                       remove the old single-user Admin PIN
  avt --recover-admin NAME              break-glass recovery link for the Super Administrator (prints a 1-hour link)
  avt --backup [LABEL]                  encrypted backup into the backups folder (asks for a passphrase)
  avt --verify-backup FILE              decrypt and check a backup without touching live data
  avt --restore FILE                    restore a verified backup (stop AVT first; current data is kept as *.pre-restore-*)
  avt --rotate-key                      new vault key; every stored secret is re-encrypted
  avt --revoke-key KEY_ID               delete a retired vault key (refused while still in use)
  avt --migrate                         apply database migrations and exit
The backup passphrase can also come from the AVT_BACKUP_PASSPHRASE environment variable (for scheduled backups).";

fn die(msg: &str, code: i32) -> ! {
    eprintln!("{msg}");
    std::process::exit(code)
}
/// Ask for a passphrase without showing it.
fn hidden(prompt: &str) -> R<String> {
    use std::io::Write;
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let mut l = String::new();
    let (r, hidden) = crate::os::hide_typing(|| std::io::stdin().read_line(&mut l));
    if hidden {
        eprintln!();
    }
    r?;
    Ok(l.trim_end_matches(['\n', '\r']).into())
}
fn passphrase(confirm: bool) -> R<String> {
    if let Some(p) = db::env("AVT_BACKUP_PASSPHRASE") {
        return Ok(p);
    }
    let p = hidden("Backup passphrase (12+ characters): ")?;
    if confirm && hidden("Repeat the passphrase: ")? != p {
        die("The two passphrases are not the same.", 1);
    }
    Ok(p)
}
/// The word after an option, "" when there is none
fn after(args: &[String], f: &str) -> String {
    args.iter().skip_while(|a| *a != f).nth(1).filter(|a| !a.starts_with("--")).cloned().unwrap_or_default()
}
/// Runs before AVT opens its database: Windows does not move a file that is open, and the old database may be damaged.
fn restore(args: &[String]) -> R<i32> {
    if std::net::TcpStream::connect(("127.0.0.1", 8080)).is_ok() {
        die("AVT seems to be running on port 8080. Stop it first, then restore.", 1);
    }
    let r = backup::restore(&after(args, "--restore"), &passphrase(false)?)?;
    println!("{}", dumps_indent(&r, 1));
    Ok(!r.t("ok") as i32)
}
/// One-shot commands; None when AVT should start normally.
fn command(args: &[String]) -> R<Option<i32>> {
    let has = |f: &str| args.iter().any(|a| a == f);
    let arg = |f: &str| after(args, f);
    let console = auth::console_actor();
    let log = |action: &str, target: &str, meta: Value| auth::audit_as(action, target, "ok", meta, Some(&console));
    let code = |good: bool| Some(!good as i32);
    if has("--reset-pin") {
        ops::reset_pin()?;
        println!("The admin PIN and security question were removed. Start AVT normally now.");
    } else if has("--migrate") {
        println!("Migrations applied: {}", migrate::applied()?.iter().map(|m| m.s("id")).collect::<Vec<_>>().join(", "));
    } else if has("--recover-admin") {
        println!("\n  Open this link within one hour to choose a new password (two-step sign-in is reset):\n  {}\n", auth::issue_recovery(&arg("--recover-admin"))?);
    } else if has("--backup") {
        let r = backup::create(&passphrase(true)?, &arg("--backup"))?;
        log("backup.created", r.s("name"), json!({"size": r.g("size"), "files": r.g("files"), "source": "console"}))?;
        println!("Backup written: {} ({} bytes, {} files, sha256 {})", backup::DIR.join(r.s("name")).display(), r.i("size"), r.i("files"), r.s("sha256"));
    } else if has("--verify-backup") {
        let r = backup::verify(&std::fs::read(arg("--verify-backup"))?, &passphrase(false)?)?;
        println!("{}", dumps_indent(&r, 1));
        return Ok(code(r.t("ok")));
    } else if has("--rotate-key") {
        let r = vault::rotate()?;
        let (new, old) = (r.s("new"), r.s("old"));
        log("vault.key_rotated", new, json!({"old": old, "resealed": r.g("resealed"), "source": "console"}))?;
        println!("New key {new} is active; {} secret(s) re-encrypted. Old key {old} is retired; revoke it with --revoke-key {old}.", r.i("resealed"));
    } else if has("--revoke-key") {
        let r = vault::revoke(&arg("--revoke-key"))?;
        log("vault.key_revoked", r.s("revoked"), json!({"source": "console"}))?;
        println!("Key revoked: {}", r.s("revoked"));
    } else if has("--selftest") {
        start();
        sleep(2.5);
        let res = plus::health();
        for h in &res {
            println!("[{}] {}: {}", if h.t("ok") { "PASS" } else { "FAIL" }, h.s("name"), pystr(h.g("detail")));
        }
        return Ok(code(res.iter().all(|h| h.t("ok"))));
    } else {
        return Ok(None);
    }
    Ok(Some(0))
}
fn parse(args: &[String]) -> core::Args {
    let bad = |m: String| -> ! { die(&format!("{USAGE}\navt: error: {m}"), 2) };
    let mut a = core::Args { host: "127.0.0.1".into(), port: 8080, syslog: 5514, no_seed: false, no_sim: false, no_browser: false, no_login: false };
    let mut it = args.iter();
    while let Some(f) = it.next() {
        let (name, given) = f.split_once('=').map_or((f.as_str(), None), |(n, v)| (n, Some(v.to_string())));
        let mut value = || given.clone().or_else(|| it.next().cloned()).unwrap_or_else(|| bad(format!("argument {name}: expected one argument")));
        let port = |v: String| v.parse().unwrap_or_else(|_| bad(format!("argument {name}: invalid int value: '{v}'")));
        match name {
            "--host" => a.host = value(),
            "--port" => a.port = port(value()),
            "--syslog-port" => a.syslog = port(value()),
            "--no-seed" => a.no_seed = true,
            "--no-sim" => a.no_sim = true,
            "--no-browser" => a.no_browser = true,
            "--no-login" => a.no_login = true,
            _ => bad(format!("unrecognized arguments: {f}")),
        }
    }
    a
}
pub fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        return println!("{USAGE}\n{HELP}");
    }
    let run = || -> R<i32> {
        if args.iter().any(|a| a == "--restore") {
            return restore(&args);
        }
        install()?;
        if let Some(code) = command(&args)? {
            return Ok(code);
        }
        let a = parse(&args);
        core::configure(&a)?;
        start();
        core::main(a)?;
        Ok(0)
    };
    match run() {
        Ok(code) => std::process::exit(code),
        Err(e) if e.is_value() => die(&e.msg, 1),
        Err(e) => die(&format!("{}: {}", e.name, e.msg), 1),
    }
}
