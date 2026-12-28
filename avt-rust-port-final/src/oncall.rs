//! avt_oncall.py: on-call escalation for unattended High and Critical alerts, with a Maya voice call. AVT walks a ladder:
//! Telegram to the primary on-call, then a voice call, then the next tier. A recipient can acknowledge, escalate or mark a
//! false positive from a one-time signed link or the phone keypad. It never runs a containment action on its own.
use crate::fetch::{self, Ask};
use crate::http::{Reply, Req, Routed, ok};
use crate::py::*;
use crate::{auth, bail, connect, core, db, nextgen, plus, q, q1, rx, sec, vault, x};
use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::sync::{LazyLock, Mutex};

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/oncall.json")).unwrap());
const PRESENCE_TTL: f64 = 90.0; // a dashboard counts as attended for this many seconds after its last heartbeat
const ACTIONS: [&str; 3] = ["acknowledge", "escalate", "false_positive"];
const DONE: [&str; 3] = ["acknowledged", "false_positive", "handled"];

pub fn init() -> R<()> {
    db::script("CREATE TABLE IF NOT EXISTS escalations(id INTEGER PRIMARY KEY, incident_id INTEGER, sev TEXT, title TEXT, asset TEXT, started REAL, deadline REAL, state TEXT, step INTEGER DEFAULT 0, acked_by TEXT, acked_via TEXT, acked_at REAL, log TEXT);
CREATE TABLE IF NOT EXISTS oncall_nonce(nonce TEXT PRIMARY KEY, escalation_id INTEGER, expires REAL, used REAL);
CREATE TABLE IF NOT EXISTS presence(uid TEXT PRIMARY KEY, name TEXT, last_beat REAL)")
}

// ------------------------------------------------------------------ settings and small helpers
fn cfg() -> R {
    let mut c = T.g("DEF").clone();
    if let Some(r) = q1!("SELECT v FROM settings WHERE k='oncall'")? {
        c.merge(&loads_or(r.s("v"), json!({})));
    }
    Ok(c)
}
fn put(k: &str, v: &str) -> R<()> {
    x!("INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)", k, v).map(|_| ())
}
fn secret() -> R<String> {
    if let Some(r) = q1!("SELECT v FROM settings WHERE k='oncall_secret'")? {
        return Ok(r.s("v").into());
    }
    let v = token_hex(32);
    put("oncall_secret", &v)?;
    Ok(v)
}
fn aud(action: &str, target: &str, meta: Value, result: &str) {
    let _ = auth::audit(action, cut(target, 120), result, meta);
}
fn quiet(c: &Value) -> bool {
    let (a, b, t) = (c.s("quiet_start"), c.s("quiet_end"), strftime("%H:%M", now()));
    let t = t.as_str();
    if a.is_empty() || b.is_empty() { false } else if a <= b { a <= t && t < b } else { t >= a || t < b }
}
fn public(c: &Value) -> Value {
    let mut c = c.clone();
    for (k, f) in [("telegram", "token"), ("twilio", "token"), ("twilio", "sid")] {
        let on = c.g(k).t(f);
        c[k].put(f, on);
    }
    c.put("_demo", plus::get().t("demo"));
    c
}

// ------------------------------------------------------------------ presence
static BEATS: LazyLock<Mutex<IndexMap<String, (f64, String)>>> = LazyLock::new(Default::default);
fn beat(uid: &str, name: &str) -> Value {
    let (uid, name) = (if uid.is_empty() { "local" } else { uid }, if name.is_empty() { "analyst" } else { name });
    BEATS.lock().unwrap().insert(uid.into(), (now(), name.into()));
    let _ = x!("INSERT OR REPLACE INTO presence(uid,name,last_beat) VALUES(?,?,?)", uid, name, now());
    json!({"ok": true, "attended": attended()})
}
fn watching() -> Vec<String> {
    let t = now();
    BEATS.lock().unwrap().values().filter(|b| t - b.0 < PRESENCE_TTL).map(|b| b.1.clone()).collect()
}
fn attended() -> bool {
    !watching().is_empty()
}

// ------------------------------------------------------------------ escalation lifecycle
fn row(eid: i64) -> R<Option<Value>> {
    let Some(mut e) = q1!("SELECT * FROM escalations WHERE id=?", eid)? else { return Ok(None) };
    e.put("log", loads(&e.or_str("log", "[]"))?);
    Ok(Some(e))
}
fn save_row(e: &Value) -> R<()> {
    x!("UPDATE escalations SET state=?, step=?, acked_by=?, acked_via=?, acked_at=?, log=? WHERE id=?", e.g("state"), e.g("step"), e.g("acked_by"), e.g("acked_via"), e.g("acked_at"), dumps(e.g("log")), e.g("id")).map(|_| ())
}
fn log_add(e: &mut Value, text: impl Into<String>) {
    e["log"].as_array_mut().unwrap().push(json!({"ts": now(), "text": text.into()}));
}
fn close(e: &mut Value, state: &str, why: &str) -> R<()> {
    e.put("state", state);
    log_add(e, why);
    save_row(e)
}
fn weight(sev: &str) -> i64 {
    ["low", "medium", "high", "critical"].iter().position(|s| *s == sev).map_or(0, |i| i as i64 + 1)
}
/// Open an escalation for a High or Critical incident, unless one is already open for it.
pub fn on_incident(iid: i64) -> R<()> {
    let c = cfg()?;
    if !c.t("on") {
        return Ok(());
    }
    let i = core::inc(iid)?;
    if weight(i.s("sev")) < weight(c.s("min_sev")) || q1!("SELECT 1 FROM escalations WHERE incident_id=? AND state IN ('pending','running')", iid)?.is_some() {
        return Ok(());
    }
    let (t, wait) = (now(), pystr(c.g("timeout")));
    let log = json!([{"ts": t, "text": format!("{} incident opened. Window of {wait}s for someone to acknowledge at the dashboard.", title(i.s("sev")))}]);
    let eid = x!("INSERT INTO escalations(incident_id,sev,title,asset,started,deadline,state,step,log) VALUES(?,?,?,?,?,?,?,?,?)", iid, i.g("sev"), i.g("title"), or_s(i.g("asset")), t, t + c.f("timeout"), "pending", 0, dumps(&log))?;
    aud("escalation.open", &format!("incident #{iid}"), json!({"escalation": eid, "sev": i.g("sev")}), "ok");
    Ok(())
}
fn tier_of(p: &Value) -> i64 {
    if p.has("tier") { p.i("tier") } else { 3 }
}
fn tiers(c: &Value) -> BTreeSet<i64> {
    c.arr("contacts").iter().map(tier_of).collect()
}
/// The ordered steps (tier, channel): each tier gets a message, then a call, before the next one is tried
fn ladder(c: &Value) -> Vec<(i64, &'static str)> {
    let t = tiers(c);
    let t = if t.is_empty() { BTreeSet::from([1]) } else { t };
    t.into_iter().flat_map(|t| [(t, "telegram"), (t, "voice")]).collect()
}
fn at_tier(c: &Value, tier: i64) -> Vec<&Value> {
    c.arr("contacts").iter().filter(|p| tier_of(p) == tier).collect()
}
/// A person gave the incident an owner; automatic routing does not show that anyone has seen it.
fn assigned(iid: i64) -> bool {
    q1!("SELECT 1 FROM inc_assign WHERE iid=? AND auto=0", iid).is_ok_and(|r| r.is_some())
}
fn tick() -> R<()> {
    let c = cfg()?;
    if !c.t("on") {
        return Ok(());
    }
    let t = now();
    for r in q!("SELECT id FROM escalations WHERE state IN ('pending','running')")? {
        let Some(mut e) = row(r.i("id"))? else { continue };
        let Ok(i) = core::inc(e.i("incident_id")) else {
            e.put("state", "gone");
            save_row(&e)?;
            continue;
        };
        if i.s("status") == "resolved" {
            close(&mut e, "handled", "Incident resolved; escalation closed.")?;
            continue;
        }
        // acknowledged at the dashboard: an owner was assigned while someone was watching
        if e.s("state") == "pending" && assigned(e.i("incident_id")) && attended() {
            close(&mut e, "handled", "Picked up at the dashboard; no escalation needed.")?;
            continue;
        }
        let late = t - e.f("deadline");
        if e.s("state") == "pending" {
            if late < 0.0 || (attended() && now() - e.f("deadline") <= c.f("timeout")) {
                continue; // still in time, or someone is watching: give the grace window
            }
            close(&mut e, "running", "Nobody acknowledged in time. Starting the escalation ladder.")?;
        }
        let steps = ladder(&c);
        let (due, n) = ((late / c.f("step_delay").max(30.0)).floor() as i64, steps.len() as i64);
        while e.i("step") <= due.min(n - 1) {
            let step = e.i("step");
            let (tier, channel) = steps[step as usize];
            fire(&mut e, &c, tier, channel);
            e.put("step", step + 1);
            save_row(&e)?;
        }
        if e.i("step") >= n && due > n + 1 {
            close(&mut e, "exhausted", "Escalation ladder exhausted without an acknowledgement.")?;
        }
    }
    Ok(())
}
fn fire(e: &mut Value, c: &Value, tier: i64, channel: &str) {
    let people = at_tier(c, tier);
    if people.is_empty() {
        return log_add(e, format!("No tier-{tier} contact configured; skipping."));
    }
    if quiet(c) && !(e.s("sev") == "critical" && c.t("quiet_critical_only")) {
        return log_add(e, "Quiet hours: holding non-critical notifications.");
    }
    for p in people {
        let r = match channel {
            "telegram" if p.t("telegram") => send_telegram(e, c, p),
            "voice" if p.t("phone") => call(e, c, p),
            _ => Ok(format!("{}: no {channel} address configured.", p.s("name"))),
        };
        log_add(e, r.unwrap_or_else(|x| format!("{} via {channel} failed: {}", p.s("name"), cut(&x.msg, 80))));
    }
    aud("escalation.step", &format!("escalation {}", e.i("id")), json!({"tier": tier, "channels": [channel]}), "ok");
}

// ------------------------------------------------------------------ one-time signed acknowledge links
fn sign(eid: &str, nonce: &str) -> R<String> {
    Ok(cut(&hex(&auth::hmac_sha256(secret()?.as_bytes(), format!("{eid}:{nonce}").as_bytes())), 32).into())
}
fn mint(eid: i64, ttl: f64) -> R<String> {
    let nonce = token_urlsafe(16);
    x!("INSERT OR REPLACE INTO oncall_nonce(nonce,escalation_id,expires,used) VALUES(?,?,?,NULL)", nonce, eid, now() + ttl)?;
    Ok(format!("{eid}.{nonce}.{}", sign(&eid.to_string(), &nonce)?))
}
fn verify(tok: &str) -> R<(i64, String)> {
    let p: Vec<&str> = tok.splitn(3, '.').collect();
    let [eid, nonce, sig] = p[..] else { return Err(Ex::perm("Bad link.")) };
    let bad = || Ex::perm("This link is not valid.");
    if !same(sig.as_bytes(), sign(eid, nonce)?.as_bytes()) {
        return Err(bad());
    }
    let eid = int_str(eid)?;
    let r = q1!("SELECT * FROM oncall_nonce WHERE nonce=? AND escalation_id=?", nonce, eid)?.ok_or_else(bad)?;
    if r.t("used") {
        return Err(Ex::perm("This link was already used."));
    }
    if r.f("expires") < now() {
        return Err(Ex::perm("This link has expired."));
    }
    Ok((eid, nonce.into()))
}
fn briefing(e: &Value) -> String {
    let i = core::inc(e.i("incident_id")).unwrap_or(json!({}));
    let part = |k: &str, before: &str, after: &str| if i.t(k) { format!("{before}{}{after}", pystr(i.g(k))) } else { String::new() };
    format!("{} incident #{}: {}. Device {}. {}{}Nobody has picked it up. Acknowledge to take it, escalate to pass it on, or mark it a false positive.", e.s("sev").to_uppercase(), e.i("incident_id"), e.s("title"), e.or_str("asset", "unknown"), part("mitre", "Technique ", ". "), part("why", "", " "))
}

// ------------------------------------------------------------------ applying an action (link, keypad, dashboard, simulator)
fn act(eid: i64, action: &str, via: &str, who: &str) -> R {
    if !ACTIONS.contains(&action) && action != "repeat" {
        bail!("Unknown action.");
    }
    let mut e = row(eid)?.ok_or_else(|| Ex::value("That escalation does not exist."))?;
    if action == "repeat" {
        return Ok(json!({"ok": true, "say": briefing(&e)}));
    }
    if DONE.contains(&e.s("state")) {
        return Ok(json!({"ok": true, "already": true, "state": e.g("state"), "say": "This alert was already handled."}));
    }
    let (by, c) = (if who.is_empty() { via } else { who }, cfg()?);
    let done = |e: &mut Value, state: &str| e.merge(&json!({"state": state, "acked_by": by, "acked_via": via, "acked_at": now()}));
    let say = match action {
        "acknowledge" => {
            done(&mut e, "acknowledged");
            log_add(&mut e, format!("Acknowledged by {by} ({via})."));
            if !who.is_empty() {
                let uid = c.arr("contacts").iter().find(|p| p.s("name") == who).map_or(who.into(), |p| p.or_str("uid", who));
                let _ = nextgen::assign(e.g("incident_id"), &uid.into());
            }
            "Acknowledged. The alert is yours. Open AVT to respond; containment still needs your approval there."
        }
        "escalate" => {
            let steps = ladder(&c);
            let cur = steps[(e.i("step").max(0) as usize).min(steps.len() - 1)].0;
            match tiers(&c).into_iter().find(|t| *t > cur) {
                Some(next) => {
                    let at = steps.iter().position(|s| s.0 == next).unwrap_or(0);
                    e.merge(&json!({"step": at, "deadline": now(), "state": "running"}));
                    log_add(&mut e, format!("Escalated by {by} to tier {next}."));
                    "Escalating to the next on-call person now."
                }
                None => {
                    log_add(&mut e, format!("Escalate requested by {by}, but no higher tier exists."));
                    "There is no higher tier to escalate to."
                }
            }
        }
        _ => {
            done(&mut e, "false_positive");
            log_add(&mut e, format!("Marked a false positive by {by} ({via})."));
            let _ = core::add_log(None::<i64>, "oncall", "info", &format!("Incident #{} marked a possible false positive via {via}.", e.i("incident_id")));
            "Marked as a false positive. It will be reviewed. Thank you."
        }
    };
    save_row(&e)?;
    aud(&format!("escalation.{action}"), &format!("escalation {eid}"), json!({"via": via, "who": who}), "ok");
    Ok(json!({"ok": true, "state": e.g("state"), "say": say}))
}
fn act_token(tok: &str, action: &str, who: &str) -> R {
    redeem(tok, None, action, "link", who)
}

fn redeem(tok: &str, requested: Option<i64>, action: &str, via: &str, who: &str) -> R {
    let (eid, nonce) = verify(tok)?;
    if requested.is_some_and(|id| id != eid) {
        bail!("Invalid alert reference.");
    }
    if action != "repeat" && crate::xn!("UPDATE oncall_nonce SET used=? WHERE nonce=? AND escalation_id=? AND used IS NULL AND expires>=?", now(), nonce, eid, now())? != 1 {
        bail!("The response link has expired or was already used.");
    }
    act(eid, action, via, who)
}

// ------------------------------------------------------------------ Telegram
fn token(c: &Value, service: &str, name: &str) -> R<String> {
    let v = c.g(service).s("token");
    if v.is_empty() { Ok(String::new()) } else { vault::unseal(name, v) }
}
fn post_form(url: &str, form: &[(&str, &str)], auth: Option<&str>, timeout: f64) -> R<fetch::Got> {
    let mut a = Ask::post(url, urlencode(form), timeout).head("User-Agent", "AVT").head("Content-Type", "application/x-www-form-urlencoded");
    if let Some(v) = auth {
        a = a.head("Authorization", v);
    }
    fetch::open(a)
}
fn telegram(token: &str, form: &[(&str, &str)]) -> R<()> {
    let token = token.trim();
    if token.is_empty() { bail!("Save a Telegram bot token first."); }
    let base = db::env("AVT_TG_URL").unwrap_or("https://api.telegram.org".into()); // test stand-in override
    let r = post_form(&format!("{base}/bot{token}/sendMessage"), form, None, 10.0).map_err(|err| {
        Ex::value(match err.http.as_deref().map(|h| h.0) {
            Some(400) => "Telegram HTTP 400. Start a chat with the bot and check the chat ID.",
            Some(401 | 404) => "Telegram rejected the bot token. Check the token from BotFather.",
            Some(403) => "Telegram HTTP 403. Unblock the bot or grant it permission to send messages.",
            Some(429) => "Telegram rate limit. Wait before retrying.",
            _ => "Telegram delivery failed. Check the connection to Telegram.",
        })
    })?;
    let body = if r.body.is_empty() { json!({}) } else { r.json()? };
    if body.t("ok") { Ok(()) } else { Err(Ex::runtime(body.str_or("description", "Telegram refused the message"))) }
}
/// Both senders answer with the line for the escalation's log.
fn send_telegram(e: &Value, c: &Value, p: &Value) -> R<String> {
    let (name, tok) = (p.s("name"), token(c, "telegram", "tg_token")?);
    if tok.is_empty() {
        return Ok(format!("{name}: Telegram is not configured."));
    }
    let (link, public) = (mint(e.i("id"), 3600.0)?, c.g("twilio").s("public_url"));
    let end = if public.is_empty() { "\n\n(Open AVT to acknowledge.)".into() } else { format!("\n\nRespond: {}/ack?t={}", public.trim_end_matches('/'), quote(&link, "/")) };
    telegram(&tok, &[("chat_id", p.s("telegram")), ("text", &format!("{}{end}", briefing(e))), ("disable_web_page_preview", "true")])?;
    Ok(format!("Telegram sent to {name}."))
}
fn tg_test() -> R {
    let mut c = cfg()?;
    let Some(to) = c.arr("contacts").iter().find(|p| p.t("telegram")).map(|p| p.s("telegram").to_string()) else {
        c["telegram"].merge(&json!({"state": "failed", "error": "Add a contact with a Telegram chat ID first."}));
        put("oncall", &dumps(&c))?;
        return Ok(public(&c));
    };
    let r = telegram(&token(&c, "telegram", "tg_token")?, &[("chat_id", &to), ("text", "AVT on-call test: alerts will arrive here.")]);
    c["telegram"].merge(&match &r {
        Ok(()) => json!({"state": "connected", "error": ""}),
        Err(e) => json!({"state": "failed", "error": cut(&e.msg, 140)}),
    });
    put("oncall", &dumps(&c))?;
    aud("oncall.telegram.test", "", json!({"state": c.g("telegram").g("state")}), if r.is_ok() { "ok" } else { "failed" });
    Ok(public(&c))
}

// ------------------------------------------------------------------ Twilio voice (Maya reads the briefing; keypad replies)
fn call(e: &Value, c: &Value, p: &Value) -> R<String> {
    let (tw, tok, name) = (c.g("twilio"), token(c, "twilio", "twilio_token")?, p.s("name"));
    if tok.is_empty() || !["sid", "from_", "public_url"].iter().all(|k| tw.t(k)) {
        return Ok(format!("{name}: voice calling is not fully configured."));
    }
    if !tw.s("public_url").starts_with("https://") { bail!("Calls require a public HTTPS address."); }
    let url = format!("{}/api/voice/twiml?e={}&t={}", tw.s("public_url").trim_end_matches('/'), e.i("id"), quote(&mint(e.i("id"), 1800.0)?, "/"));
    let base = db::env("AVT_TWILIO_URL").unwrap_or("https://api.twilio.com".into());
    post_form(&format!("{base}/2010-04-01/Accounts/{}/Calls.json", tw.s("sid")), &[("To", p.s("phone")), ("From", tw.s("from_")), ("Url", &url), ("Method", "GET")], Some(&connect::basic(tw.s("sid"), &tok)), 12.0)
        .map_err(|e| Ex::value(match e.http.as_deref() {
            Some((status, body)) => {
                let j = loads_or(body, json!({}));
                format!("Twilio HTTP {status} ({}). Check SID, caller ID and destination.", j.or_str("code","unknown"))
            }
            None => "Unable to reach Twilio. Check connectivity.".into(),
        }))?;
    Ok(format!("Voice call placed to {name}."))
}
fn xml(body: &str) -> Reply {
    Reply::bytes(format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Response>{body}</Response>"), "application/xml")
}
fn say(t: &str) -> String {
    format!("<Say voice=\"Polly.Joanna\">{}</Say>", t.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;"))
}
/// The outbound call: Maya reads the briefing, then waits for one keypad digit.
fn twiml(eid: &Value, tok: &str) -> Reply {
    let Ok((id, _)) = verify(tok) else { return xml("<Hangup/>") };
    if int(eid).ok() != Some(id) { return xml("<Hangup/>"); }
    let e = row(id).ok().flatten();
    let text = e.as_ref().map_or("This alert has been handled. Goodbye.".into(), briefing);
    if e.is_none_or(|e| DONE.contains(&e.s("state"))) {
        return xml(&format!("{}<Hangup/>", say(&text)));
    }
    xml(&format!("{}<Gather numDigits=\"1\" action=\"/api/voice/gather?e={}&amp;t={}\" method=\"POST\" timeout=\"12\">{}</Gather>{}", say(&text), id, quote(tok, "/"),
        say("Press 1 to acknowledge. Press 2 to escalate to the next person. Press 3 to hear this again. Press 9 to mark a false positive."), say("No response received. Goodbye.")))
}
fn gather(eid: &Value, tok: &str, digit: &str) -> Reply {
    let end = |t: &str| xml(&format!("{}<Hangup/>", say(t)));
    let action = match digit.trim() {
        "1" => "acknowledge",
        "2" => "escalate",
        "3" => "repeat",
        "9" => "false_positive",
        _ => return end("Sorry, I did not understand. Goodbye."),
    };
    // every digit (repeat included) must present a valid token; fails closed
    match int(eid).and_then(|id| redeem(tok, Some(id), action, "voice", "")) {
        Err(e) => end(cut(&e.msg, 120)),
        Ok(_) if action == "repeat" => twiml(eid, tok),
        Ok(out) => {
            aud("escalation.voice", &format!("escalation {}", pystr(eid)), json!({"digit": digit, "action": action}), "ok");
            end(out.s("say"))
        }
    }
}

// ------------------------------------------------------------------ status, demo simulator
fn status() -> R {
    let mut out = q!("SELECT * FROM escalations ORDER BY id DESC LIMIT 40")?;
    for e in &mut out {
        let l = loads(&e.or_str("log", "[]"))?;
        e.put("log", l);
    }
    let active: Vec<Value> = out.iter().filter(|e| matches!(e.s("state"), "pending" | "running")).cloned().collect();
    Ok(json!({"config": public(&cfg()?), "attended": attended(), "watching": watching(), "escalations": out, "active": active}))
}
/// The latest active escalation, for the on-screen virtual phone. Demo mode only.
fn sim_pending() -> R {
    if !plus::get().t("demo") {
        return Ok(json!({"active": false, "demo": false}));
    }
    let Some(r) = q1!("SELECT id FROM escalations WHERE state IN ('pending','running') ORDER BY id DESC LIMIT 1")? else { return Ok(json!({"active": false})) };
    let (e, c) = (row(r.i("id"))?.ok_or_else(Ex::index)?, cfg()?);
    let to = at_tier(&c, tiers(&c).first().copied().unwrap_or(1)).first().map_or("Primary on-call".into(), |p| p.str_or("name", "on-call"));
    Ok(json!({"active": true, "id": e.g("id"), "sev": e.g("sev"), "title": e.g("title"), "asset": e.g("asset"), "incident": e.g("incident_id"), "to": to, "briefing": briefing(&e), "token": mint(e.i("id"), 3600.0)?,
        "note": "Demo: this virtual phone drives the real escalation. Pressing a key acknowledges, escalates or flags — it never runs containment."}))
}
/// Demo helper: run a scenario that opens a critical incident so the simulator has something to show.
fn sim_trigger(scenario: &str) -> R {
    if !plus::get().t("demo") {
        return Err(Ex::perm("The simulator runs in demo mode only."));
    }
    sec::drill(if core::scenario(scenario).is_ok() { scenario } else { "ransom" }, &Value::Null, "fast")?;
    Ok(json!({"ok": true}))
}

// ------------------------------------------------------------------ settings
fn save(d: &Value) -> R {
    let mut c = cfg()?;
    for k in ["on", "quiet_critical_only"] {
        if d.has(k) {
            c.put(k, d.t(k));
        }
    }
    for k in ["timeout", "step_delay"] {
        if d.has(k) {
            c.put(k, int(d.g(k)).map_err(|_| Ex::value("Use a number of seconds."))?.clamp(30, 3600));
        }
    }
    if matches!(d.s("min_sev"), "critical" | "high" | "medium") {
        c.put("min_sev", d.s("min_sev"));
    }
    for k in ["quiet_start", "quiet_end"] {
        if d.has(k) {
            let v = or_s(d.g(k));
            if !v.is_empty() && !rx!(r"\A([01]\d|2[0-3]):[0-5]\d\z").is_match(&v) {
                bail!("Use a time like 22:00.");
            }
            c.put(k, v);
        }
    }
    if d.has("contacts") {
        let mut l = vec![];
        for p in d.arr("contacts").iter().take(20) {
            let keep = |k: &str, bad: &regex::Regex, n: usize| cut(&bad.replace_all(&p.str_or(k, ""), ""), n).to_string();
            let name = keep("name", rx!(r"[^\w .'\-]"), 40);
            if name.is_empty() {
                continue;
            }
            let tier = if p.has("tier") { int(p.g("tier")).map_or(3, |t| t.clamp(1, 5)) } else { 3 };
            l.push(json!({"name": name, "tier": tier, "phone": keep("phone", rx!(r"[^\d+]"), 20), "telegram": keep("telegram", rx!(r"[^\d@_a-zA-Z-]"), 40), "uid": cut(&p.str_or("uid", ""), 40)}));
        }
        c.put("contacts", l);
    }
    let (tg, tw) = (d.g("telegram"), d.g("twilio"));
    if tg.t("token") {
        c["telegram"].merge(&json!({"token": vault::seal("tg_token", cut(&pystr(tg.g("token")), 200))?, "state": "not_tested", "error": ""}));
    }
    if tg.t("forget") {
        c["telegram"].merge(&json!({"token": "", "state": "not_tested"}));
    }
    for k in ["sid", "from_", "public_url"] {
        if tw.has(k) {
            let v = or_s(tw.g(k));
            let v = cut(v.trim(), 300);
            if k == "sid" && v.is_empty() { continue; }
            if k == "public_url" && !v.is_empty() && !rx!(r"\Ahttps://[a-zA-Z0-9.-]+(:[0-9]{1,5})?/?\z").is_match(v) {
                bail!("Use the public HTTPS origin, such as https://avt.example.com, without a path.");
            }
            if v != c.g("twilio").s(k) {
                c["twilio"].put(k, v);
                c["twilio"].put("state", "not_tested");
                c["twilio"].put("error", "");
            }
        }
    }
    if tw.t("token") {
        c["twilio"].merge(&json!({"token": vault::seal("twilio_token", cut(&pystr(tw.g("token")), 200))?, "state": "not_tested"}));
    }
    if tw.t("forget") {
        c["twilio"].put("token", "");
    }
    put("oncall", &dumps(&c))?;
    aud("oncall.settings", "", json!({"on": c.g("on"), "contacts": c.arr("contacts").len()}), "ok");
    Ok(public(&c))
}

// ------------------------------------------------------------------ routes
fn me() -> (String, String) {
    auth::cur().map_or(("local".into(), "Analyst".into()), |u| (or_s(u.g("uid")), or_s(u.g("name"))))
}
/// Settings changes need settings.manage even though the route's own POST permission is lower.
fn manager() -> R<()> {
    if auth::enabled() && !auth::has("settings.manage") {
        return Err(Ex::perm("This needs the settings.manage permission."));
    }
    Ok(())
}
pub fn routes(m: &str, p: &str, s: &[&str], d: &Value) -> Routed {
    let tok = |k: &str| d.str_or(k, "");
    match (m, p) {
        ("GET", "/ack") => return ok(Reply::bytes(std::fs::read(db::BASE.join("web/ack.html"))?, "text/html")),
        // checked by its token; no login (the recipient is off-VPN)
        ("POST", "/api/oncall/act") => {
            if !ACTIONS.contains(&d.s("action")) {
                bail!("Pick acknowledge, escalate or false positive.");
            }
            return ok(act_token(&tok("token"), d.s("action"), cut(&tok("who"), 40))?);
        }
        ("GET", "/api/oncall/brief") => {
            let e = row(verify(&tok("t"))?.0)?.ok_or_else(Ex::index)?;
            return ok(json!({"id": e.g("id"), "sev": e.g("sev"), "title": e.g("title"), "asset": e.g("asset"), "incident": e.g("incident_id"), "briefing": briefing(&e), "state": e.g("state"), "actions": ACTIONS}));
        }
        (_, "/api/voice/twiml") => return ok(twiml(d.g("e"), &tok("t"))),
        ("POST", "/api/voice/gather") => return ok(gather(d.g("e"), &tok("t"), &tok("Digits"))),
        _ => {}
    }
    if !s.starts_with(&["api", "x", "oncall"]) {
        return Ok(None);
    }
    let a = s.get(3).copied().unwrap_or("");
    if m == "POST" && matches!(a, "save" | "telegram_test" | "sim_trigger") {
        manager()?;
    }
    ok(match (m, a) {
        ("GET", "") => status()?,
        ("POST", "beat") => {
            let (uid, name) = me();
            beat(&uid, &name)
        }
        ("POST", "save") => save(d)?,
        ("POST", "telegram_test") => tg_test()?,
        ("GET", "sim") => sim_pending()?,
        ("POST", "sim_trigger") => sim_trigger(&d.str_or("scenario", "ransom"))?,
        ("POST", "ack") => act(int(d.g("id"))?, &d.str_or("action", "acknowledge"), "dashboard", &me().1)?,
        _ => return Ok(None),
    })
}
/// The ack page, its API and the Twilio webhooks carry a one-time signed token instead of a session; each handler checks it.
pub fn open_path(_: &Req, _: &str, p: &str) -> bool {
    matches!(p, "/ack" | "/js/ack.js" | "/api/oncall/act" | "/api/oncall/brief" | "/api/voice/twiml" | "/api/voice/gather")
}
pub fn start() {
    std::thread::spawn(|| {
        loop {
            sleep(10.0);
            let _ = tick();
        }
    });
}
