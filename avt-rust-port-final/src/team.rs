//! avt_team.py: teams and approvals. The Command team finds problems and writes work orders; the Fix teams prepare the work.
//! NOTHING changes until the admin approves the work order. Every decision is written to the audit log.
use crate::core::{self, act_label, find_asset, ips_in, joined};
use crate::http::{Routed, ok, push};
use crate::py::*;
use crate::{auth, bail, db, net, ops, plus, q, q1, qn, rx, sec, voice as vc, x};
use indexmap::IndexMap;
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/team.json")).unwrap());
/// What a work order made by voice or chat will do once it is approved
pub type Job = Arc<dyn Fn() -> R<String> + Send + Sync>;
pub fn job(f: impl Fn() -> R<String> + Send + Sync + 'static) -> Job {
    Arc::new(f)
}
static FN: LazyLock<Mutex<HashMap<i64, Job>>> = LazyLock::new(Default::default);
thread_local! { static CHAT: RefCell<Option<Vec<Value>>> = const { RefCell::new(None) }; }

pub fn init() -> R<()> {
    db::script("CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, ts REAL, title TEXT, team TEXT, origin TEXT, status TEXT DEFAULT 'waiting', steps TEXT, result TEXT DEFAULT '', decided REAL DEFAULT 0);
CREATE TABLE IF NOT EXISTS layouts(profile TEXT PRIMARY KEY, data TEXT, ts REAL);")
}
pub fn boss() -> String {
    let n = net::get();
    let b = n.g("me").s("name").trim();
    if b.is_empty() { "Boss".into() } else { b.into() }
}
pub fn me() -> String {
    plus::get().s("mascot_name").into()
}
fn team(k: &str, f: &str) -> Value {
    T.g("TEAMS").g(k).g(f).clone()
}
fn row(mut r: Value) -> R {
    let steps = loads(&if r.t("steps") { pystr(r.g("steps")) } else { "[]".into() })?;
    let result = if r.t("result") { loads(r.s("result"))? } else { Value::Null };
    let (k, id) = (r.s("team").to_string(), r.i("id"));
    r.merge(&json!({"steps": steps, "result": result, "team_name": team(&k, "name"), "dept": team(&k, "dept"), "oid": format!("o{id}")}));
    Ok(r)
}
fn order(oid: i64) -> R {
    row(q1!("SELECT * FROM orders WHERE id=?", oid)?.ok_or_else(Ex::index)?)
}
fn shape(steps: &[Value]) -> Vec<(&Value, &Value)> {
    steps.iter().map(|s| (s.g("kind"), s.g("args"))).collect()
}
/// Write a work order. It waits for the admin. Asking twice for the same thing returns the order that is already waiting.
pub fn make(title: &str, tm: &str, steps: Vec<Value>, origin: Option<&str>, f: Option<Job>) -> R {
    for r in q!("SELECT * FROM orders WHERE status='waiting' AND team=?", tm)? {
        let o = row(r)?;
        if o.s("title") == title && shape(o.arr("steps")) == shape(&steps) {
            if let Some(f) = f {
                FN.lock().unwrap().insert(o.i("id"), f);
            }
            return Ok(o);
        }
    }
    let n = steps.len();
    let oid = x!("INSERT INTO orders(ts,title,team,origin,steps) VALUES(?,?,?,?,?)", now(), cut(title, 200), tm, origin.map_or_else(me, String::from), dumps(&steps.into()))?;
    if let Some(f) = f {
        FN.lock().unwrap().insert(oid, f);
    }
    let o = order(oid)?;
    sec::audit(cut(&format!("Work order #{oid} sent to the {}: {title}", o.s("team_name")), 160))?;
    push("order", &json!({"new": o.g("oid"), "title": o.g("title"), "team": o.g("team_name"), "dept": o.g("dept"), "steps": n, "boss": boss(), "origin": o.g("origin")}));
    crate::nx54::order_made(&o);
    Ok(o)
}
/// Carry out one step. None means it was left as it is.
fn run_step(oid: i64, s: &Value, choice: &str) -> R<Option<String>> {
    let (kind, a) = (s.s("kind"), s.g("args"));
    let done = || Ok(Some(String::new()));
    match kind {
        "block_ip" | "isolate" | "resolve" | "restore" | "disable_account" => {
            let iid = int(a.need("iid")?)?;
            auth::action(iid, kind, "")?;
            plus::note(iid, &format!("Work order #{oid}: {}", s.s("text")))?;
            done()
        }
        "deny_user" | "allow_user" => {
            net::set_access("user", &pystr(a.need("user")?), kind == "allow_user")?;
            done()
        }
        "device" => {
            let d = find_asset(a.need("id")?)?.ok_or_else(|| Ex::value("that device is no longer in the list"))?;
            let done = match choice {
                "Mark as known" => {
                    x!("UPDATE assets SET managed=1 WHERE id=?", d.g("id"))?;
                    x!("UPDATE incidents SET status='resolved', phase=? WHERE asset_id=? AND rule='rogue' AND status!='resolved'", core::phase(3), d.g("id"))?;
                    "marked as known"
                }
                "Isolate" => {
                    x!("UPDATE assets SET status='quarantined' WHERE id=?", d.g("id"))?;
                    "isolated"
                }
                _ => return Ok(None),
            };
            push("asset", &json!({"reload": true}));
            Ok(Some(done.into()))
        }
        "svc" => {
            sec::service_fix(a.s("what"))?;
            done()
        }
        "call" => {
            let f = FN.lock().unwrap().get(&oid).cloned().ok_or_else(|| Ex::value("this request was made before AVT restarted; please ask again"))?;
            f().map(Some)
        }
        _ => bail!("unknown step"),
    }
}
/// The original T.decide; twin::decide_order checks the emergency stop first. Approve runs the steps; reject changes nothing.
pub fn decide0(oid: &str, yes: bool, pick: &Value) -> R {
    if let Some(p) = oid.strip_prefix('p') {
        let r = crate::twin::decide_proposal(int_str(p)?, yes)?;
        return Ok(json!({"kind": "answer", "say": format!("{}The proposal is {}.", if r.s("status") == "approved" { "Done. " } else { "" }, r.s("status"))}));
    }
    let oid = int_str(oid.trim_start_matches('o'))?;
    let o = row(q1!("SELECT * FROM orders WHERE id=?", oid)?.ok_or_else(|| Ex::value("That work order does not exist."))?)?;
    if o.s("status") != "waiting" {
        bail!("Work order #{oid} was already {}.", o.s("status"));
    }
    let target = format!("Work order #{oid}: {}", o.s("title"));
    let target = cut(&target, 120);
    if !yes {
        x!("UPDATE orders SET status='rejected', decided=? WHERE id=?", now(), oid)?;
        FN.lock().unwrap().remove(&oid);
        sec::audit(&format!("Work order #{oid} rejected"))?;
        let _ = auth::audit("response.order", target, "rejected", json!({"team": o.g("team")}));
        push("order", &json!({"done": o.g("oid"), "status": "rejected"}));
        return Ok(json!({"kind": "answer", "say": format!("Cancelled, {}. Nothing was changed.", boss()), "order": order(oid)?}));
    }
    let leave = T.arr("CHOICES")[0].as_str().unwrap();
    let mut chosen: HashMap<i64, &Value> = HashMap::new();
    for (k, v) in pick.as_object().into_iter().flatten() {
        chosen.insert(int_str(k)?, v);
    }
    let (mut res, mut good, mut ran) = (vec![], 0, 0);
    for (k, s) in o.arr("steps").iter().enumerate() {
        let p = chosen.get(&(k as i64)).copied();
        let ch = if s.t("choices") { p.and_then(|p| p.as_str()).unwrap_or(leave) } else { "" };
        if (s.t("choices") && ch == leave) || p == Some(&Value::Bool(false)) {
            res.push(json!({"text": s.g("text"), "ok": null, "detail": "left as it is"}));
            continue;
        }
        ran += 1;
        match run_step(oid, s, ch) {
            Ok(d) => {
                good += 1;
                res.push(json!({"text": s.g("text"), "ok": true, "detail": d.filter(|d| !d.is_empty()).unwrap_or("done".into())}));
            }
            Err(e) => res.push(json!({"text": s.g("text"), "ok": false, "detail": cut(&e.msg, 160)})),
        }
    }
    if ran == 0 {
        bail!("Nothing is selected in this work order. Choose what to do for at least one line, or reject it.");
    }
    let st = if good == ran { "done" } else if good > 0 { "partly done" } else { "failed" };
    x!("UPDATE orders SET status=?, result=?, decided=? WHERE id=?", st, dumps(&json!(res)), now(), oid)?;
    FN.lock().unwrap().remove(&oid);
    sec::audit(&format!("Work order #{oid} approved: {good} of {ran} steps done ({})", o.s("team_name")))?;
    let steps: Vec<Value> = res.iter().map(|r| json!({"text": cut(r.s("text"), 100), "ok": r.g("ok"), "detail": cut(r.s("detail"), 100)})).collect();
    let _ = auth::audit("response.order", target, "approved", json!({"team": o.g("team"), "status": st, "steps": steps}));
    let extra = res.iter().filter(|r| r.t("ok") && !matches!(r.s("detail"), "done" | "marked as known" | "isolated")).map(|r| r.s("detail")).collect::<Vec<_>>().join(" ");
    let bad = res.iter().filter(|r| r.g("ok") == &Value::Bool(false)).map(|r| format!("{}: {}", r.s("text"), r.s("detail"))).collect::<Vec<_>>().join("; ");
    let mut say = format!("{}, the {} finished work order {oid}. {good} of {ran} step{} done.", boss(), o.s("team_name"), net::plural(ran));
    if !extra.is_empty() {
        say += &format!(" {}", cut(&extra, 260));
    }
    if !bad.is_empty() {
        say += &format!(" Could not do: {}", cut(&bad, 260));
    }
    push("order", &json!({"done": o.g("oid"), "status": st, "say": say}));
    push("asset", &json!({"reload": true}));
    Ok(json!({"kind": "answer", "say": say, "order": order(oid)?}))
}
use crate::twin::decide_order as decide;

type Kinds = HashSet<(String, String)>;
/// Steps that already wait in a work order, so the same job is not ordered twice.
fn covered() -> R<(Kinds, HashSet<i64>)> {
    let (mut kinds, mut iso) = (HashSet::new(), HashSet::new());
    for r in q!("SELECT steps FROM orders WHERE status='waiting'")? {
        for s in loads(r.s("steps"))?.as_array().into_iter().flatten() {
            let (k, a) = (s.s("kind").to_string(), s.g("args"));
            if a.has("iid") {
                kinds.insert((k.clone(), pystr(a.g("iid"))));
                if k == "isolate" {
                    if let Ok(i) = core::inc(a.i("iid")) {
                        iso.insert(i.i("asset_id"));
                    }
                }
            }
            if k == "device" {
                kinds.insert((k.clone(), pystr(a.g("id"))));
            }
            if a.has("user") {
                kinds.insert((k, pystr(a.g("user"))));
            }
        }
    }
    Ok((kinds, iso))
}
/// Close work orders whose incidents were resolved in the meantime.
fn tidy() -> R<()> {
    for r in q!("SELECT id, steps FROM orders WHERE status='waiting'")? {
        let steps = loads(r.s("steps"))?;
        let ids: Vec<i64> = steps.as_array().into_iter().flatten().map(|s| s.g("args").i("iid")).collect();
        if !ids.is_empty() && ids.iter().all(|i| *i != 0 && core::inc(*i).is_ok_and(|i| i.s("status") == "resolved")) {
            x!("UPDATE orders SET status='not needed any more', decided=? WHERE id=?", now(), r.g("id"))?;
        }
    }
    Ok(())
}
pub fn approvals() -> R {
    tidy()?;
    let mut wait = q!("SELECT * FROM orders WHERE status='waiting' ORDER BY id DESC")?.into_iter().map(row).collect::<R<Vec<_>>>()?;
    for p in q!("SELECT * FROM proposals WHERE status='pending' ORDER BY id DESC")? {
        wait.push(json!({"oid": format!("p{}", p.i("id")), "id": p.g("id"), "ts": p.g("ts"), "title": p.g("text"), "team": "security", "team_name": team("security", "name"), "dept": team("security", "dept"), "origin": me(), "status": "waiting", "steps": [{"kind": "proposal", "text": p.g("text")}], "result": null}));
    }
    let recent = q!("SELECT * FROM orders WHERE status!='waiting' ORDER BY decided DESC LIMIT 20")?.into_iter().map(row).collect::<R<Vec<_>>>()?;
    let n = wait.len();
    Ok(json!({"waiting": wait, "recent": recent, "count": n, "admin": ops::is_admin(), "boss": boss()}))
}
pub fn teams() -> R {
    let mut out = vec![];
    for (k, t) in T.g("TEAMS").as_object().unwrap() {
        let c: Map<String, Value> = q!("SELECT status, COUNT(*) c FROM orders WHERE team=? GROUP BY status", k)?.iter().map(|r| (pystr(r.g("status")), r.g("c").clone())).collect();
        let last = q1!("SELECT title, status, decided FROM orders WHERE team=? AND status!='waiting' ORDER BY decided DESC LIMIT 1", k)?;
        let w = c.i("waiting") + if k == "security" { qn!("SELECT COUNT(*) FROM proposals WHERE status='pending'")? } else { 0 };
        out.push(json!({"key": k, "name": t.g("name"), "dept": t.g("dept"), "does": t.g("does"), "waiting": w, "done": c.i("done") + c.i("partly done"), "rejected": c.i("rejected"), "state": if w > 0 { "waiting for you" } else { "ready" }, "last": last}));
    }
    let mut command = vec![json!({"name": me(), "role": "Boss of the network. Listens to you, gives the orders, reports back"})];
    command.extend(T.arr("COMMAND").iter().map(|c| json!({"name": c[0], "role": c[1]})));
    Ok(json!({"boss": me(), "you": boss(), "command": command, "finders": ops::FINDERS, "fix": out}))
}

// ------------------------------------------------------------------ "fix this": the boss sends work to the teams
type Plan = (IndexMap<&'static str, Vec<Value>>, Vec<String>);
/// Sort everything that can be fixed right now into one work order per team.
fn plan(iid: Option<i64>) -> R<Plan> {
    let (mut by, mut eyes): Plan = Default::default();
    let (mut have, mut iso) = covered()?;
    let mut add = |by: &mut IndexMap<&'static str, Vec<Value>>, team: &'static str, kind: &str, text: &str, args: Value| -> R<()> {
        let key = (kind.to_string(), pystr(if args.has("iid") { args.g("iid") } else { args.g("user") }));
        if have.contains(&key) || (kind == "isolate" && !iso.insert(core::inc(args.i("iid"))?.i("asset_id"))) {
            return Ok(());
        }
        have.insert(key);
        by.entry(team).or_default().push(json!({"kind": kind, "text": text, "args": args}));
        Ok(())
    };
    if let Some(iid) = iid {
        let i = core::inc(iid)?;
        for act in usable(&i)? {
            add(&mut by, "security", &act, &format!("{} (incident #{iid}: {} on {})", act_label(&act), i.s("title"), pystr(i.g("asset"))), json!({"iid": iid}))?;
        }
        return Ok((by, eyes));
    }
    let listed: HashSet<String> = covered()?.0.into_iter().filter(|k| k.0 == "device").map(|k| k.1).collect();
    for s in sec::heal_plan()? {
        let t = s.s("text").strip_prefix("Decide yourself: ").unwrap_or(s.s("text"));
        match s.s("kind") {
            "block_ip" => add(&mut by, "security", "block_ip", t, json!({"iid": s.g("iid")}))?,
            "isolate" => {
                let t = rx!(r"^isolate (.+?)\? It is a (\w+)-importance device.*?(\(incident.*)$").replace(t, "Isolate $1, a $2-importance device $3");
                add(&mut by, "security", "isolate", &t, json!({"iid": s.g("iid")}))?;
            }
            "deny_user" => add(&mut by, "network", "deny_user", &format!("Block internet for {} (repeated tries to open blocked websites)", s.s("user")), json!({"user": s.g("user")}))?,
            "review" => {
                for d in q!("SELECT id,name,ip,type FROM assets WHERE managed=0 ORDER BY id LIMIT 40")? {
                    if !listed.contains(&pystr(d.g("id"))) {
                        let (n, ip) = (d.s("name"), d.s("ip"));
                        let text = if !ip.is_empty() && n.contains(ip) { n.to_string() } else { format!("{n} ({})", if ip.is_empty() { "no address" } else { ip }) };
                        by.entry("network").or_default().push(json!({"kind": "device", "text": text, "args": {"id": d.g("id")}, "choices": T.g("CHOICES")}));
                    }
                }
            }
            k @ ("dns" | "errors") => add(&mut by, "server", "svc", t, json!({"what": k}))?,
            "db" if t.contains("problem found") => add(&mut by, "server", "svc", t, json!({"what": "db"}))?,
            "db" => {}
            _ => eyes.push(t.into()),
        }
    }
    Ok((by, eyes))
}
/// The playbook actions that can really run for this incident right now.
fn usable(i: &Value) -> R<Vec<String>> {
    let a = find_asset(i.g("asset_id"))?.unwrap_or(json!({}));
    let ev = joined(i, "evidence");
    Ok(i.arr("acts").iter().map(pystr).filter(|act| !(act == "isolate" && a.s("status") == "quarantined") && !(act == "block_ip" && !ips_in(&ev).iter().any(|p| Some(*p) != a.g("ip").as_str()))).collect())
}
pub fn fix(iid: Option<i64>) -> R {
    let (by, eyes) = plan(iid)?;
    let mut made: Vec<Value> = vec![];
    for (team, steps) in by {
        let (dev, rest): (Vec<Value>, Vec<Value>) = steps.into_iter().partition(|s| s.s("kind") == "device");
        if !rest.is_empty() {
            made.push(make(&iid.map_or("Fix the open problems".into(), |i| format!("Fix incident #{i}")), team, rest, None, None)?);
        }
        if !dev.is_empty() {
            made.push(make(&format!("Decide about {} unknown device(s)", dev.len()), team, dev, None, None)?);
        }
    }
    let b = boss();
    if made.is_empty() {
        return Ok(json!({"kind": "answer", "say": format!("I checked everything, {b}. There is nothing to fix right now.{}", eyes.first().map_or(String::new(), |e| format!(" One thing needs your eyes: {e}")))}));
    }
    let mut names: Vec<String> = vec![];
    for o in &made {
        let n = format!("the {} in the {}", o.s("team_name"), o.s("dept"));
        if !names.contains(&n) {
            names.push(n);
        }
    }
    let say = format!("{b}, I have sent this to {}. {} work order{} ready and waiting for your approval.", names.join(" and "), made.len(), if made.len() != 1 { "s are" } else { " is" });
    let orders: Vec<&Value> = made.iter().map(|o| o.g("oid")).collect();
    let o = &made[0];
    if made.len() == 1 && !o.arr("steps").iter().any(|s| s.t("choices")) {
        let n = o.arr("steps").len();
        return Ok(json!({"kind": "confirm", "id": o.g("oid"), "label": format!("Approve work order #{} ({}, {n} step{})?", o.i("id"), o.s("team_name"), net::plural(n)), "say": format!("{say} Say yes to approve, or no to cancel."), "orders": orders}));
    }
    Ok(json!({"kind": "answer", "say": format!("{say} Open Approvals to decide."), "do": "approvals", "orders": orders}))
}
/// The Command team's standing order: a serious new incident goes straight to the Security team as a work order (unless autopilot already handles it).
pub fn dispatch(iid: i64) -> R<()> {
    static LK: Mutex<()> = Mutex::new(());
    if matches!(plus::get().s("autopilot"), "auto" | "confirm") {
        return Ok(());
    }
    sleep(0.6);
    let i = core::inc(iid)?;
    if matches!(i.s("sev"), "high" | "critical") && i.s("status") == "open" {
        let _l = LK.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut s) = plan(Some(iid))?.0.swap_remove("security") {
            s.truncate(2);
            make(&format!("Fix incident #{iid}: {} on {}", i.s("title"), pystr(i.g("asset"))), "security", s, Some("Dispatcher"), None)?;
        }
    }
    Ok(())
}
fn guess_team(text: &str) -> &'static str {
    let t = text.to_lowercase();
    if rx!(r"\bexam\b|\bdrill\b").is_match(&t) {
        "helpdesk"
    } else if rx!(r"internet|website|wi-?fi|scan|user").is_match(&t) {
        "network"
    } else if rx!(r"heal|database|service").is_match(&t) {
        "server"
    } else {
        "security"
    }
}
/// Every change asked by voice or chat becomes a work order that waits in Approvals.
pub fn propose(text: &str, f: Job) -> R {
    let title = text.trim_end_matches('?').trim();
    let o = make(title, guess_team(text), vec![json!({"kind": "call", "text": title, "args": {}})], None, Some(f))?;
    Ok(json!({"kind": "confirm", "id": o.g("oid"), "label": text, "orders": [o.g("oid")], "say": format!("{}, I have sent this to the {} in the {}: {title}. It is waiting for your approval. Say yes to approve, or no to cancel.", boss(), o.s("team_name"), o.s("dept"))}))
}
pub fn voice_ok(pid: &str, yes: bool) -> R {
    if pid.starts_with(['o', 'p']) {
        return decide(pid, yes, &Value::Null);
    }
    bail!("That request expired. Please say it again.")
}

// ------------------------------------------------------------------ conversation
fn small_talk(t: &str) -> R<Option<(String, bool)>> {
    let b = boss();
    let say = |s: String| Ok(Some((s, false)));
    if rx!(r"^(thanks|thank you|thankyou|shukriya|dhanyavad)").is_match(t) {
        return say(format!("Any time, {b}."));
    }
    if rx!(r"^how are you|^how('s| is) it going|^kaise ho").is_match(t) {
        let a = crate::nextgen::assistant("hello")?;
        return say(format!("All my services are running, {b}. {}", cut(a.s("answer").splitn(3, ". ").last().unwrap_or(""), 200)));
    }
    if rx!(r"^who are you|^what is your name|^what are you").is_match(t) {
        return say(format!("I am {}, the boss of this network at {}. I watch it, my Command team finds problems, and my Fix teams repair them after you approve.", me(), plus::get().s("org")));
    }
    if rx!(r"^who am i|^who is (the|your) boss").is_match(t) {
        return say(format!("You are {b}. I run the network, and you approve every change."));
    }
    if rx!(r"^(good ?night|bye|goodbye|see you|that is all|that's all|stop conversation|end conversation)").is_match(t) {
        return Ok(Some((format!("Good bye, {b}. I keep watching."), true)));
    }
    if rx!(r"^(what can you do|help)$").is_match(t) {
        return say("Ask me what happened last night, who is online, or why something is slow. Tell me to fix a problem, block a user or a website, isolate a device, or start focus mode. I send each change to a team and wait for your approval.".into());
    }
    Ok(None)
}
fn pending_say() -> R<String> {
    let a = approvals()?;
    let n = a.i("count");
    if n == 0 {
        return Ok(format!("Nothing is waiting for your approval, {}.", boss()));
    }
    let l: Vec<String> = a.arr("waiting").iter().take(5).map(|w| format!("number {}, {}, from the {}", w.i("id"), w.s("title"), w.s("team_name"))).collect();
    Ok(format!("{n} work order{} waiting for your approval, {}: {}.", if n != 1 { "s are" } else { " is" }, boss(), l.join("; ")))
}
/// The original T.voice; twin::voice answers predictions and the emergency stop first.
pub fn voice(text: &str, lang: &str, history: &Value) -> R {
    let raw = cut(text, 300);
    let mut names = vec![me().to_lowercase()];
    names.extend(net::get().g("me").arr("aliases").iter().map(pystr));
    names.sort_by_key(|n| std::cmp::Reverse(n.chars().count()));
    let mut t = format!(" {} ", rx!(r"[?!,.]").replace_all(&raw.to_lowercase(), " "));
    for n in &names {
        t = t.replace(&format!(" {n} "), " ");
    }
    let t = rx!(r"\b(please|can you|could you|would you|hey|ok|okay|now|for me|boss)\b").replace_all(&t, " ").into_owned();
    let t = rx!(r"\s+").replace_all(&t, " ").trim().to_string();
    let ans = |s: String| Ok(json!({"kind": "answer", "say": s}));
    let act = |s: String, d: Value| Ok(json!({"kind": "answer", "say": s, "do": d}));
    if lang == "en" || raw.is_ascii() {
        if let Some((s, bye)) = small_talk(&t)? {
            return Ok(json!({"kind": "answer", "say": s, "bye": bye}));
        }
        if rx!(r"\b(what|anything|which|show|list|any)\b.*\b(waiting|pending|approval|approvals|approve)\b|^(approvals|pending approvals|open approvals)$").is_match(&t) {
            return act(pending_say()?, "approvals".into());
        }
        let m = rx!(r"\A(approve|accept|reject|cancel|deny) (?:work )?(?:order|request|number) (?:number )?(\d+)$").captures(&t).or_else(|| rx!(r"\A(approve|reject) (all|everything)$").captures(&t));
        let word = m.as_ref().map_or(t.as_str(), |m| m.get(1).unwrap().as_str());
        let yes = matches!(word, "approve" | "accept" | "yes" | "approved" | "confirm" | "do it" | "go ahead" | "yes do it" | "haan");
        if m.is_some() || yes || matches!(t.as_str(), "no" | "reject" | "cancel") {
            let all = approvals()?;
            let mut w: Vec<&Value> = all.arr("waiting").iter().filter(|o| !o.arr("steps").iter().any(|s| s.t("choices"))).collect();
            match m.as_ref().map(|m| int_str(&m[2])) {
                Some(Ok(n)) => w.retain(|o| o.i("id") == n && o.s("oid").starts_with('o')),
                None if w.len() > 1 => return act(format!("{} Say approve order and its number, or approve all.", pending_say()?), "approvals".into()),
                _ => {}
            }
            if w.is_empty() {
                let n = all.i("count");
                return act(if n == 0 { format!("Nothing is waiting for a yes or no, {}.", boss()) } else { format!("{} Those need a choice for each line; open Approvals.", pending_say()?) }, if n > 0 { "approvals".into() } else { Value::Null });
            }
            if !ops::is_admin() {
                return ans("Only an admin can approve changes. Switch to Admin mode first.".into());
            }
            let out: Vec<String> = w.iter().map(|o| Ok(decide(o.s("oid"), yes, &Value::Null)?.s("say").to_string())).collect::<R<_>>()?;
            return ans(out.join(" "));
        }
        if let Some(m) = rx!(r"\b(?:fix|repair|solve|handle|contain) incident (?:number )?(\d+)").captures(&t) {
            return int_str(&m[1]).and_then(|i| fix(Some(i))).or_else(|_| ans(format!("There is no incident {}.", &m[1])));
        }
        if rx!(r"\b(fix|repair|solve|heal|sort out|take care of|clean)\b").is_match(&t) && (rx!(r"\b(this|it|that|problems?|issues?|everything|system|network|server|all|them|attack|attacks|threats?|incidents?)\b").is_match(&t) || t.split_whitespace().count() <= 2) {
            return fix(None);
        }
        if rx!(r"\b(team|teams|departments?)\b.*\b(status|doing|working|report)\b|^(team status|teams)$").is_match(&t) {
            let l: Vec<String> = teams()?.arr("fix").iter().map(|f| format!("{}: {} waiting for you, {} finished", f.s("name"), f.i("waiting"), f.i("done"))).collect();
            return act(l.join("; ") + ".", "teams".into());
        }
    }
    let h: Vec<Value> = history.as_array().into_iter().flatten().filter(|h| h.is_object()).cloned().collect();
    CHAT.with(|c| *c.borrow_mut() = Some(h[h.len().saturating_sub(8)..].to_vec()));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ops::voice(text, lang)));
    CHAT.with(|c| *c.borrow_mut() = None);
    let mut r = r.unwrap_or_else(|e| std::panic::resume_unwind(e))?;
    let say = or_s(r.g("say"));
    let say = rx!(r"^I can answer that better with an AI provider connected[^\n]*\n").replace(&say, "");
    if say.starts_with("Current state:") {
        // no AI connection answered, and the built-in answers have nothing for this question
        let why = rx!(r"(?s)\(AI provider failed: (.+)\)\s*$").captures(&say).map(|m| cut(m.get(1).unwrap().as_str(), 200).to_string());
        let lead = why.map_or_else(|| format!("I need an AI connection to answer that, {}. Set one under Settings, AI connection.", boss()), |w| format!("My AI connection did not answer, {}: {w}", boss()));
        let s = format!("{lead} {}", say.split('\n').next().unwrap().replace("Current state:", "What I can tell you now:"));
        r.put("say", s);
    }
    Ok(r)
}
/// Inside a conversation the model may also answer general questions, keeps it short for speech, and sees the last turns.
pub fn llm(system: &str, user: &str) -> R<String> {
    let chat = CHAT.with(|c| c.borrow().clone());
    let Some(h) = chat.filter(|_| system.contains("ONLY the facts given")) else { return sec::llm(system, user) };
    let system = system.replace("Answer the question using ONLY the facts given.", "For anything about this network use ONLY the facts given and never invent devices, users, times or events. For general questions (IT, security, study help, everyday questions) answer from your own knowledge like a helpful assistant.")
        + &format!(" This is a spoken conversation: reply in one to four short sentences, no lists or symbols. The person you talk to is called {}. You are the boss of the network; changes are done by your teams after the person approves, so never say a change was made.", boss());
    if h.is_empty() {
        return sec::llm(&system, user);
    }
    let l: Vec<String> = h.iter().map(|i| format!("{}: {}", if i.s("who") == "you" { "They" } else { "You" }, core::sanitize(cut(&i.str_or("text", ""), 300)).0)).collect();
    sec::llm(&system, &format!("Earlier in this conversation:\n{}\n\n{user}", l.join("\n")))
}

// ------------------------------------------------------------------ department views and layouts
fn profiles() -> R {
    let mut d: BTreeSet<String> = BTreeSet::new();
    for r in q!("SELECT DISTINCT dept FROM assets WHERE dept IS NOT NULL AND dept!='' UNION SELECT DISTINCT dept FROM netusers WHERE dept!=''")? {
        if rx!(r"\w").is_match(r.s("dept")) {
            d.insert(r.s("dept").into());
        }
    }
    let saved: BTreeSet<String> = q!("SELECT profile FROM layouts")?.iter().map(|r| r.s("profile").into()).collect();
    Ok(json!({"items": d, "saved": saved}))
}
fn layout_get(profile: &str) -> R {
    let r = q1!("SELECT data, ts FROM layouts WHERE profile=?", cut(profile, 80))?;
    Ok(match r {
        Some(r) => json!({"profile": profile, "data": loads(r.s("data"))?, "ts": r.g("ts")}),
        None => json!({"profile": profile, "data": {}, "ts": 0}),
    })
}
fn layout_set(d: &Value) -> R {
    let prof = d.or_str("profile", "all");
    let prof = cut(&prof, 80);
    let data = if d.t("data") { d.g("data").clone() } else { json!({}) };
    if !data.is_object() {
        bail!("layout must be an object");
    }
    let raw = dumps(&data);
    if raw.len() > 20000 {
        bail!("That layout is too large.");
    }
    if truthy(&data) {
        x!("INSERT INTO layouts(profile,data,ts) VALUES(?,?,?) ON CONFLICT(profile) DO UPDATE SET data=excluded.data, ts=excluded.ts", prof, raw, now())?;
    } else {
        x!("DELETE FROM layouts WHERE profile=?", prof)?;
    }
    push("layout", &json!({"profile": prof}));
    layout_get(prof)
}

pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x"]) || s.len() < 3 {
        return Ok(None);
    }
    let id = || pystr(d.g("id"));
    ok(match (m, s[2]) {
        ("GET", "orders") => approvals()?,
        ("GET", "teams") => teams()?,
        ("GET", "profiles") => profiles()?,
        ("GET", "layout") => layout_get(&unquote(s.get(3).filter(|a| !a.is_empty()).unwrap_or(&"all")))?,
        ("GET", "voices") => vc::voices("", false)?,
        ("GET", "voicemodels") => vc::models()?,
        ("POST", "order") => decide(&id(), d.t("ok"), d.g("pick"))?,
        ("POST", "fix") => fix(if d.t("incident") { Some(int(d.g("incident"))?) } else { None })?,
        ("POST", "voice") => crate::twin::voice(&d.str_or("text", ""), &d.str_or("lang", "en"), d.g("history"))?,
        ("POST", "voiceok") => voice_ok(&id(), d.t("ok"))?,
        ("POST", "voicecat") => vc::voices(&or_s(d.g("q")), d.t("library"))?,
        ("POST", "voiceadd") => {
            if !ops::is_admin() {
                bail!("Admin mode is needed to add a voice.");
            }
            vc::add_shared(d.g("owner"), d.g("id"), d.g("name"))?
        }
        ("POST", "ttsprev") => return ok(vc::tts(&d.or_str("text", "Hello. This is how I sound."), d.g("voice"), d.g("model"))?),
        ("POST", "voiceprev") => return ok(vc::preview(&d.str_or("url", ""))?),
        ("POST", "layout") => layout_set(d)?,
        _ => return Ok(None),
    })
}
pub fn install() -> R<()> {
    x!("UPDATE orders SET status='expired', decided=? WHERE status='waiting' AND steps LIKE '%\"kind\": \"call\"%'", now()).map(drop)
}
