//! avt_triage.py: reproducible triage. A decision is a pure function of a frozen snapshot; both are recorded in a hash-chained
//! ledger, so any decision can be run again later and compared byte for byte. Actions are only suggested.
use crate::http::{Routed, ok};
use crate::py::*;
use crate::{auth, core, db, q, q1, qn, x};

const ENGINE: &str = "triage/1"; // bump when the scoring changes; old rows then replay as not reproducible (by design)
const FIELDS: [&str; 11] = ["event_id", "ts", "actor_uid", "actor", "kind", "incident_id", "input_fp", "output_fp", "engine_ver", "reproducible", "ref"];

fn fp(v: &Value) -> String {
    sha256(dumps_canon(v))
}
/// The incident's stable facts. No clock and no randomness, so the same incident always gives the same snapshot.
fn snapshot(iid: i64) -> R {
    let r = core::inc(iid)?;
    let again = qn!("SELECT COUNT(*) c FROM incidents WHERE rule=? AND asset_id IS ? AND id<>?", r.g("rule"), r.g("asset_id"), iid)?;
    Ok(json!({"schema": "avt.triage.snap/1", "incident_id": iid, "sev": r.or_str("sev", "low").to_lowercase(), "rule": or_s(r.g("rule")), "mitre": or_s(r.g("mitre")), "tactic": or_s(r.g("tactic")), "phase": or_s(r.g("phase")), "asset": or_s(r.g("asset")),
        "asset_type": or_s(r.g("atype")).to_lowercase(), "evidence_count": r.arr("evidence").len(), "recurrence": again, "playbook_actions": r.arr("acts"), "incident_ts": r.g("ts")}))
}
/// Snapshot in, verdict out. Depends on nothing else; this is what replay runs again.
fn assess(s: &Value) -> Value {
    let mut score = match s.s("sev") {
        "medium" => 45,
        "high" => 70,
        "critical" => 90,
        _ => 20,
    };
    let mut signals = vec![format!("Base severity '{}' sets the starting score to {score}.", pystr(s.g("sev")))];
    let mut add = |n: i64, text: String| {
        score += n;
        signals.push(format!("{text} (+{n})."));
    };
    if s.t("mitre") {
        add(6, format!("Mapped to MITRE technique {}", s.s("mitre")));
    }
    if s.t("tactic") {
        add(4, format!("Attack tactic '{}' identified", s.s("tactic")));
    }
    let at = s.s("asset_type");
    if ["server", "domain controller", "dc", "firewall", "hypervisor", "database", "backup"].iter().any(|k| at.contains(k)) {
        add(12, format!("Affects a high-value asset type '{at}'"));
    }
    let (rec, ec) = (s.i("recurrence"), s.i("evidence_count"));
    if rec >= 5 {
        add(12, format!("Recurring pattern: {rec} prior incidents from the same rule/asset"));
    } else if rec >= 1 {
        add(6, format!("Seen before: {rec} prior incident(s) from the same rule/asset"));
    }
    if ec >= 10 {
        add(8, format!("High evidence volume ({ec} items)"));
    } else if ec >= 3 {
        add(4, format!("Multiple evidence items ({ec})"));
    }
    let score = score.clamp(0, 100);
    let level = match score {
        85.. => "critical",
        65.. => "high",
        40.. => "medium",
        _ => "low",
    };
    // confidence: how much evidence backs the score
    let confidence = (40 + 10 * (s.t("mitre") as i64 + s.t("tactic") as i64) + (ec * 3).min(30) + (rec * 4).min(20)).min(100);
    let first = |other: &str| s.arr("playbook_actions").first().cloned().unwrap_or(other.into());
    let suggested = match level {
        "critical" | "high" => first("Escalate for analyst review"),
        "medium" => first("Assign for investigation"),
        _ => "Monitor; close if no corroborating activity".into(),
    };
    json!({"schema": "avt.triage.verdict/1", "engine_ver": ENGINE, "severity": level, "score": score, "confidence": confidence, "signals": signals, "suggested_action": suggested,
        "authority": "Advisory and deterministic. Severity is rule-derived; a human approves any state change."})
}

// ------------------------------------------------------------------ the ledger
fn genesis() -> String {
    "0".repeat(64)
}
fn row_hash(prev: &str, seq: i64, row: &Value) -> String {
    let mut t = format!("{prev}|{seq}");
    for k in FIELDS {
        t += &format!("|{}", pystr(row.g(k)));
    }
    sha256(t)
}
fn record(kind: &str, iid: &Value, ifp: &str, ofp: &str, snap: &Value, verdict: &Value, reproducible: Option<bool>, of: &str) -> R<String> {
    let u = auth::cur().unwrap_or_default();
    let id = format!("TRI-{}", token_hex(8));
    let aref = auth::audit(&format!("triage.{kind}"), &pystr(iid), verdict.s("severity"), json!({"event": id, "fp": cut(ofp, 12), "reproducible": reproducible}))?;
    let row = json!({"event_id": id, "ts": round(now(), 6), "actor_uid": or_s(u.g("uid")), "actor": u.or_str("username", "system"), "kind": kind, "incident_id": iid, "input_fp": ifp, "output_fp": ofp,
        "engine_ver": ENGINE, "reproducible": reproducible.map(|r| r as i64), "ref": if of.is_empty() { &aref } else { of }});
    let _l = db::lock();
    let last = q1!("SELECT seq, hash FROM ai_ledger ORDER BY seq DESC LIMIT 1")?;
    let (prev, seq) = last.map_or((genesis(), 1), |l| (l.s("hash").into(), l.i("seq") + 1));
    let h = row_hash(&prev, seq, &row);
    let g = |k: &str| row.g(k);
    x!("INSERT INTO ai_ledger(seq,event_id,ts,actor_uid,actor,kind,incident_id,input_fp,output_fp,engine_ver,reproducible,ref,snapshot,verdict,prev,hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        seq, g("event_id"), g("ts"), g("actor_uid"), g("actor"), g("kind"), g("incident_id"), g("input_fp"), g("output_fp"), g("engine_ver"), g("reproducible"), g("ref"), dumps_canon(snap), dumps_canon(verdict), prev, h)?;
    Ok(id)
}
fn triage(iid: i64) -> R {
    let snap = snapshot(iid)?;
    let verdict = assess(&snap);
    let (ifp, ofp) = (fp(&snap), fp(&verdict));
    let id = record("triage", &iid.into(), &ifp, &ofp, &snap, &verdict, None, "")?;
    Ok(json!({"event_id": id, "verdict": verdict, "input_fp": ifp, "output_fp": ofp, "snapshot": snap}))
}
fn replay(id: &Value) -> R {
    let row = q1!("SELECT * FROM ai_ledger WHERE event_id=? AND kind='triage'", id)?.ok_or_else(|| Ex::value("No such triage event."))?;
    let (snap, old) = (loads(row.s("snapshot"))?, loads(row.s("verdict"))?);
    let redo = assess(&snap); // the same function on the frozen inputs
    let ofp = fp(&redo);
    let good = ofp == row.s("output_fp") && fp(&snap) == row.s("input_fp");
    let rid = record("replay", row.g("incident_id"), row.s("input_fp"), &ofp, &snap, &redo, Some(good), &pystr(id))?;
    Ok(json!({"replay_event": rid, "of": id, "reproducible": good, "original": {"verdict": old, "output_fp": row.g("output_fp"), "engine_ver": row.g("engine_ver")}, "reexecuted": {"verdict": redo, "output_fp": ofp, "engine_ver": ENGINE},
        "note": if good { "Byte-for-byte match: the decision is a pure function of the recorded inputs." } else { "Mismatch: the stored record or the scoring engine changed since this decision. Investigate." }}))
}
/// Walk the hash chain and check that every stored snapshot and verdict still matches its fingerprint.
fn verify() -> R {
    let (mut prev, mut n) = (genesis(), 0);
    for r in q!("SELECT * FROM ai_ledger ORDER BY seq")? {
        n += 1;
        let same = |k: &str, f: &str| loads(r.s(k)).map(|v| fp(&v) == r.s(f));
        let why = if r.s("prev") != prev || row_hash(&prev, r.i("seq"), &r) != r.s("hash") {
            "hash chain"
        } else {
            match (same("snapshot", "input_fp"), same("verdict", "output_fp")) {
                (Ok(true), Ok(true)) => "",
                (Ok(false), _) | (Ok(true), Ok(false)) => "content fingerprint",
                _ => "unreadable content",
            }
        };
        if !why.is_empty() {
            return Ok(json!({"ok": false, "rows": n, "broken_at": r.g("seq"), "reason": why}));
        }
        prev = r.s("hash").into();
    }
    Ok(json!({"ok": true, "rows": n, "head": prev}))
}
pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x", "triage"]) {
        return Ok(None);
    }
    ok(match (m, s.get(3).copied().unwrap_or("")) {
        ("POST", "") => triage(if d.t("incident_id") { int(d.g("incident_id"))? } else { 0 })?,
        ("POST", "replay") => replay(&if d.has("event_id") { d.g("event_id").clone() } else { "".into() })?,
        ("GET", "ledger") => json!({"rows": q!("SELECT seq,event_id,ts,actor,kind,incident_id,output_fp,reproducible,ref FROM ai_ledger ORDER BY seq DESC LIMIT 100")?, "integrity": verify()?}),
        ("GET", "verify") => verify()?,
        _ => return Ok(None),
    })
}
