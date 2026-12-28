//! avt_integrity.py: file integrity monitoring pointed at AVT itself. A sealed baseline of AVT's own files (here: the
//! front-end files and the program) is compared with what is on disk now. It detects changes; it cannot prevent them.
use crate::http::{Routed, ok};
use crate::os::{real, slashes};
use crate::py::*;
use crate::{auth, db, q1, vault, x};
use std::path::Path;

const KEY: &str = "integrity_baseline";
const SKIP: [&str; 14] = ["__pycache__", ".git", "evidence", "outbox", "logs", "backups", "dist", "data", "node_modules", ".ccr", ".pytest_cache", "tests", "src", "target"];

fn walk(dir: &Path, out: &mut Vec<String>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let (p, name) = (e.path(), e.file_name().to_string_lossy().into_owned());
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            if !SKIP.contains(&&*name) && !name.starts_with('.') {
                walk(&p, out);
            }
        } else if [".py", ".html", ".js", ".css"].iter().any(|x| name.ends_with(x)) {
            out.extend(p.strip_prefix(&*db::BASE).ok().map(slashes));
        }
    }
}
fn manifest() -> Map<String, Value> {
    let mut l = vec![];
    walk(&db::BASE, &mut l);
    let exe = std::env::current_exe().and_then(|p| real(&p)).ok(); // the program itself, where the Python version lists its .py files
    l.extend(exe.and_then(|p| Some(slashes(p.strip_prefix(real(&db::BASE).ok()?).ok()?))));
    l.sort();
    l.into_iter().filter_map(|f| std::fs::read(db::BASE.join(&f)).ok().map(|b| (f, sha256(b).into()))).collect()
}
fn seal(note: &str) -> R {
    let man = manifest();
    let (n, by, at) = (man.len(), auth::cur().map_or("system".into(), |u| u.or_str("username", "system")), round(now(), 3));
    let blob = dumps_sorted(&json!({"schema": "avt.integrity/1", "created": at, "by": by, "note": cut(note, 200), "count": n, "files": man}));
    x!("INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)", KEY, vault::seal(KEY, &blob)?)?;
    auth::audit("integrity.baseline", KEY, "sealed", json!({"count": n}))?;
    Ok(json!({"ok": true, "count": n, "created": at, "by": by}))
}
fn baseline() -> R<Option<Value>> {
    let Some(r) = q1!("SELECT v FROM settings WHERE k=?", KEY)? else { return Ok(None) };
    Ok(vault::unseal(KEY, r.s("v")).and_then(|b| loads(&b)).ok())
}
pub fn check() -> R {
    let Some(base) = baseline()?.filter(truthy) else {
        return Ok(json!({"ok": null, "baseline": false, "note": "No integrity baseline has been sealed yet. Seal one from a known-good state to enable tamper detection."}));
    };
    let (old, cur) = (base.g("files").as_object().cloned().unwrap_or_default(), manifest());
    let pick = |from: &Map<String, Value>, f: &dyn Fn(&str, &Value) -> bool| {
        let mut l: Vec<String> = from.iter().filter(|(k, v)| f(k, v)).map(|(k, _)| k.clone()).collect();
        l.sort();
        l
    };
    let changed = pick(&cur, &|k, v| old.get(k).is_some_and(|o| o != v));
    let added = pick(&cur, &|k, _| !old.contains_key(k));
    let removed = pick(&old, &|k, _| !cur.contains_key(k));
    let good = changed.is_empty() && added.is_empty() && removed.is_empty();
    Ok(json!({"ok": good, "baseline": true, "baseline_at": base.g("created"), "baseline_by": base.g("by"), "total": old.len(), "changed": changed, "added": added, "removed": removed,
        "note": if good { "All monitored files match the sealed baseline." } else { "AVT's own files changed since the baseline. If you did not expect this, investigate before trusting this instance." }}))
}
pub fn routes(m: &str, s: &[&str], d: &Value) -> Routed {
    if !s.starts_with(&["api", "x", "integrity"]) {
        return Ok(None);
    }
    match (m, s.get(3).copied().unwrap_or("")) {
        ("GET", "" | "check") => ok(check()?),
        ("POST", "baseline") => ok(seal(&d.str_or("note", ""))?),
        _ => Ok(None),
    }
}
/// First run: seal the current state so detection works out of the box.
pub fn install() {
    if let Ok(None) = baseline() {
        let _ = seal("auto-sealed at first start; re-seal after you verify this is a clean install");
    }
}
