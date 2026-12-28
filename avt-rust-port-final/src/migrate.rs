//! avt_migrate.py: numbered, recorded database migrations. The checksums are the Python version's, so a database can move
//! between the two versions without a step being reported as changed.
use crate::py::*;
use crate::{db, q, x};

struct Step {
    id: &'static str,
    sum: &'static str,
    about: &'static str,
    /// (table that must exist, or "" for always; statement)
    sql: &'static [(&'static str, &'static str)],
}
const STEPS: [Step; 11] = [
    Step { id: "0001_baseline", sum: "ad3e8853529317af", about: "Baseline: the tables created by the modules of AVT 4.0.", sql: &[] },
    Step { id: "0002_audit_actor", sum: "868a9a477c63ec7d", about: "Who made each entry of the older change log (added ad hoc in 4.0).", sql: &[] },
    Step {
        id: "0003_indexes",
        sum: "8112f568b555ca98",
        about: "Indexes for the queries that grow with data (measured in BENCHMARKS.md).",
        sql: &[
            ("logs", "CREATE INDEX IF NOT EXISTS logs_ts ON logs(ts)"),
            ("logs", "CREATE INDEX IF NOT EXISTS logs_asset ON logs(asset_id, ts)"),
            ("incidents", "CREATE INDEX IF NOT EXISTS incidents_status ON incidents(status, ts)"),
            ("custody", "CREATE INDEX IF NOT EXISTS custody_eid ON custody(eid)"),
            ("sessions", "CREATE INDEX IF NOT EXISTS sessions_uid ON sessions(uid)"),
            ("mail_queue", "CREATE INDEX IF NOT EXISTS mail_queue_due ON mail_queue(status, next_try)"),
            ("auth_tokens", "CREATE INDEX IF NOT EXISTS auth_tokens_uid ON auth_tokens(uid, kind)"),
        ],
    },
    Step {
        id: "0004_evolve_indexes",
        sum: "7249c47fe89fefcd",
        about: "EVOLVE lookups by CVE and by product.",
        sql: &[("kb_record", "CREATE INDEX IF NOT EXISTS kb_record_kind ON kb_record(kind, ext_id)"), ("kb_match", "CREATE INDEX IF NOT EXISTS kb_match_state ON kb_match(state)")],
    },
    Step { id: "0005_workspace", sum: "c0165a0e4895a571", about: "5.0: per-user preferences (cursor, avatar, motion) and a trust tag per device.", sql: &[("", "CREATE TABLE IF NOT EXISTS user_prefs(uid TEXT PRIMARY KEY, v TEXT, ts REAL)")] },
    Step {
        id: "0006_topology_lab",
        sum: "80080041505403ce",
        about: "5.2: saved Topology Lab sandbox designs, one owner each, and an index for flows by time.",
        sql: &[("", "CREATE TABLE IF NOT EXISTS topo_designs(id INTEGER PRIMARY KEY, owner TEXT, name TEXT, data TEXT, updated REAL)"), ("conn_events", "CREATE INDEX IF NOT EXISTS conn_events_ts ON conn_events(ts)")],
    },
    Step {
        id: "0007_soc_toolkit",
        sum: "103f19e38160ec8a",
        about: "5.3: phishing reports, enrichment cache and honeypot hits.",
        sql: &[
            ("", "CREATE TABLE IF NOT EXISTS phish_reports(id INTEGER PRIMARY KEY, ts REAL, subject TEXT, sender TEXT, verdict TEXT, score INTEGER, sha256 TEXT, data TEXT, incident INTEGER, owner TEXT)"),
            ("", "CREATE TABLE IF NOT EXISTS ioc_cache(value TEXT, src TEXT, ts REAL, data TEXT, PRIMARY KEY(value, src))"),
            ("", "CREATE TABLE IF NOT EXISTS honey_hits(id INTEGER PRIMARY KEY, ts REAL, src_ip TEXT, src_port INTEGER, service TEXT, port INTEGER, detail TEXT, user TEXT, pw_mask TEXT, pw_hash TEXT, ua TEXT)"),
            ("", "CREATE INDEX IF NOT EXISTS honey_ts ON honey_hits(ts)"),
        ],
    },
    Step {
        id: "0008_nextgen",
        sum: "38fceb582e03e093",
        about: "5.3: static analyses, incident assignment and honeytokens.",
        sql: &[
            ("", "CREATE TABLE IF NOT EXISTS analyses(id INTEGER PRIMARY KEY, ts REAL, kind TEXT, name TEXT, sha256 TEXT, verdict TEXT, data TEXT, incident INTEGER, owner TEXT)"),
            ("", "CREATE TABLE IF NOT EXISTS inc_assign(iid INTEGER PRIMARY KEY, uid TEXT, name TEXT, ts REAL, by TEXT, auto INTEGER DEFAULT 0)"),
            ("", "CREATE TABLE IF NOT EXISTS honeytokens(id INTEGER PRIMARY KEY, kind TEXT, label TEXT, value TEXT UNIQUE, created REAL, placed TEXT, hits INTEGER DEFAULT 0, last REAL)"),
        ],
    },
    Step {
        id: "0009_showcase",
        sum: "6e9fd65f0a0914b0",
        about: "5.4: training runs, purple-team tests, paired phones and pairing codes.",
        sql: &[
            ("", "CREATE TABLE IF NOT EXISTS ctf_runs(id INTEGER PRIMARY KEY, uid TEXT, name TEXT, scenario TEXT, seed INTEGER, started REAL, finished REAL, score INTEGER DEFAULT 0, state TEXT)"),
            ("", "CREATE TABLE IF NOT EXISTS purple_tests(id INTEGER PRIMARY KEY, ts REAL, scenario TEXT, expected TEXT, fired TEXT, result TEXT, done REAL, by TEXT)"),
            ("", "CREATE TABLE IF NOT EXISTS phone_devices(id INTEGER PRIMARY KEY, name TEXT, uid TEXT, uname TEXT, token_hash TEXT UNIQUE, created REAL, last REAL, expires REAL, revoked REAL)"),
            ("", "CREATE TABLE IF NOT EXISTS phone_pair(code_hash TEXT PRIMARY KEY, uid TEXT, uname TEXT, created REAL, expires REAL, used REAL)"),
        ],
    },
    Step {
        id: "0010_oncall",
        sum: "71bc97265e227634",
        about: "5.4.2: unattended-alert escalation. Escalations, one-time acknowledge nonces, and analyst presence.",
        sql: &[
            ("", "CREATE TABLE IF NOT EXISTS escalations(id INTEGER PRIMARY KEY, incident_id INTEGER, sev TEXT, title TEXT, asset TEXT, started REAL, deadline REAL, state TEXT, step INTEGER DEFAULT 0, acked_by TEXT, acked_via TEXT, acked_at REAL, log TEXT)"),
            ("", "CREATE TABLE IF NOT EXISTS oncall_nonce(nonce TEXT PRIMARY KEY, escalation_id INTEGER, expires REAL, used REAL)"),
            ("", "CREATE TABLE IF NOT EXISTS presence(uid TEXT PRIMARY KEY, name TEXT, last_beat REAL)"),
            ("", "CREATE INDEX IF NOT EXISTS ix_esc_state ON escalations(state)"),
        ],
    },
    Step {
        id: "0011_ai_ledger",
        sum: "1d62ef763acc744c",
        about: "5.5: reproducible triage. A hash-chained ledger of AI/triage decisions with their frozen input snapshot and verdict.",
        sql: &[
            ("", "CREATE TABLE IF NOT EXISTS ai_ledger(
        seq INTEGER PRIMARY KEY, event_id TEXT, ts REAL, actor_uid TEXT, actor TEXT,
        kind TEXT, incident_id INTEGER, input_fp TEXT, output_fp TEXT, engine_ver TEXT,
        reproducible INTEGER, ref TEXT, snapshot TEXT, verdict TEXT, prev TEXT, hash TEXT)"),
            ("", "CREATE INDEX IF NOT EXISTS ix_ai_evt ON ai_ledger(event_id)"),
            ("", "CREATE INDEX IF NOT EXISTS ix_ai_kind ON ai_ledger(kind, ts)"),
        ],
    },
];
/// Two steps add a column, which SQLite cannot do "if not exists".
fn add_column(id: &str) -> R<()> {
    let (table, column) = match id {
        "0002_audit_actor" => ("audit", "actor"),
        "0005_workspace" => ("assets", "trust"),
        _ => return Ok(()),
    };
    if db::has_table(table) && !db::has_column(table, column) {
        x!(&format!("ALTER TABLE {table} ADD COLUMN {column} TEXT DEFAULT ''"))?;
    }
    Ok(())
}
pub fn run() -> R<()> {
    x!("CREATE TABLE IF NOT EXISTS schema_migrations(id TEXT PRIMARY KEY, applied REAL, checksum TEXT, description TEXT)")?;
    let done = applied()?;
    for s in STEPS.iter().filter(|s| !done.iter().any(|d| d.s("id") == s.id)) {
        db::transaction(|| {
            add_column(s.id)?;
            for (_, sql) in s.sql.iter().filter(|(t, _)| t.is_empty() || db::has_table(t)) {
                x!(sql)?;
            }
            x!("INSERT INTO schema_migrations(id,applied,checksum,description) VALUES(?,?,?,?)", s.id, now(), s.sum, s.about)
        })?;
    }
    Ok(())
}
pub fn applied() -> R<Vec<Value>> {
    q!("SELECT * FROM schema_migrations ORDER BY id")
}
