CREATE TABLE settings(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE fim(path TEXT PRIMARY KEY, sha TEXT, size INTEGER, mtime REAL, content TEXT);
CREATE TABLE fim_events(id INTEGER PRIMARY KEY, ts REAL, path TEXT, kind TEXT, diff TEXT);
CREATE TABLE assets(id INTEGER PRIMARY KEY, name TEXT, type TEXT, building TEXT, room TEXT, dept TEXT, ip TEXT, owner TEXT, criticality TEXT DEFAULT 'medium', status TEXT DEFAULT 'online', managed INTEGER DEFAULT 1, created REAL, mac TEXT DEFAULT '', source TEXT DEFAULT 'manual', last_seen REAL DEFAULT 0, trust TEXT DEFAULT '');
CREATE TABLE logs(id INTEGER PRIMARY KEY, ts REAL, asset_id INTEGER, src TEXT, sev TEXT, msg TEXT);
CREATE TABLE incidents(id INTEGER PRIMARY KEY, ts REAL, updated REAL, key TEXT, title TEXT, sev TEXT, status TEXT, asset_id INTEGER, rule TEXT, mitre TEXT, tactic TEXT, phase TEXT, evidence TEXT, actions TEXT, notes TEXT);
CREATE TABLE blocklist(ip TEXT PRIMARY KEY, ts REAL);
CREATE TABLE wifi(id INTEGER PRIMARY KEY, user TEXT, mac TEXT, ip TEXT, ap TEXT, start REAL, last REAL, stop REAL, rx INTEGER DEFAULT 0, tx INTEGER DEFAULT 0, online INTEGER DEFAULT 1, rssi INTEGER);
CREATE TABLE netusers(user TEXT PRIMARY KEY, name TEXT DEFAULT '', dept TEXT DEFAULT '', note TEXT DEFAULT '');
CREATE TABLE policy(kind TEXT, key TEXT, allowed INTEGER, ts REAL, PRIMARY KEY(kind, key));
CREATE TABLE proposals(id INTEGER PRIMARY KEY, ts REAL, iid INTEGER, action TEXT, text TEXT, status TEXT DEFAULT 'pending');
CREATE TABLE audit(id INTEGER PRIMARY KEY, ts REAL, ip TEXT, what TEXT, actor TEXT DEFAULT '');
CREATE INDEX logs_ts ON logs(ts);
CREATE TABLE metrics(ts REAL PRIMARY KEY, cpu REAL, mem REAL, disk REAL, rx REAL, tx REAL, wifi INTEGER, devs INTEGER, incs INTEGER);
CREATE TABLE ports(asset_id INTEGER, port INTEGER, name TEXT, ms REAL, ts REAL, PRIMARY KEY(asset_id, port));
CREATE TABLE orders(id INTEGER PRIMARY KEY, ts REAL, title TEXT, team TEXT, origin TEXT, status TEXT DEFAULT 'waiting', steps TEXT, result TEXT DEFAULT '', decided REAL DEFAULT 0);
CREATE TABLE layouts(profile TEXT PRIMARY KEY, data TEXT, ts REAL);
CREATE TABLE users(id INTEGER PRIMARY KEY, uid TEXT UNIQUE, name TEXT, username TEXT UNIQUE COLLATE NOCASE, email TEXT UNIQUE COLLATE NOCASE,
  org TEXT, requested_role TEXT, role TEXT, status TEXT, email_verified REAL, pw TEXT, pw_changed REAL, mfa_secret TEXT DEFAULT '', mfa_on INTEGER DEFAULT 0,
  mfa_last INTEGER DEFAULT 0, failed INTEGER DEFAULT 0, locked_until REAL DEFAULT 0, created REAL, last_login REAL, approved_by TEXT, approved_at REAL, note TEXT DEFAULT '');
CREATE TABLE auth_tokens(hash TEXT PRIMARY KEY, uid TEXT, kind TEXT, created REAL, expires REAL, used REAL, extra TEXT DEFAULT '');
CREATE TABLE sessions(id TEXT PRIMARY KEY, pub TEXT UNIQUE, uid TEXT, created REAL, last REAL, expires REAL, ip TEXT, ua TEXT, csrf TEXT,
  revoked REAL, reason TEXT DEFAULT '', mfa INTEGER DEFAULT 0);
CREATE TABLE role_history(id INTEGER PRIMARY KEY, ts REAL, uid TEXT, old TEXT, new TEXT, by_uid TEXT, by_name TEXT, reason TEXT);
CREATE TABLE mfa_recovery(id INTEGER PRIMARY KEY, uid TEXT, hash TEXT, created REAL, used REAL);
CREATE TABLE audit_log(seq INTEGER PRIMARY KEY, event_id TEXT UNIQUE, ts REAL, actor_uid TEXT, actor TEXT, role TEXT, ip TEXT, session TEXT,
  action TEXT, target TEXT, result TEXT, meta TEXT, prev TEXT, hash TEXT);
CREATE INDEX audit_log_action ON audit_log(action);
CREATE INDEX audit_log_target ON audit_log(target);
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER role_history_no_update BEFORE UPDATE ON role_history BEGIN SELECT RAISE(ABORT, 'role history is append-only'); END;
CREATE TRIGGER role_history_no_delete BEFORE DELETE ON role_history BEGIN SELECT RAISE(ABORT, 'role history is append-only'); END;
CREATE TABLE mail_queue(id INTEGER PRIMARY KEY, ts REAL, rcpt TEXT, subject TEXT, kind TEXT, body TEXT, provider TEXT,
     status TEXT, tries INTEGER DEFAULT 0, next_try REAL, last_error TEXT DEFAULT '', sent REAL, msgid TEXT DEFAULT '');
CREATE TABLE kb_source(id TEXT PRIMARY KEY, enabled INTEGER DEFAULT 0, last_try REAL, last_ok REAL, last_error TEXT DEFAULT '',
     etag TEXT DEFAULT '', modified TEXT DEFAULT '', version TEXT DEFAULT '', watermark TEXT DEFAULT '', fails INTEGER DEFAULT 0, next_try REAL DEFAULT 0, records INTEGER DEFAULT 0);
CREATE TABLE kb_fetch(id INTEGER PRIMARY KEY, source TEXT, ts REAL, ok INTEGER, http INTEGER, url TEXT, bytes INTEGER, sha256 TEXT,
     added INTEGER DEFAULT 0, changed INTEGER DEFAULT 0, unchanged INTEGER DEFAULT 0, invalid INTEGER DEFAULT 0, ms INTEGER, note TEXT DEFAULT '', trigger TEXT DEFAULT '');
CREATE TABLE kb_record(id INTEGER PRIMARY KEY, kind TEXT, ext_id TEXT, source TEXT, version INTEGER, current INTEGER, title TEXT, data TEXT,
     content_hash TEXT, fetch_id INTEGER, first_seen REAL, last_seen REAL, published TEXT, state TEXT, confidence TEXT, basis TEXT);
CREATE UNIQUE INDEX kb_record_ver ON kb_record(source, ext_id, version);
CREATE INDEX kb_record_cur ON kb_record(source, current);
CREATE TABLE kb_invalid(id INTEGER PRIMARY KEY, fetch_id INTEGER, source TEXT, ext_id TEXT, why TEXT);
CREATE TABLE kb_match(id INTEGER PRIMARY KEY, cve TEXT, asset_id INTEGER, how TEXT, confidence TEXT, state TEXT, created REAL,
     reviewed_by TEXT DEFAULT '', reviewed_at REAL, note TEXT DEFAULT '', UNIQUE(cve, asset_id));
CREATE TABLE kb_reco(id INTEGER PRIMARY KEY, cve TEXT, match_id INTEGER, title TEXT, text TEXT, basis TEXT, state TEXT, created REAL,
     due TEXT DEFAULT '', reviewed_by TEXT DEFAULT '', reviewed_at REAL, note TEXT DEFAULT '', UNIQUE(cve, match_id));
CREATE TABLE asset_software(id INTEGER PRIMARY KEY, asset_id INTEGER, vendor TEXT, product TEXT, version TEXT, added_by TEXT, ts REAL);
CREATE TABLE hub(id INTEGER PRIMARY KEY, name TEXT, kind TEXT, url TEXT, hname TEXT, hval TEXT, every INTEGER, expect TEXT, token TEXT,
         enabled INTEGER, created REAL, last_ts REAL, last_ms REAL, last_err TEXT, state TEXT, since REAL, snap TEXT);
CREATE TABLE hub_log(id INTEGER PRIMARY KEY, hub_id INTEGER, ts REAL, ok INTEGER, ms REAL, note TEXT);
CREATE INDEX hub_log_i ON hub_log(hub_id, ts);
CREATE TABLE hub_num(hub_id INTEGER, ts REAL, k TEXT, v REAL);
CREATE INDEX hub_num_i ON hub_num(hub_id, ts);
CREATE TABLE live_cfg(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE twin_snap(id INTEGER PRIMARY KEY, ts REAL, label TEXT, nodes INTEGER, edges INTEGER, risk REAL, data TEXT);
CREATE TABLE twin_scn(id INTEGER PRIMARY KEY, ts REAL, name TEXT, kind TEXT, params TEXT);
CREATE TABLE twin_run(id INTEGER PRIMARY KEY, ts REAL, scn_id INTEGER, snap_id INTEGER, risk_before REAL, risk_after REAL, result TEXT);
CREATE TABLE agent_audit(id INTEGER PRIMARY KEY, ts REAL, agent TEXT, tool TEXT, input TEXT, outcome TEXT, flagged INTEGER DEFAULT 0);
CREATE INDEX agent_audit_i ON agent_audit(ts);
CREATE INDEX twin_run_i ON twin_run(ts);
CREATE TABLE evidence(n INTEGER PRIMARY KEY, eid TEXT UNIQUE NOT NULL, incident_id INTEGER, kind TEXT NOT NULL, title TEXT NOT NULL,
        description TEXT, source TEXT, method TEXT, origin TEXT NOT NULL, is_ai INTEGER NOT NULL DEFAULT 0, filename TEXT NOT NULL, mime TEXT,
        size INTEGER NOT NULL, sha256 TEXT NOT NULL, collected_by TEXT NOT NULL, collected_at REAL NOT NULL);
CREATE INDEX evidence_inc ON evidence(incident_id);
CREATE TABLE custody(seq INTEGER PRIMARY KEY, eid TEXT, ts REAL NOT NULL, actor TEXT NOT NULL, role TEXT NOT NULL, ip TEXT NOT NULL,
        action TEXT NOT NULL, detail TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX custody_eid ON custody(eid);
CREATE TRIGGER evidence_no_update BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT, 'evidence records cannot be changed'); END;
CREATE TRIGGER evidence_no_delete BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT, 'evidence records cannot be deleted'); END;
CREATE TRIGGER custody_no_update BEFORE UPDATE ON custody BEGIN SELECT RAISE(ABORT, 'the custody ledger is append-only'); END;
CREATE TRIGGER custody_no_delete BEFORE DELETE ON custody BEGIN SELECT RAISE(ABORT, 'the custody ledger is append-only'); END;
CREATE TABLE user_prefs(uid TEXT PRIMARY KEY, v TEXT, ts REAL);
CREATE TABLE connectors(id INTEGER PRIMARY KEY, kind TEXT, name TEXT, cfg TEXT, enabled INTEGER DEFAULT 1, state TEXT DEFAULT 'not_tested',
         verified_at REAL, last_sync REAL, last_ok REAL, last_error TEXT DEFAULT '', err_at REAL, fails INTEGER DEFAULT 0, next_run REAL DEFAULT 0,
         cursor TEXT DEFAULT '{}', stats TEXT DEFAULT '{}', caps TEXT DEFAULT '{}', token_hash TEXT DEFAULT '', created REAL);
CREATE TABLE conn_events(id INTEGER PRIMARY KEY, cid INTEGER, ts REAL, kind TEXT, sev TEXT, src_ip TEXT, dst_ip TEXT, src_port INTEGER, dst_port INTEGER,
         proto TEXT, sig TEXT, msg TEXT, host TEXT, domain TEXT, incident INTEGER);
CREATE INDEX conn_events_cid ON conn_events(cid, id);
CREATE TABLE conn_ioc(id INTEGER PRIMARY KEY, cid INTEGER, type TEXT, value TEXT, event TEXT, info TEXT, first REAL, last REAL, UNIQUE(cid, type, value));
CREATE INDEX conn_ioc_value ON conn_ioc(value);
CREATE TABLE topo_designs(id INTEGER PRIMARY KEY, owner TEXT, name TEXT, data TEXT, updated REAL);
CREATE TABLE phish_reports(id INTEGER PRIMARY KEY, ts REAL, subject TEXT, sender TEXT, verdict TEXT, score INTEGER, sha256 TEXT, data TEXT, incident INTEGER, owner TEXT);
CREATE TABLE ioc_cache(value TEXT, src TEXT, ts REAL, data TEXT, PRIMARY KEY(value, src));
CREATE TABLE honey_hits(id INTEGER PRIMARY KEY, ts REAL, src_ip TEXT, src_port INTEGER, service TEXT, port INTEGER, detail TEXT, user TEXT, pw_mask TEXT, pw_hash TEXT, ua TEXT);
CREATE INDEX honey_ts ON honey_hits(ts);
CREATE TABLE analyses(id INTEGER PRIMARY KEY, ts REAL, kind TEXT, name TEXT, sha256 TEXT, verdict TEXT, data TEXT, incident INTEGER, owner TEXT);
CREATE TABLE inc_assign(iid INTEGER PRIMARY KEY, uid TEXT, name TEXT, ts REAL, by TEXT, auto INTEGER DEFAULT 0);
CREATE TABLE honeytokens(id INTEGER PRIMARY KEY, kind TEXT, label TEXT, value TEXT UNIQUE, created REAL, placed TEXT, hits INTEGER DEFAULT 0, last REAL);
CREATE TABLE ctf_runs(id INTEGER PRIMARY KEY, uid TEXT, name TEXT, scenario TEXT, seed INTEGER, started REAL, finished REAL, score INTEGER DEFAULT 0, state TEXT);
CREATE TABLE purple_tests(id INTEGER PRIMARY KEY, ts REAL, scenario TEXT, expected TEXT, fired TEXT, result TEXT, done REAL, by TEXT);
CREATE TABLE phone_devices(id INTEGER PRIMARY KEY, name TEXT, uid TEXT, uname TEXT, token_hash TEXT UNIQUE, created REAL, last REAL, expires REAL, revoked REAL);
CREATE TABLE phone_pair(code_hash TEXT PRIMARY KEY, uid TEXT, uname TEXT, created REAL, expires REAL, used REAL);
CREATE TABLE escalations(id INTEGER PRIMARY KEY, incident_id INTEGER, sev TEXT, title TEXT, asset TEXT, started REAL, deadline REAL, state TEXT, step INTEGER DEFAULT 0, acked_by TEXT, acked_via TEXT, acked_at REAL, log TEXT);
CREATE TABLE oncall_nonce(nonce TEXT PRIMARY KEY, escalation_id INTEGER, expires REAL, used REAL);
CREATE TABLE presence(uid TEXT PRIMARY KEY, name TEXT, last_beat REAL);
CREATE TABLE schema_migrations(id TEXT PRIMARY KEY, applied REAL, checksum TEXT, description TEXT);
CREATE INDEX logs_asset ON logs(asset_id, ts);
CREATE INDEX incidents_status ON incidents(status, ts);
CREATE INDEX sessions_uid ON sessions(uid);
CREATE INDEX mail_queue_due ON mail_queue(status, next_try);
CREATE INDEX auth_tokens_uid ON auth_tokens(uid, kind);
CREATE INDEX kb_record_kind ON kb_record(kind, ext_id);
CREATE INDEX kb_match_state ON kb_match(state);
CREATE INDEX conn_events_ts ON conn_events(ts);
CREATE INDEX ix_esc_state ON escalations(state);
CREATE TABLE ai_ledger(
        seq INTEGER PRIMARY KEY, event_id TEXT, ts REAL, actor_uid TEXT, actor TEXT,
        kind TEXT, incident_id INTEGER, input_fp TEXT, output_fp TEXT, engine_ver TEXT,
        reproducible INTEGER, ref TEXT, snapshot TEXT, verdict TEXT, prev TEXT, hash TEXT);
CREATE INDEX ix_ai_evt ON ai_ledger(event_id);
CREATE INDEX ix_ai_kind ON ai_ledger(kind, ts);
