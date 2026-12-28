//! One SQLite connection shared by every thread behind a re-entrant lock, like core.DB and core.LOCK in the Python version.
use crate::os::real;
use crate::py::*;
use parking_lot::{ReentrantMutex, ReentrantMutexGuard};
use rusqlite::{Connection, types::Value as Sql, types::ValueRef};
use std::path::PathBuf;
use std::sync::LazyLock;

/// The folder that holds web/: the program's own folder, or the nearest one above it (cargo puts the program in target/release).
pub static BASE: LazyLock<PathBuf> = LazyLock::new(|| {
    let exe = std::env::current_exe().and_then(|p| real(&p)).unwrap_or_default();
    exe.ancestors().skip(1).find(|d| d.join("web").join("index.html").exists()).map(|d| d.to_path_buf()).unwrap_or_else(|| std::env::current_dir().unwrap_or_default())
});
/// AVT_DB lets the tests use a throw-away database.
pub static DB_PATH: LazyLock<PathBuf> = LazyLock::new(|| env("AVT_DB").map(PathBuf::from).unwrap_or_else(|| BASE.join("avt.db")));
/// The folder the database is in; keys, logs, evidence and backups go next to it.
pub static DB_DIR: LazyLock<PathBuf> = LazyLock::new(|| {
    let p = std::path::absolute(&*DB_PATH).unwrap_or_else(|_| DB_PATH.clone());
    let d = p.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    real(&d).unwrap_or(d)
});
static DB: LazyLock<ReentrantMutex<Connection>> = LazyLock::new(|| {
    let c = Connection::open(&*DB_PATH).unwrap_or_else(|e| {
        eprintln!("AVT could not open its database {}: {e}", DB_PATH.display());
        std::process::exit(1)
    });
    c.set_prepared_statement_cache_capacity(256);
    let _ = c.busy_timeout(std::time::Duration::from_secs(5));
    ReentrantMutex::new(c)
});

/// An environment variable; unset and empty both read as None.
pub fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}
/// `with core.LOCK:` The same thread may take it again.
pub fn lock() -> ReentrantMutexGuard<'static, Connection> {
    DB.lock()
}

/// Anything that can be bound to a ? in a query.
pub trait Bind {
    fn bind(&self) -> Sql;
}
macro_rules! bind {
    ($($t:ty => |$s:ident| $e:expr),* $(,)?) => { $(impl Bind for $t { fn bind(&self) -> Sql { let $s = self; $e } })* };
}
bind! {
    str => |s| Sql::Text(s.to_string()), String => |s| Sql::Text(s.clone()), i64 => |s| Sql::Integer(*s), i32 => |s| Sql::Integer(*s as i64),
    usize => |s| Sql::Integer(*s as i64), u16 => |s| Sql::Integer(*s as i64), f64 => |s| Sql::Real(*s), bool => |s| Sql::Integer(*s as i64),
    Vec<u8> => |s| Sql::Blob(s.clone()), Sql => |s| s.clone(),
    Value => |s| match s {
        Value::Null => Sql::Null, Value::Bool(b) => Sql::Integer(*b as i64), Value::String(t) => Sql::Text(t.clone()),
        Value::Number(n) => n.as_i64().map(Sql::Integer).unwrap_or_else(|| Sql::Real(n.as_f64().unwrap_or(0.0))),
        v => Sql::Text(dumps(v)),
    },
}
impl<T: Bind + ?Sized> Bind for &T {
    fn bind(&self) -> Sql {
        (**self).bind()
    }
}
impl<T: Bind> Bind for Option<T> {
    fn bind(&self) -> Sql {
        self.as_ref().map_or(Sql::Null, |v| v.bind())
    }
}

fn cell(v: ValueRef) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => i.into(),
        ValueRef::Real(f) => json!(f),
        ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => Value::String(String::from_utf8_lossy(b).into_owned()),
    }
}
/// core.q: every row as an object with the columns in query order
pub fn query(sql: &str, a: Vec<Sql>) -> R<Vec<Value>> {
    rows(&lock(), sql, a)
}
/// The same on another connection
pub fn rows(c: &Connection, sql: &str, a: Vec<Sql>) -> R<Vec<Value>> {
    let mut st = c.prepare_cached(sql)?;
    let names: Vec<String> = st.column_names().into_iter().map(String::from).collect();
    let mut rows = st.query(rusqlite::params_from_iter(a))?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let mut m = Map::with_capacity(names.len());
        for (i, n) in names.iter().enumerate() {
            m.insert(n.clone(), cell(r.get_ref(i)?));
        }
        out.push(Value::Object(m));
    }
    Ok(out)
}
/// core.x: run one statement, return the last inserted row id
pub fn exec(sql: &str, a: Vec<Sql>) -> R<i64> {
    let c = lock();
    run(&c, sql, a)?;
    Ok(c.last_insert_rowid())
}
pub fn exec_count(sql: &str, a: Vec<Sql>) -> R<usize> {
    run(&lock(), sql, a)
}
fn run(c: &Connection, sql: &str, a: Vec<Sql>) -> R<usize> {
    let mut st = c.prepare_cached(sql)?;
    if st.column_count() > 0 {
        // PRAGMA and RETURNING statements give rows; step through them
        let mut rows = st.query(rusqlite::params_from_iter(a))?;
        while rows.next()?.is_some() {}
        return Ok(c.changes() as usize);
    }
    Ok(st.execute(rusqlite::params_from_iter(a))?)
}
/// DB.executescript
pub fn script(sql: &str) -> R<()> {
    Ok(lock().execute_batch(sql)?)
}
/// q("SELECT ... LIMIT 1")[0] or None
pub fn first(sql: &str, a: Vec<Sql>) -> R<Option<Value>> {
    Ok(query(sql, a)?.into_iter().next())
}
/// A single number from the first column of the first row, 0 when there is none
pub fn count(sql: &str, a: Vec<Sql>) -> R<i64> {
    let c = lock();
    let mut st = c.prepare_cached(sql)?;
    let mut rows = st.query(rusqlite::params_from_iter(a))?;
    Ok(match rows.next()? {
        Some(r) => r.get::<_, Option<i64>>(0)?.unwrap_or(0),
        None => 0,
    })
}
/// Run f inside BEGIN/COMMIT, rolling back if it fails.
pub fn transaction<T>(f: impl FnOnce() -> R<T>) -> R<T> {
    let c = lock();
    c.execute_batch("BEGIN")?;
    match f() {
        Ok(v) => {
            c.execute_batch("COMMIT")?;
            Ok(v)
        }
        Err(e) => {
            let _ = c.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}
pub fn has_table(t: &str) -> bool {
    count("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?", vec![t.bind()]).unwrap_or(0) > 0
}
pub fn has_column(t: &str, c: &str) -> bool {
    query(&format!("PRAGMA table_info({t})"), vec![]).unwrap_or_default().iter().any(|r| r.s("name") == c)
}

#[macro_export]
macro_rules! q { ($sql:expr $(, $a:expr)* $(,)?) => { $crate::db::query($sql, vec![$($crate::db::Bind::bind(&$a)),*]) }; }
#[macro_export]
macro_rules! x { ($sql:expr $(, $a:expr)* $(,)?) => { $crate::db::exec($sql, vec![$($crate::db::Bind::bind(&$a)),*]) }; }
#[macro_export]
macro_rules! xn { ($sql:expr $(, $a:expr)* $(,)?) => { $crate::db::exec_count($sql, vec![$($crate::db::Bind::bind(&$a)),*]) }; }
#[macro_export]
macro_rules! q1 { ($sql:expr $(, $a:expr)* $(,)?) => { $crate::db::first($sql, vec![$($crate::db::Bind::bind(&$a)),*]) }; }
#[macro_export]
macro_rules! qn { ($sql:expr $(, $a:expr)* $(,)?) => { $crate::db::count($sql, vec![$($crate::db::Bind::bind(&$a)),*]) }; }
