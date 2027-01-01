//! Versioned PostgreSQL migrations with single-transaction atomicity.
//!
//! Mirrors `data.migrate` for SQLite: each applied migration records its
//! version, name and timestamp in `gmodu_schema_pg`. A failed statement rolls
//! back both the schema change and the version row, so a restart always
//! observes a consistent version.

use std.postgres
use std.str
use std.time
use std.json.{JsonBuilder}

pub const META_TABLE: str = "gmodu_schema_pg"

pub fn ensure_meta(mut conn: postgres.PgConn) -> bool with net.Tcp {
    conn.exec("CREATE TABLE IF NOT EXISTS " + META_TABLE + " (version BIGINT PRIMARY KEY, name TEXT NOT NULL, applied_at BIGINT NOT NULL)")
}

fn version_sql() -> str {
    var sb = StringBuilder.new()
    sb.push_str("SELECT COALESCE(MAX(version), 0) FROM ")
    sb.push_str(META_TABLE)
    sb.finish()
}

fn insert_version_sql() -> str {
    var sb = StringBuilder.new()
    sb.push_str("INSERT INTO ")
    sb.push_str(META_TABLE)
    sb.push_str("(version,name,applied_at) VALUES($$1,$$2,$$3)")
    sb.finish()
}

pub fn current_version(mut conn: postgres.PgConn) -> i64 with net.Tcp {
    if !conn.is_valid() { return 0 }
    var q = conn.prepare(version_sql())
    if !q.is_valid() { return 0 }
    q.query_i64()
}

/// Applies `sql` iff `version` is newer than the recorded version.
/// Uses simple-query exec inside an explicit transaction so a migration file
/// may contain multiple semicolon-separated statements.
pub fn apply(mut conn: postgres.PgConn, version: i64, name: str, sql: str) -> bool with net.Tcp {
    if version <= 0 || !conn.is_valid() { return false }
    if !ensure_meta(conn) { return false }
    if current_version(conn) >= version { return true }
    if !conn.begin() { return false }
    if !conn.exec(sql) {
        let _ = conn.rollback()
        return false
    }
    var ok = false
    {
        var stmt = conn.prepare(insert_version_sql())
        if stmt.is_valid() {
            let _ = stmt.bind_i64(1, version).bind_str(2, name).bind_i64(3, time.unix_sec())
            ok = stmt.exec() >= 0
        }
    }
    if !ok {
        let _ = conn.rollback()
        return false
    }
    conn.commit()
}

pub fn report_json(mut conn: postgres.PgConn) -> str with net.Tcp {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("version", current_version(conn))
    jb.end_obj()
    jb.finish()
}
