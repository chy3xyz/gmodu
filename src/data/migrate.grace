//! Versioned SQLite schema migrations with single-transaction atomicity.
//!
//! Each applied migration records its version, name and timestamp in
//! `gmodu_schema`. A failed statement rolls back both the schema change and
//! the version row, so a restart always observes a consistent version.

use std.sqlite
use std.str
use std.time
use std.json.{JsonBuilder}

/// Escapes a string for single-quoted SQL literals (doubles `'`).
pub fn sql_quote(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s) + 2)
    sb.push_byte(39)
    var i: i64 = 0
    while i < str.len(s) {
        let c = str.byte_at(s, i)
        if c == 39 { sb.push_str("''") } else { sb.push_slice(s, i, i + 1) }
        i += 1
    }
    sb.push_byte(39)
    sb.finish()
}

pub fn ensure_meta(mut db: sqlite.Sqlite) -> bool {
    db.exec("CREATE TABLE IF NOT EXISTS gmodu_schema (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL)")
}

pub fn current_version(mut db: sqlite.Sqlite) -> i64 {
    if !db.has_table("gmodu_schema") { return 0 }
    db.query_i64_or("SELECT COALESCE(MAX(version), 0) FROM gmodu_schema", 0)
}

/// Applies `sql` iff `version` is newer than the recorded version.
/// Returns `false` on any SQL or transaction error.
pub fn apply(mut db: sqlite.Sqlite, version: i64, name: str, sql: str) -> bool {
    if version <= 0 { return false }
    if !ensure_meta(db) { return false }
    if current_version(db) >= version { return true }
    if !db.begin_immediate() { return false }
    if !db.exec(sql) {
        let _ = db.rollback()
        return false
    }
    var sb = StringBuilder.new()
    sb.push_str("INSERT INTO gmodu_schema(version,name,applied_at) VALUES(")
    sb.push_i64(version)
    sb.push_str(",")
    sb.push_str(sql_quote(name))
    sb.push_str(",")
    sb.push_i64(time.unix_sec())
    sb.push_str(")")
    if !db.exec(sb.finish()) {
        let _ = db.rollback()
        return false
    }
    db.commit()
}

pub fn report_json(mut db: sqlite.Sqlite) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("version", current_version(db))
    jb.kv_i64("tables", db.table_names().len())
    jb.end_obj()
    jb.finish()
}
