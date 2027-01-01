//! Parameterized, tenant-scoped CRUD repository over `std.sqlite`.
//!
//! All identifiers pass a strict `[a-zA-Z_][a-zA-Z0-9_]*` whitelist (max 64
//! bytes) and every string value is escaped via `data.migrate.sql_quote`.
//! Tenant predicates are mandatory on read, update and delete paths.

use std.str
use std.sqlite
use data.migrate

pub struct RepoResult {
    pub ok: bool,
    pub rows: i64,
    pub last_id: i64,
    pub code: str,
}

fn invalid_result(take code: str) -> RepoResult {
    RepoResult { ok: false, rows: 0, last_id: 0, code: code }
}

fn error_result() -> RepoResult {
    RepoResult { ok: false, rows: 0, last_id: 0, code: "sql_error" }
}

/// Returns true iff `s` is a safe SQL identifier (1..=64 ASCII bytes).
pub fn valid_ident(s: str) -> bool {
    let n = str.len(s)
    if n <= 0 || n > 64 { return false }
    let first = str.byte_at(s, 0)
    if !((first >= 65 && first <= 90) || (first >= 97 && first <= 122) || first == 95) {
        return false
    }
    var i: i64 = 1
    while i < n {
        let c = str.byte_at(s, i)
        if !((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95) {
            return false
        }
        i += 1
    }
    true
}

/// Inserts one row into `table`; all values are escaped before SQL assembly.
pub fn insert(mut db: sqlite.Sqlite, table: str, columns: StrVec, values: StrVec) -> RepoResult {
    if !valid_ident(table) { return invalid_result("invalid_identifier") }
    let n = columns.len()
    if n <= 0 || n != values.len() { return invalid_result("invalid_identifier") }

    var sb = StringBuilder.new()
    sb.push_str("INSERT INTO ")
    sb.push_str(table)
    sb.push_str("(")
    var i: i64 = 0
    while i < n {
        let col = columns.get(i)
        if !valid_ident(col) { return invalid_result("invalid_identifier") }
        if i > 0 { sb.push_str(",") }
        sb.push_str(col)
        i += 1
    }
    sb.push_str(") VALUES(")
    i = 0
    while i < n {
        if i > 0 { sb.push_str(",") }
        sb.push_str(migrate.sql_quote(values.get(i)))
        i += 1
    }
    sb.push_str(")")
    if !db.exec(sb.finish()) { return error_result() }
    RepoResult { ok: true, rows: 1, last_id: db.last_insert_rowid(), code: "" }
}

/// Selects one row by `id` scoped to `tenant_col = tenant`; empty on bad identifiers.
pub fn find_tenant(mut db: sqlite.Sqlite, table: str, id: i64, tenant_col: str, tenant: str) -> sqlite.SqliteRows {
    if !valid_ident(table) || !valid_ident(tenant_col) {
        return db.query("SELECT 1 WHERE 0")
    }
    var sb = StringBuilder.new()
    sb.push_str("SELECT * FROM ")
    sb.push_str(table)
    sb.push_str(" WHERE id = ")
    sb.push_str(str.from_i64(id))
    sb.push_str(" AND ")
    sb.push_str(tenant_col)
    sb.push_str(" = ")
    sb.push_str(migrate.sql_quote(tenant))
    db.query(sb.finish())
}

/// Updates `set_col = set_val` for `id` only when the tenant predicate matches.
pub fn update_tenant(mut db: sqlite.Sqlite, table: str, id: i64, tenant_col: str, tenant: str, set_col: str, set_val: str) -> RepoResult {
    if !valid_ident(table) || !valid_ident(tenant_col) || !valid_ident(set_col) {
        return invalid_result("invalid_identifier")
    }
    if !db.begin_immediate() { return error_result() }
    var sb = StringBuilder.new()
    sb.push_str("UPDATE ")
    sb.push_str(table)
    sb.push_str(" SET ")
    sb.push_str(set_col)
    sb.push_str(" = ")
    sb.push_str(migrate.sql_quote(set_val))
    sb.push_str(" WHERE id = ")
    sb.push_str(str.from_i64(id))
    sb.push_str(" AND ")
    sb.push_str(tenant_col)
    sb.push_str(" = ")
    sb.push_str(migrate.sql_quote(tenant))
    if !db.exec(sb.finish()) {
        let _ = db.rollback()
        return error_result()
    }
    let affected = db.changes()
    if !db.commit() { return error_result() }
    RepoResult { ok: true, rows: affected, last_id: id, code: "" }
}

/// Deletes `id` only when the tenant predicate matches, inside a transaction.
pub fn delete_tenant(mut db: sqlite.Sqlite, table: str, id: i64, tenant_col: str, tenant: str) -> RepoResult {
    if !valid_ident(table) || !valid_ident(tenant_col) {
        return invalid_result("invalid_identifier")
    }
    if !db.begin_immediate() { return error_result() }
    var sb = StringBuilder.new()
    sb.push_str("DELETE FROM ")
    sb.push_str(table)
    sb.push_str(" WHERE id = ")
    sb.push_str(str.from_i64(id))
    sb.push_str(" AND ")
    sb.push_str(tenant_col)
    sb.push_str(" = ")
    sb.push_str(migrate.sql_quote(tenant))
    if !db.exec(sb.finish()) {
        let _ = db.rollback()
        return error_result()
    }
    let affected = db.changes()
    if !db.commit() { return error_result() }
    RepoResult { ok: true, rows: affected, last_id: id, code: "" }
}
