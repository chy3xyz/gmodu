//! Parameterized, tenant-scoped CRUD repository over `std.postgres`.
//!
//! Unlike `data.repository` (SQLite literal escaping), every value here is
//! bound through a server-side prepared statement with 1-based `$1..$N`
//! placeholders. Identifiers pass the strict `[a-zA-Z_][a-zA-Z0-9_]*`
//! whitelist and every generated SQL statement is checked with `data.check_sql`
//! before execution. Tenant predicates are mandatory on read/update/delete.

use std.postgres
use std.str
use std.json.{JsonBuilder}
use data.repository.{valid_ident, RepoResult}
use data.check_sql

pub const ERR_INVALID_IDENT: str = "invalid_identifier"
pub const ERR_SQL_CHECK: str = "sql_check_failed"
pub const ERR_SQL_ERROR: str = "sql_error"
pub const ERR_TX_FAILED: str = "pg_tx_failed"

pub struct PgRepoResult {
    pub ok: bool,
    pub rows: i64,
    pub code: str,
}

fn pg_error(take code: str) -> PgRepoResult {
    PgRepoResult { ok: false, rows: 0, code: code }
}

fn sql_ok(sql: str) -> bool {
    str.eq(check_sql.check_placeholder_balance(sql), "")
}

/// Inserts one row using `$1..$N` bindings. All values are strings so callers
/// can bind text/UUID/JSONB/numeric via typed helpers where needed.
pub fn insert(mut conn: postgres.PgConn, table: str, columns: StrVec, values: StrVec) -> PgRepoResult with net.Tcp {
    if !valid_ident(table) { return pg_error(ERR_INVALID_IDENT) }
    let n = columns.len()
    if n <= 0 || n != values.len() { return pg_error(ERR_INVALID_IDENT) }

    var sb = StringBuilder.new()
    sb.push_str("INSERT INTO ")
    sb.push_str(table)
    sb.push_str("(")
    var i: i64 = 0
    while i < n {
        let col = columns.get(i)
        if !valid_ident(col) { return pg_error(ERR_INVALID_IDENT) }
        if i > 0 { sb.push_str(",") }
        sb.push_str(col)
        i += 1
    }
    sb.push_str(") VALUES(")
    i = 0
    while i < n {
        if i > 0 { sb.push_str(",") }
        sb.push_str("$$")
        sb.push_str(str.from_i64(i + 1))
        i += 1
    }
    sb.push_str(")")
    let sql = sb.finish()
    if !sql_ok(sql) { return pg_error(ERR_SQL_CHECK) }

    var stmt = conn.prepare(sql)
    if !stmt.is_valid() { return pg_error(ERR_SQL_ERROR) }
    i = 0
    while i < n {
        let _ = stmt.bind_str(i + 1, values.get(i))
        i += 1
    }
    let affected = stmt.exec()
    if affected < 0 { return pg_error(ERR_SQL_ERROR) }
    PgRepoResult { ok: true, rows: affected, code: "" }
}

/// Only whitelisted identifiers are appended; all values use bound `$N` params.
fn select_tenant_sql(table: str, tenant_col: str) -> str {
    var sb = StringBuilder.new()
    sb.push_str("SELECT * FROM ")
    sb.push_str(table)
    sb.push_str(" WHERE id = $$1 AND ")
    sb.push_str(tenant_col)
    sb.push_str(" = $$2")
    sb.finish()
}

fn update_tenant_sql(table: str, tenant_col: str, set_col: str) -> str {
    var sb = StringBuilder.new()
    sb.push_str("UPDATE ")
    sb.push_str(table)
    sb.push_str(" SET ")
    sb.push_str(set_col)
    sb.push_str(" = $$1 WHERE id = $$2 AND ")
    sb.push_str(tenant_col)
    sb.push_str(" = $$3")
    sb.finish()
}

fn delete_tenant_sql(table: str, tenant_col: str) -> str {
    var sb = StringBuilder.new()
    sb.push_str("DELETE FROM ")
    sb.push_str(table)
    sb.push_str(" WHERE id = $$1 AND ")
    sb.push_str(tenant_col)
    sb.push_str(" = $$2")
    sb.finish()
}

/// Selects rows by `id` and `tenant_col = tenant` using `$1` / `$2`.
/// Returns zero rows on any validation failure (fail-closed).
pub fn find_tenant(mut conn: postgres.PgConn, table: str, id: i64, tenant_col: str, tenant: str) -> postgres.PgRows with net.Tcp {
    if !valid_ident(table) || !valid_ident(tenant_col) {
        return conn.query("SELECT 1 WHERE FALSE")
    }
    let sql = select_tenant_sql(table, tenant_col)
    if !sql_ok(sql) { return conn.query("SELECT 1 WHERE FALSE") }
    var stmt = conn.prepare(sql)
    if !stmt.is_valid() { return conn.query("SELECT 1 WHERE FALSE") }
    let _ = stmt.bind_i64(1, id).bind_str(2, tenant)
    stmt.query()
}

/// Updates `set_col = set_val` for `id` only when the tenant predicate matches.
pub fn update_tenant(mut conn: postgres.PgConn, table: str, id: i64, tenant_col: str, tenant: str, set_col: str, set_val: str) -> PgRepoResult with net.Tcp {
    if !valid_ident(table) || !valid_ident(tenant_col) || !valid_ident(set_col) {
        return pg_error(ERR_INVALID_IDENT)
    }
    let sql = update_tenant_sql(table, tenant_col, set_col)
    if !sql_ok(sql) { return pg_error(ERR_SQL_CHECK) }
    if !conn.begin() { return pg_error(ERR_TX_FAILED) }
    var affected: i64 = -1
    {
        var stmt = conn.prepare(sql)
        if stmt.is_valid() {
            let _ = stmt.bind_str(1, set_val).bind_i64(2, id).bind_str(3, tenant)
            affected = stmt.exec()
        }
    }
    if affected < 0 {
        let _ = conn.rollback()
        return pg_error(ERR_SQL_ERROR)
    }
    if !conn.commit() { return pg_error(ERR_TX_FAILED) }
    PgRepoResult { ok: true, rows: affected, code: "" }
}

/// Deletes `id` only when the tenant predicate matches, inside a transaction.
pub fn delete_tenant(mut conn: postgres.PgConn, table: str, id: i64, tenant_col: str, tenant: str) -> PgRepoResult with net.Tcp {
    if !valid_ident(table) || !valid_ident(tenant_col) { return pg_error(ERR_INVALID_IDENT) }
    let sql = delete_tenant_sql(table, tenant_col)
    if !sql_ok(sql) { return pg_error(ERR_SQL_CHECK) }
    if !conn.begin() { return pg_error(ERR_TX_FAILED) }
    var affected: i64 = -1
    {
        var stmt = conn.prepare(sql)
        if stmt.is_valid() {
            let _ = stmt.bind_i64(1, id).bind_str(2, tenant)
            affected = stmt.exec()
        }
    }
    if affected < 0 {
        let _ = conn.rollback()
        return pg_error(ERR_SQL_ERROR)
    }
    if !conn.commit() { return pg_error(ERR_TX_FAILED) }
    PgRepoResult { ok: true, rows: affected, code: "" }
}

/// Stable JSON error/report envelope for CLI and CI consumers.
pub fn report_json(take res: PgRepoResult) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", res.ok)
    jb.kv_i64("rows", res.rows)
    jb.kv_str("code", res.code)
    jb.end_obj()
    jb.finish()
}
