//! Fail-closed SQLite thin executor over `data.query_ir.QueryPlan`
//! (Unified Data P2-2).
//!
//! Consumes the same dialect-neutral plan as `data.pg_executor` and returns the
//! shared redacted `data.exec_result.ExecResult`. Tenant is always bind #1
//! (`?`), never interpolated; SELECT/COUNT filter args bind #2..#N in `$N`
//! order and UPDATE binds #1 tenant, #2 value, #3 id. All validation, bind
//! count and tenant-predicate checks complete before `db.prepare`; every
//! failure returns a fixed short redacted detail with no tenant, value, id,
//! ids content or SQL text. No `static mut`, no dynamic SQL assembly, bounded
//! loops, `StringBuilder.push_str` only.

use std.sqlite
use std.str
use data.check_sql
use data.exec_result
use data.query_ir
use data.repository.{valid_ident}

const MAX_SQL_LEN: i64 = 4096
const MAX_BIND_ARGS: i64 = 512
const MAX_VALUE_LEN: i64 = 128
const LIMIT_TOKEN: str = " LIMIT "

/// Single redaction choke point: details are fixed labels chosen here only.
fn redact_failure(code: str, detail: str) -> exec_result.ExecResult {
    exec_result.fail_result("sqlite", code, detail)
}

/// Expected head tenant predicate `<tenant_col> = ?`, built without user data.
fn tenant_predicate(tcol: str) -> str {
    var sb = StringBuilder.new()
    sb.push_str(tcol)
    sb.push_str(" = ?")
    sb.finish()
}

fn has_semicolon(sql: str) -> bool {
    let n = str.len(sql)
    var i: i64 = 0
    while i < n {
        if str.byte_at(sql, i) == 59 { return true }
        i += 1
    }
    false
}

/// True iff `sql` has exactly `want` positional `?` placeholders.
fn qmarks_match(sql: str, want: i64) -> bool {
    let n = str.len(sql)
    var count: i64 = 0
    var i: i64 = 0
    while i < n {
        if str.byte_at(sql, i) == 63 {
            count += 1
            if count > want { return false }
        }
        i += 1
    }
    count == want
}

/// Requires one `LIMIT <n>` with `1 <= n <= query_ir.MAX_LIMIT`.
fn limit_in_bounds(sql: str) -> bool {
    let pos = str.find(sql, LIMIT_TOKEN)
    if pos < 0 { return false }
    let start = pos + str.len(LIMIT_TOKEN)
    if str.find_from(sql, LIMIT_TOKEN, start) >= 0 { return false }
    let n = str.len(sql)
    var i = start
    var digits: i64 = 0
    var val: i64 = 0
    while i < n && i < start + 12 {
        let c = str.byte_at(sql, i)
        if c < 48 || c > 57 { break }
        val = val * 10 + (c - 48)
        if val > query_ir.MAX_LIMIT { return false }
        digits += 1
        i += 1
    }
    if digits == 0 || val < 1 || val > query_ir.MAX_LIMIT { return false }
    if i < n && str.byte_at(sql, i) != 32 && str.byte_at(sql, i) != 10 { return false }
    true
}

/// Lowers the shared `#1 tenant`, `#2 value`, `#3 id` bind contract onto
/// SQLite's appearance-ordered `?` placeholders of a validated UPDATE plan,
/// numbering them `?2`, `?3`, `?1` (no user data is ever interpolated).
fn update_bind_order_sql(sql: str) -> str {
    var sb = StringBuilder.new()
    let n = str.len(sql)
    var seen: i64 = 0
    var i: i64 = 0
    while i < n {
        if str.byte_at(sql, i) == 63 {
            seen += 1
            if seen == 1 { sb.push_str("?2") }
            else if seen == 2 { sb.push_str("?3") }
            else { sb.push_str("?1") }
            i += 1
        } else {
            sb.push_slice(sql, i, i + 1)
            i += 1
        }
    }
    sb.finish()
}

/// Verifies tenant predicate presence, placeholder style/count and no `;`;
/// for SELECT also checks `count_sql` and the bounded LIMIT literal.
fn sql_guard(plan: query_ir.QueryPlan, need_count: bool, want: i64) -> str {
    if str.len(plan.sql) < 1 || str.len(plan.sql) > MAX_SQL_LEN {
        return exec_result.ERR_SQL_CHECK
    }
    if has_semicolon(plan.sql) {
        return exec_result.ERR_SQL_CHECK
    }
    if !str.eq(check_sql.check_placeholder_balance(plan.sql), "") {
        return exec_result.ERR_SQL_CHECK
    }
    if !qmarks_match(plan.sql, want) {
        return exec_result.ERR_BIND_MISMATCH
    }
    let pred = tenant_predicate(plan.tenant_col)
    if !str.contains(plan.sql, pred) {
        return exec_result.ERR_SQL_CHECK
    }
    if need_count {
        if str.len(plan.count_sql) < 1 || str.len(plan.count_sql) > MAX_SQL_LEN {
            return exec_result.ERR_SQL_CHECK
        }
        if has_semicolon(plan.count_sql)
            || !str.eq(check_sql.check_placeholder_balance(plan.count_sql), "") {
            return exec_result.ERR_SQL_CHECK
        }
        if !qmarks_match(plan.count_sql, want) {
            return exec_result.ERR_BIND_MISMATCH
        }
        if !str.contains(plan.count_sql, pred) || !limit_in_bounds(plan.sql) {
            return exec_result.ERR_SQL_CHECK
        }
    }
    ""
}

/// Executes a tenant-scoped SELECT plan, collecting non-null `id` values.
/// Bound by `MAX_SQL_LEN` bytes and `query_ir.MAX_LIMIT` rows; every failure
/// detail is redacted to a fixed short label.
// @tenant_required
// @allowlist_ident
// @bounded(limit=200)
// @redact
// @fail_closed
pub fn exec_select(mut db: sqlite.Sqlite, take plan: query_ir.QueryPlan,
    tenant: str, take filter_args: StrVec) -> exec_result.ExecResult {
    if !plan.ok || str.len(plan.sql) == 0 || str.len(plan.count_sql) == 0 {
        return redact_failure(exec_result.ERR_INVALID_PLAN, "plan_check")
    }
    if !str.eq(plan.dialect, "sqlite") {
        return redact_failure(exec_result.ERR_DIALECT_MISMATCH, "dialect_check")
    }
    if !query_ir.valid_tenant(tenant) {
        return redact_failure(exec_result.ERR_INVALID_TENANT, "tenant_check")
    }
    if filter_args.len() > MAX_BIND_ARGS {
        return redact_failure(exec_result.ERR_BIND_MISMATCH, "bind_check")
    }
    let want = 1 + filter_args.len()
    if plan.bind_count != want {
        return redact_failure(exec_result.ERR_BIND_MISMATCH, "bind_check")
    }
    if str.len(plan.sql) > MAX_SQL_LEN || str.len(plan.count_sql) > MAX_SQL_LEN {
        return redact_failure(exec_result.ERR_SQL_CHECK, "sql_size")
    }
    if !valid_ident(plan.table) || !valid_ident(plan.tenant_col) {
        return redact_failure(exec_result.ERR_INVALID_IDENT, "ident_check")
    }
    let gcode = sql_guard(plan, true, want)
    if str.len(gcode) > 0 {
        return redact_failure(gcode, "sql_check")
    }

    var stmt = db.prepare(plan.sql)
    if !stmt.ok() {
        return redact_failure(exec_result.ERR_EXEC_ERROR, "prepare_select")
    }
    let _ = stmt.bind_str(1, tenant)
    var i: i64 = 0
    while i < filter_args.len() {
        let _ = stmt.bind_str(2 + i, filter_args.get(i))
        i += 1
    }
    if !stmt.ok() {
        return redact_failure(exec_result.ERR_EXEC_ERROR, "bind_select")
    }
    let rows = stmt.query()
    if !stmt.ok() {
        return redact_failure(exec_result.ERR_EXEC_ERROR, "query_select")
    }
    let n = rows.len()
    if n > query_ir.MAX_LIMIT {
        return redact_failure(exec_result.ERR_ROW_LIMIT, "row_limit")
    }
    var ids = StrVec.new()
    let col = rows.col_index("id")
    if col >= 0 {
        var r: i64 = 0
        while r < n {
            if !rows.is_null(r, col) {
                ids.push(str.from_i64(rows.i64(r, col)))
            }
            r += 1
        }
    }
    exec_result.ok_result("sqlite", n, 0, n, take ids)
}

/// Executes a tenant-scoped COUNT plan; `rows` is 1 and `count` is the value.
/// Bound by `MAX_SQL_LEN` bytes and `query_ir.MAX_LIMIT`; details are redacted.
// @tenant_required
// @allowlist_ident
// @bounded(limit=200)
// @redact
// @fail_closed
pub fn exec_count(mut db: sqlite.Sqlite, take plan: query_ir.QueryPlan,
    tenant: str, take filter_args: StrVec) -> exec_result.ExecResult {
    if !plan.ok || str.len(plan.sql) == 0 {
        return redact_failure(exec_result.ERR_INVALID_PLAN, "plan_check")
    }
    if !str.eq(plan.dialect, "sqlite") {
        return redact_failure(exec_result.ERR_DIALECT_MISMATCH, "dialect_check")
    }
    if !query_ir.valid_tenant(tenant) {
        return redact_failure(exec_result.ERR_INVALID_TENANT, "tenant_check")
    }
    if filter_args.len() > MAX_BIND_ARGS {
        return redact_failure(exec_result.ERR_BIND_MISMATCH, "bind_check")
    }
    let want = 1 + filter_args.len()
    if plan.bind_count != want {
        return redact_failure(exec_result.ERR_BIND_MISMATCH, "bind_check")
    }
    if str.len(plan.sql) > MAX_SQL_LEN {
        return redact_failure(exec_result.ERR_SQL_CHECK, "sql_size")
    }
    if !valid_ident(plan.table) || !valid_ident(plan.tenant_col) {
        return redact_failure(exec_result.ERR_INVALID_IDENT, "ident_check")
    }
    let gcode = sql_guard(plan, false, want)
    if str.len(gcode) > 0 {
        return redact_failure(gcode, "sql_check")
    }

    var stmt = db.prepare(plan.sql)
    if !stmt.ok() {
        return redact_failure(exec_result.ERR_EXEC_ERROR, "prepare_count")
    }
    let _ = stmt.bind_str(1, tenant)
    var i: i64 = 0
    while i < filter_args.len() {
        let _ = stmt.bind_str(2 + i, filter_args.get(i))
        i += 1
    }
    if !stmt.ok() {
        return redact_failure(exec_result.ERR_EXEC_ERROR, "bind_count")
    }
    let c = stmt.query_i64()
    if !stmt.ok() {
        return redact_failure(exec_result.ERR_EXEC_ERROR, "query_count")
    }
    exec_result.ok_result("sqlite", 1, 0, c, StrVec.new())
}

/// Executes a tenant-scoped UPDATE plan with `#1 tenant`, `#2 value`, `#3 id`.
/// Bound by `MAX_SQL_LEN` bytes and `MAX_VALUE_LEN`; details are redacted.
// @tenant_required
// @allowlist_ident
// @bounded(limit=200)
// @redact
// @fail_closed
pub fn exec_update(mut db: sqlite.Sqlite, take plan: query_ir.QueryPlan,
    tenant: str, take value: str, id: i64) -> exec_result.ExecResult {
    if !plan.ok || str.len(plan.sql) == 0 {
        return redact_failure(exec_result.ERR_INVALID_PLAN, "plan_check")
    }
    if !str.eq(plan.dialect, "sqlite") {
        return redact_failure(exec_result.ERR_DIALECT_MISMATCH, "dialect_check")
    }
    if !query_ir.valid_tenant(tenant) {
        return redact_failure(exec_result.ERR_INVALID_TENANT, "tenant_check")
    }
    if !valid_ident(plan.table) || !valid_ident(plan.tenant_col) {
        return redact_failure(exec_result.ERR_INVALID_IDENT, "ident_check")
    }
    let vn = str.len(value)
    if vn <= 0 || vn > MAX_VALUE_LEN || id < 0 {
        return redact_failure(exec_result.ERR_INVALID_PLAN, "value_id_check")
    }
    if str.len(plan.sql) > MAX_SQL_LEN {
        return redact_failure(exec_result.ERR_SQL_CHECK, "sql_size")
    }
    if plan.bind_count != 3 {
        return redact_failure(exec_result.ERR_BIND_MISMATCH, "bind_check")
    }
    let gcode = sql_guard(plan, false, 3)
    if str.len(gcode) > 0 {
        return redact_failure(gcode, "sql_check")
    }
    // audit: ignore b32: tenant predicate is enforced by sql_guard above
    if !str.starts_with(str.to_upper(plan.sql), "UPDATE ")
        || !str.contains(plan.sql, " WHERE id = ? AND ") {
        return redact_failure(exec_result.ERR_SQL_CHECK, "update_shape")
    }
    let exec_sql = update_bind_order_sql(plan.sql)

    var stmt = db.prepare(exec_sql)
    if !stmt.ok() {
        return redact_failure(exec_result.ERR_EXEC_ERROR, "prepare_update")
    }
    let _ = stmt.bind_str(1, tenant).bind_str(2, value).bind_i64(3, id)
    if !stmt.ok() {
        return redact_failure(exec_result.ERR_EXEC_ERROR, "bind_update")
    }
    let affected = stmt.exec()
    if affected < 0 || !stmt.ok() {
        return redact_failure(exec_result.ERR_EXEC_ERROR, "exec_update")
    }
    exec_result.ok_result("sqlite", affected, affected, affected, StrVec.new())
}
