//! Fail-closed PostgreSQL thin executor over `data.query_ir.QueryPlan`
//! (Unified Data P2-3).
//!
//! Both `data.sqlite_executor` and this module consume the same compiled plan
//! and return the same redacted `data.exec_result.ExecResult`. Tenant is always
//! bind #1 (PostgreSQL runtime `$1`), never interpolated; SELECT/COUNT filter
//! arguments bind #2..#N in `$N` order and UPDATE binds #1 tenant, #2 value,
//! #3 id. Validation and placeholder checks complete before `conn.prepare`;
//! every failure returns a fixed short redacted detail without tenant, value,
//! id or SQL text. No `static mut`, no dynamic SQL assembly, bounded loops.

use std.postgres
use std.str
use data.check_sql
use data.exec_result
use data.query_ir
use data.repository.{valid_ident}

const MAX_SQL_BYTES: i64 = 8192
const MAX_BIND_ARGS: i64 = 512
const MAX_VALUE_LEN: i64 = 128

/// Single redaction choke point: `detail` is always a fixed short label chosen
/// by this module, never caller data or SQL text.
fn redact_failure(code: str, detail: str) -> exec_result.ExecResult {
    exec_result.fail_result("postgres", code, detail)
}

fn sql_balanced(sql: str) -> bool {
    str.eq(check_sql.check_placeholder_balance(sql), "")
}

/// Validates the shared plan head before dialect-specific checks.
fn plan_head_ok(plan: query_ir.QueryPlan) -> bool {
    if !plan.ok { return false }
    if str.len(plan.sql) == 0 || str.len(plan.sql) > MAX_SQL_BYTES { return false }
    true
}

/// Executes a tenant-scoped SELECT plan, collecting non-null `id` values.
/// LIMIT is emitted and bounded (<= 200) by `data.query_ir`; the row cap is
/// re-checked before collecting `ids`.
// @tenant_required
// @allowlist_ident
// @bounded(limit=200)
// @redact
// @fail_closed
pub fn exec_select(mut conn: postgres.PgConn, take plan: query_ir.QueryPlan,
    tenant: str, take filter_args: StrVec) -> exec_result.ExecResult with net.Tcp {
    // redact: every failure below uses a fixed short detail label only.
    if !plan_head_ok(plan) || str.len(plan.count_sql) == 0 {
        return redact_failure(exec_result.ERR_INVALID_PLAN, "plan_check")
    }
    if !str.eq(plan.dialect, "postgres") {
        return redact_failure(exec_result.ERR_DIALECT_MISMATCH, "dialect_check")
    }
    if !query_ir.valid_tenant(tenant) {
        return redact_failure(exec_result.ERR_INVALID_TENANT, "tenant_check")
    }
    if !valid_ident(plan.table) || !valid_ident(plan.tenant_col) {
        return redact_failure(exec_result.ERR_INVALID_IDENT, "ident_check")
    }
    if !sql_balanced(plan.sql) || !sql_balanced(plan.count_sql) {
        return redact_failure(exec_result.ERR_SQL_CHECK, "placeholder_check")
    }
    if filter_args.len() > MAX_BIND_ARGS || plan.bind_count != 1 + filter_args.len() {
        return redact_failure(exec_result.ERR_BIND_MISMATCH, "bind_check")
    }

    var stmt = conn.prepare(plan.sql)
    if !stmt.is_valid() {
        return redact_failure(exec_result.ERR_EXEC_ERROR, "prepare_select")
    }
    let _ = stmt.bind_str(1, tenant)
    var i: i64 = 0
    while i < filter_args.len() {
        let _ = stmt.bind_str(i + 2, filter_args.get(i))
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
                ids.push(str.from_i64(rows.get_i64(r, "id")))
            }
            r += 1
        }
    }
    exec_result.ok_result("postgres", n, 0, n, take ids)
}

/// Executes a tenant-scoped COUNT plan; `rows` is 1 and `count` is the value.
// @tenant_required
// @allowlist_ident
// @bounded(limit=200)
// @redact
// @fail_closed
pub fn exec_count(mut conn: postgres.PgConn, take plan: query_ir.QueryPlan,
    tenant: str, take filter_args: StrVec) -> exec_result.ExecResult with net.Tcp {
    // redact: every failure below uses a fixed short detail label only.
    if !plan_head_ok(plan) {
        return redact_failure(exec_result.ERR_INVALID_PLAN, "plan_check")
    }
    if !str.eq(plan.dialect, "postgres") {
        return redact_failure(exec_result.ERR_DIALECT_MISMATCH, "dialect_check")
    }
    if !query_ir.valid_tenant(tenant) {
        return redact_failure(exec_result.ERR_INVALID_TENANT, "tenant_check")
    }
    if !valid_ident(plan.table) || !valid_ident(plan.tenant_col) {
        return redact_failure(exec_result.ERR_INVALID_IDENT, "ident_check")
    }
    if !sql_balanced(plan.sql) {
        return redact_failure(exec_result.ERR_SQL_CHECK, "placeholder_check")
    }
    if filter_args.len() > MAX_BIND_ARGS || plan.bind_count != 1 + filter_args.len() {
        return redact_failure(exec_result.ERR_BIND_MISMATCH, "bind_check")
    }

    var stmt = conn.prepare(plan.sql)
    if !stmt.is_valid() {
        return redact_failure(exec_result.ERR_EXEC_ERROR, "prepare_count")
    }
    let _ = stmt.bind_str(1, tenant)
    var i: i64 = 0
    while i < filter_args.len() {
        let _ = stmt.bind_str(i + 2, filter_args.get(i))
        i += 1
    }
    if !stmt.ok() {
        return redact_failure(exec_result.ERR_EXEC_ERROR, "bind_count")
    }

    let c = stmt.query_i64()
    if !stmt.ok() {
        return redact_failure(exec_result.ERR_EXEC_ERROR, "query_count")
    }
    exec_result.ok_result("postgres", 1, 0, c, StrVec.new())
}

/// Executes a tenant-scoped UPDATE plan with `#1 tenant`, `#2 value`, `#3 id`.
// @tenant_required
// @allowlist_ident
// @bounded(limit=200)
// @redact
// @fail_closed
pub fn exec_update(mut conn: postgres.PgConn, take plan: query_ir.QueryPlan,
    tenant: str, take value: str, id: i64) -> exec_result.ExecResult with net.Tcp {
    // redact: every failure below uses a fixed short detail label only.
    if !plan_head_ok(plan) {
        return redact_failure(exec_result.ERR_INVALID_PLAN, "plan_check")
    }
    if !str.eq(plan.dialect, "postgres") {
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
    if !sql_balanced(plan.sql) {
        return redact_failure(exec_result.ERR_SQL_CHECK, "placeholder_check")
    }
    if plan.bind_count != 3 {
        return redact_failure(exec_result.ERR_BIND_MISMATCH, "bind_check")
    }

    var stmt = conn.prepare(plan.sql)
    if !stmt.is_valid() {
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
    exec_result.ok_result("postgres", affected, affected, affected, StrVec.new())
}
