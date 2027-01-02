//! Fail-closed executor binding `data.pg_life_store.LifeQueryPlan` templates
//! to a live `std.postgres.PgConn` (MVP_HEALING §11.3, P2.7-3).
//!
//! Every statement is prepared from the whitelisted plan template and all
//! values are bound through 1-based placeholders; no tenant or update value is
//! ever interpolated into SQL and there is no default-tenant fallback. Any
//! validation or execution failure returns `ok=false` with an explicit `code`
//! and a `fatal|pg_life_*` finding without emitting a query to the connection.
//!
//! Imports are restricted to `std.*` and `data.*`; no mutable global state.

use std.postgres
use std.str
use std.json.{JsonBuilder, validate as json_valid}
use data.check_sql
use data.pg_life_store

pub const ERR_INVALID_PLAN: str = "pg_life_invalid_plan"
pub const ERR_INVALID_TENANT: str = "pg_life_invalid_tenant"
pub const ERR_INVALID_LIMIT: str = "pg_life_invalid_limit"
pub const ERR_INVALID_VALUE: str = "pg_life_invalid_value"
pub const ERR_INVALID_ID: str = "pg_life_invalid_id"
pub const ERR_EXEC_ERROR: str = "pg_life_exec_error"

const MAX_TENANT_LEN: i64 = 64
const MAX_VALUE_LEN: i64 = 128
const MIN_LIMIT: i64 = 1
const MAX_LIMIT: i64 = 200

pub struct PgLifeResult {
    pub ok: bool, pub count: i64, pub affected: i64,
    pub ids: StrVec, pub sql: str, pub code: str, pub findings: StrVec,
}

/// Fail-closed envelope; `sql` is either empty or the exact plan template.
fn fail(code: str, detail: str, take sql: str) -> PgLifeResult {
    var findings = StrVec.new()
    findings.push(str.concat(str.concat("fatal|", code), str.concat("|", detail)))
    PgLifeResult {
        ok: false,
        count: 0,
        affected: 0,
        ids: StrVec.new(),
        sql: sql,
        code: str.concat(code, ""),
        findings: findings,
    }
}

fn sql_balanced(sql: str) -> bool {
    str.eq(check_sql.check_placeholder_balance(sql), "")
}

/// Verifies the plan is sound and that every bind position exists in the
/// corresponding template. `$` is written `$$` in Grace string literals.
fn plan_valid(plan: pg_life_store.LifeQueryPlan) -> bool {
    if !plan.ok { return false }
    if str.len(plan.select_sql) == 0 || str.len(plan.count_sql) == 0
        || str.len(plan.update_sql) == 0 { return false }
    if !sql_balanced(plan.select_sql) || !sql_balanced(plan.count_sql)
        || !sql_balanced(plan.update_sql) { return false }
    if !str.contains(plan.select_sql, "$$1") || !str.contains(plan.select_sql, "$$2") { return false }
    if !str.contains(plan.count_sql, "$$1") || str.contains(plan.count_sql, "$$2") { return false }
    if !str.contains(plan.update_sql, "$$1") || !str.contains(plan.update_sql, "$$2")
        || !str.contains(plan.update_sql, "$$3") { return false }
    true
}

/// Strict `[a-zA-Z0-9_-]` tenant claim, bounded to 64 bytes.
fn valid_tenant(tenant: str) -> bool {
    let n = str.len(tenant)
    if n <= 0 || n > MAX_TENANT_LEN { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(tenant, i)
        let digit = c >= 48 && c <= 57
        let upper = c >= 65 && c <= 90
        let lower = c >= 97 && c <= 122
        if !digit && !upper && !lower && c != 45 && c != 95 { return false }
        i += 1
    }
    true
}

/// Executes the plan's SELECT with `1=tenant`, `2=limit`, collecting `id` rows.
/// Missing `id` column yields empty `ids` without trapping.
// @tenant_required
// @bounded(limit=200)
// @fail_closed
pub fn exec_select(mut conn: postgres.PgConn, take plan: pg_life_store.LifeQueryPlan,
    tenant: str, limit: i64) -> PgLifeResult with net.Tcp {
    if !plan_valid(plan) { return fail(ERR_INVALID_PLAN, "plan_check", "") }
    if !valid_tenant(tenant) { return fail(ERR_INVALID_TENANT, "tenant_check", "") }
    if limit < MIN_LIMIT || limit > MAX_LIMIT { return fail(ERR_INVALID_LIMIT, "limit_check", "") }

    var stmt = conn.prepare(plan.select_sql)
    if !stmt.is_valid() { return fail(ERR_EXEC_ERROR, "prepare_select", plan.select_sql) }
    let _ = stmt.bind_str(1, tenant).bind_i64(2, limit)
    if !stmt.ok() { return fail(ERR_EXEC_ERROR, "bind_select", plan.select_sql) }
    let rows = stmt.query()
    if !stmt.ok() { return fail(ERR_EXEC_ERROR, "query_select", plan.select_sql) }

    let count = rows.len()
    var ids = StrVec.new()
    let col = rows.col_index("id")
    if col >= 0 {
        var i: i64 = 0
        while i < count {
            if !rows.is_null(i, col) {
                ids.push(str.from_i64(rows.get_i64(i, "id")))
            }
            i += 1
        }
    }
    PgLifeResult {
        ok: true, count: count, affected: 0, ids: ids,
        sql: plan.select_sql, code: "", findings: StrVec.new(),
    }
}

/// Executes the plan's COUNT with `1=tenant`; `affected` mirrors `count`.
pub fn exec_count(mut conn: postgres.PgConn, take plan: pg_life_store.LifeQueryPlan,
    tenant: str) -> PgLifeResult with net.Tcp {
    if !plan_valid(plan) { return fail(ERR_INVALID_PLAN, "plan_check", "") }
    if !valid_tenant(tenant) { return fail(ERR_INVALID_TENANT, "tenant_check", "") }

    var stmt = conn.prepare(plan.count_sql)
    if !stmt.is_valid() { return fail(ERR_EXEC_ERROR, "prepare_count", plan.count_sql) }
    let _ = stmt.bind_str(1, tenant)
    if !stmt.ok() { return fail(ERR_EXEC_ERROR, "bind_count", plan.count_sql) }
    let count = stmt.query_i64()
    if !stmt.ok() { return fail(ERR_EXEC_ERROR, "query_count", plan.count_sql) }

    PgLifeResult {
        ok: true, count: count, affected: count, ids: StrVec.new(),
        sql: plan.count_sql, code: "", findings: StrVec.new(),
    }
}

/// Executes the plan's UPDATE with `1=tenant`, `2=value`, `3=id`.
pub fn exec_update(mut conn: postgres.PgConn, take plan: pg_life_store.LifeQueryPlan,
    tenant: str, take value: str, id: i64) -> PgLifeResult with net.Tcp {
    if !plan_valid(plan) { return fail(ERR_INVALID_PLAN, "plan_check", "") }
    if !valid_tenant(tenant) { return fail(ERR_INVALID_TENANT, "tenant_check", "") }
    let vn = str.len(value)
    if vn <= 0 || vn > MAX_VALUE_LEN { return fail(ERR_INVALID_VALUE, "value_check", "") }
    if id < 0 { return fail(ERR_INVALID_ID, "id_check", "") }

    var stmt = conn.prepare(plan.update_sql)
    if !stmt.is_valid() { return fail(ERR_EXEC_ERROR, "prepare_update", plan.update_sql) }
    let _ = stmt.bind_str(1, tenant).bind_str(2, value).bind_i64(3, id)
    if !stmt.ok() { return fail(ERR_EXEC_ERROR, "bind_update", plan.update_sql) }
    let affected = stmt.exec()
    if affected < 0 || !stmt.ok() { return fail(ERR_EXEC_ERROR, "exec_update", plan.update_sql) }

    PgLifeResult {
        ok: true, count: affected, affected: affected, ids: StrVec.new(),
        sql: plan.update_sql, code: "", findings: StrVec.new(),
    }
}

/// Redacted JSON summary: counts only, never tenant, ids or bound values.
pub fn report_json(take res: PgLifeResult) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", res.ok)
    jb.kv_i64("count", res.count)
    jb.kv_i64("affected", res.affected)
    jb.kv_i64("ids", res.ids.len())
    jb.kv_i64("ids_len", res.ids.len())
    jb.kv_str("code", res.code)
    jb.kv_i64("findings", res.findings.len())
    jb.kv_i64("findings_count", res.findings.len())
    jb.end_obj()
    let out = jb.finish()
    if json_valid(out) { out } else { "{}" }
}
