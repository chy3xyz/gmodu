//! Tenant-isolated SQL plan generator for the six life primitives
//! (MVP_HEALING §10.3, P2.6-3).
//!
//! Pure value layer: produces parameterized PostgreSQL statements whose
//! placeholders are bound by the caller as 1=tenant, 2=limit/update value,
//! 3=row id. The tenant value is never interpolated into SQL and there is no
//! default-tenant fallback; any validation failure returns `ok=false` with
//! empty SQL and an explicit `code`.
//!
//! Imports are restricted to `std.*` and `data.*`; no mutable global state,
//! no `with net.Tcp`, no database connection.

use std.str
use std.json.{JsonBuilder, validate as json_valid}
use data.check_sql
use data.repository.{valid_ident}

pub const TABLE_CONTRACT: str = "life_contract"
pub const TABLE_ENTITLEMENT: str = "life_entitlement"
pub const TABLE_BILLING: str = "life_billing_schedule"
pub const TABLE_JOURNEY: str = "life_journey_instance"
pub const TABLE_FULFILLMENT: str = "life_fulfillment_event"
pub const TABLE_SPLIT: str = "life_attribution_split"

pub const ERR_INVALID_TABLE: str = "invalid_table"
pub const ERR_INVALID_TENANT: str = "invalid_tenant"
pub const ERR_INVALID_COLUMN: str = "invalid_column"

const MAX_TENANT_LEN: i64 = 64

/// Parameterized SELECT / COUNT / UPDATE templates for one whitelisted table.
/// Callers bind: select `$1`=tenant, `$2`=limit; count `$1`=tenant;
/// update `$1`=tenant, `$2`=new value, `$3`=id.
pub struct LifeQueryPlan {
    pub ok: bool, pub table: str, pub tenant_col: str,
    pub select_sql: str, pub count_sql: str, pub update_sql: str, pub code: str,
}

/// Strict table whitelist: only the six life primitive tables are allowed.
pub fn valid_life_table(table: str) -> bool {
    str.eq(table, TABLE_CONTRACT)
        || str.eq(table, TABLE_ENTITLEMENT)
        || str.eq(table, TABLE_BILLING)
        || str.eq(table, TABLE_JOURNEY)
        || str.eq(table, TABLE_FULFILLMENT)
        || str.eq(table, TABLE_SPLIT)
}

fn fail_plan(t: str, tc: str, code: str) -> LifeQueryPlan {
    LifeQueryPlan {
        ok: false,
        table: str.concat(t, ""),
        tenant_col: str.concat(tc, ""),
        select_sql: "",
        count_sql: "",
        update_sql: "",
        code: str.concat(code, ""),
    }
}

/// Schema uses `tenant_id BIGINT NOT NULL` on every business table; `tenant`
/// is permitted as a legacy alias but both must pass the identifier whitelist.
fn valid_tenant_col(col: str) -> bool {
    valid_ident(col) && (str.eq(col, "tenant_id") || str.eq(col, "tenant"))
}

/// Non-empty safe ASCII claim string (digits, letters, `-`, `_`), bounded to 64
/// bytes. Rejects whitespace, quotes, SQL punctuation and non-ASCII bytes.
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

/// Global update-column whitelist (simplification allowed by §10.3): per-table
/// applicability (`stage` on life_journey_instance, `used_units` on
/// life_entitlement, `updated_at` where present) is enforced by the PG caller
/// against schema.sql, while the identifier itself is statically bounded here.
fn valid_update_col(col: str) -> bool {
    if !valid_ident(col) { return false }
    str.eq(col, "status") || str.eq(col, "updated_at")
        || str.eq(col, "stage") || str.eq(col, "used_units")
}

fn sql_balanced(sql: str) -> bool {
    str.eq(check_sql.check_placeholder_balance(sql), "")
}

/// Builds all three SQL templates or a fail-closed plan with empty SQL.
pub fn plan_for(table: str, tenant_col: str, tenant: str, update_col: str) -> LifeQueryPlan {
    if !valid_life_table(table) { return fail_plan(table, tenant_col, ERR_INVALID_TABLE) }
    if !valid_tenant_col(tenant_col) { return fail_plan(table, tenant_col, ERR_INVALID_COLUMN) }
    if !valid_tenant(tenant) { return fail_plan(table, tenant_col, ERR_INVALID_TENANT) }
    if !valid_update_col(update_col) { return fail_plan(table, tenant_col, ERR_INVALID_COLUMN) }

    var sb = StringBuilder.new()
    sb.push_str("SELECT * FROM ")
    sb.push_str(table)
    sb.push_str(" WHERE ")
    sb.push_str(tenant_col)
    sb.push_str(" = $$1 ORDER BY id DESC LIMIT $$2")
    let select_sql = sb.finish()

    var cb = StringBuilder.new()
    cb.push_str("SELECT count(*) FROM ")
    cb.push_str(table)
    cb.push_str(" WHERE ")
    cb.push_str(tenant_col)
    cb.push_str(" = $$1")
    let count_sql = cb.finish()

    var ub = StringBuilder.new()
    ub.push_str("UPDATE ")
    ub.push_str(table)
    ub.push_str(" SET ")
    ub.push_str(update_col)
    ub.push_str(" = $$2 WHERE id = $$3 AND ")
    ub.push_str(tenant_col)
    ub.push_str(" = $$1")
    let update_sql = ub.finish()

    if !sql_balanced(select_sql) { return fail_plan(table, tenant_col, check_sql.check_placeholder_balance(select_sql)) }
    if !sql_balanced(count_sql) { return fail_plan(table, tenant_col, check_sql.check_placeholder_balance(count_sql)) }
    if !sql_balanced(update_sql) { return fail_plan(table, tenant_col, check_sql.check_placeholder_balance(update_sql)) }

    LifeQueryPlan {
        ok: true,
        table: str.concat(table, ""),
        tenant_col: str.concat(tenant_col, ""),
        select_sql: select_sql,
        count_sql: count_sql,
        update_sql: update_sql,
        code: "",
    }
}

/// Summary envelope (ok/table/tenant_col/code) with no tenant value and no SQL.
pub fn report_json(take plan: LifeQueryPlan) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", plan.ok)
    jb.kv_str("table", plan.table)
    jb.kv_str("tenant_col", plan.tenant_col)
    jb.kv_str("code", plan.code)
    jb.end_obj()
    let out = jb.finish()
    if json_valid(out) { out } else { "{}" }
}
