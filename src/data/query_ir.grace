//! Dialect-neutral, tenant-bound QueryPlan IR (Unified Data P0-2).
//!
//! Pure value layer: turns a validated dialect/table/column/tenant claim into
//! parameterized SELECT / COUNT / UPDATE statements plus a `bind_count`.
//! `tenant` is NEVER interpolated into SQL; it is always bind #1 (PostgreSQL
//! runtime `$1`, written `$$1` in Grace literals; SQLite `?`). All other values
//! arrive through `where_sql` `$N` tokens, renumbered past the head tenant bind
//! for PostgreSQL or lowered to sequential `?` binds for SQLite.
//!
//! Fail closed: invalid tenant, dialect, identifier, fragment or limit returns
//! `ok=false`, empty SQL and an explicit error code. No `static mut`, no I/O.

use std.str
use std.json.{JsonBuilder, validate as json_valid}
use data.dialect
use data.check_sql
use data.repository.{valid_ident}

pub const ERR_INVALID_PLAN: str = "query_invalid_plan"
pub const ERR_TENANT_MISSING: str = "query_tenant_missing"
pub const ERR_LIMIT: str = "query_limit_exceeded"
pub const MAX_LIMIT: i64 = 200
pub const MAX_OFFSET: i64 = 1000000000

const MAX_TENANT_LEN: i64 = 64
const MAX_PLACEHOLDER: i64 = 512
const MAX_COLUMNS: i64 = 64
const MAX_FRAGMENT_LEN: i64 = 1024

/// One compiled, tenant-scoped query plan. `sql` carries the generated
/// statement; `count_sql` carries the companion `count(*)` statement for
/// `build_select`. `bind_count` counts all positional binds, starting with the
/// tenant claim at #1.
pub struct QueryPlan {
    pub ok: bool,
    pub dialect: str,
    pub table: str,
    pub tenant_col: str,
    pub sql: str,
    pub count_sql: str,
    pub bind_count: i64,
    pub code: str,
}

fn fail_plan(dialect_name: str, table: str, tenant_col: str, code: str) -> QueryPlan {
    QueryPlan {
        ok: false,
        dialect: str.concat(dialect_name, ""),
        table: str.concat(table, ""),
        tenant_col: str.concat(tenant_col, ""),
        sql: "",
        count_sql: "",
        bind_count: 0,
        code: str.concat(code, ""),
    }
}

/// Strict `[A-Za-z0-9_-]` tenant claim, 1..=64 bytes; rejects whitespace,
/// quotes, punctuation, SQL metacharacters and non-ASCII bytes.
pub fn valid_tenant(tenant: str) -> bool {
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

fn is_digit(c: i64) -> bool {
    c >= 48 && c <= 57
}

fn is_space(c: i64) -> bool {
    c == 32 || c == 9 || c == 10 || c == 13
}

/// Only these bytes may appear inside `where_sql` / `order_by`; this rejects
/// semicolons, quotes, comments (`--`, `/*`), `?`, backslashes and control bytes.
fn fragment_byte_ok(c: i64) -> bool {
    (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || is_digit(c)
        || c == 95 || c == 36 || c == 61 || c == 60 || c == 62 || c == 33
}

fn tokenize(raw: str, mut out: StrVec) -> bool {
    let n = str.len(raw)
    var cur = StringBuilder.new()
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(raw, i)
        if is_space(c) {
            if cur.len() > 0 {
                out.push(cur.finish())
                cur = StringBuilder.new()
            }
            i += 1
        } else {
            if !fragment_byte_ok(c) { return false }
            cur.push_byte(c)
            i += 1
        }
    }
    if cur.len() > 0 { out.push(cur.finish()) }
    true
}

fn ident_ok(d: dialect.Dialect, s: str) -> bool {
    str.len(dialect.render_ident(d, s)) > 0
}

fn valid_op(op: str) -> bool {
    str.eq(op, "=") || str.eq(op, "!=") || str.eq(op, "<>")
        || str.eq(op, "<") || str.eq(op, "<=") || str.eq(op, ">") || str.eq(op, ">=")
}

/// Parses `$N` (1..=MAX_PLACEHOLDER, no leading zero) into N, or -1.
fn placeholder_index(tok: str) -> i64 {
    let n = str.len(tok)
    if n < 2 || n > 5 || str.byte_at(tok, 0) != 36 { return -1 }
    if str.byte_at(tok, 1) == 48 { return -1 }
    var num: i64 = 0
    var i: i64 = 1
    while i < n {
        let c = str.byte_at(tok, i)
        if !is_digit(c) { return -1 }
        num = num * 10 + (c - 48)
        if num > MAX_PLACEHOLDER { return -1 }
        i += 1
    }
    num
}

fn contains_i64(values: Vec[i64], target: i64) -> bool {
    var i: i64 = 0
    while i < values.len() {
        if values[i] == target { return true }
        i += 1
    }
    false
}

/// Strict `col <op> $N` clauses joined by `AND`, with placeholders forming a
/// contiguous `1..M` sequence and no duplicate index.
fn parse_where(raw: str, d: dialect.Dialect, mut out: StrVec) -> bool {
    if str.len(raw) == 0 { return true }
    if str.len(raw) > MAX_FRAGMENT_LEN { return false }
    if !tokenize(raw, mut out) { return false }
    let count = out.len()
    if count == 0 { return true }
    if (count + 1) % 4 != 0 { return false }

    var seen = Vec[i64].new()
    var i: i64 = 0
    while i < count {
        if !ident_ok(d, out.get(i)) || !valid_op(out.get(i + 1)) { return false }
        let idx = placeholder_index(out.get(i + 2))
        if idx <= 0 || contains_i64(seen, idx) { return false }
        seen.push(idx)
        if i + 3 < count && !str.eq(out.get(i + 3), "AND") { return false }
        i += 4
    }
    var want: i64 = 1
    while want <= seen.len() {
        if !contains_i64(seen, want) { return false }
        want += 1
    }
    true
}

/// Renders validated where tokens: PostgreSQL shifts each `$N` to `$(N+1)`,
/// SQLite lowers every `$N` to `?`. Returns `(filter_without_AND, extra_binds)`.
fn render_where(d: dialect.Dialect, pg: bool, toks: StrVec) -> (str, i64) {
    var sb = StringBuilder.new()
    var i: i64 = 0
    while i < toks.len() {
        if i > 0 { sb.push_str(" AND ") }
        sb.push_str(dialect.render_ident(d, toks.get(i)))
        sb.push_str(" ")
        sb.push_str(toks.get(i + 1))
        sb.push_str(" ")
        let idx = placeholder_index(toks.get(i + 2))
        if pg {
            sb.push_str(dialect.placeholder_at(d, idx + 1))
        } else {
            sb.push_str(dialect.placeholder_at(d, 1))
        }
        i += 4
    }
    let n = toks.len()
    if n == 0 { return ("", 0) }
    (sb.finish(), (n + 1) / 4)
}

/// Accepts empty, `col`, `col ASC` or `col DESC` (single column only).
fn parse_order_by(raw: str, d: dialect.Dialect, mut out: StrVec) -> bool {
    let trimmed = str.trim(raw)
    if str.len(trimmed) == 0 { return true }
    if str.len(trimmed) > MAX_FRAGMENT_LEN { return false }
    if !tokenize(trimmed, mut out) { return false }
    let count = out.len()
    if count < 1 || count > 2 { return false }
    if !ident_ok(d, out.get(0)) { return false }
    if count == 2 {
        let dir = str.to_upper(out.get(1))
        if !str.eq(dir, "ASC") && !str.eq(dir, "DESC") { return false }
    }
    true
}

fn render_order_by(d: dialect.Dialect, toks: StrVec) -> str {
    if toks.len() == 0 { return "" }
    let col = dialect.render_ident(d, toks.get(0))
    if toks.len() == 1 { return col }
    var sb = StringBuilder.new()
    sb.push_str(col)
    sb.push_str(" ")
    sb.push_str(str.to_upper(toks.get(1)))
    sb.finish()
}

/// Head tenant predicate: `<tenant_col> = <bind1>`; tenant value never appears.
fn tenant_predicate(d: dialect.Dialect, tcol: str) -> str {
    var sb = StringBuilder.new()
    sb.push_str(" WHERE ")
    sb.push_str(tcol)
    sb.push_str(" = ")
    sb.push_str(dialect.placeholder_at(d, 1))
    sb.finish()
}

fn where_clause(d: dialect.Dialect, tcol: str, filter: str) -> str {
    let pred = tenant_predicate(d, tcol)
    if str.len(filter) == 0 { return pred }
    var sb = StringBuilder.new()
    sb.push_str(pred)
    sb.push_str(" AND ")
    sb.push_str(filter)
    sb.finish()
}

fn sql_ok(sql: str) -> bool {
    str.eq(check_sql.check_placeholder_balance(sql), "")
}

fn finish_plan(dialect_name: str, d: dialect.Dialect, tbl: str, tcol: str,
    sql: str, count_sql: str, bind_count: i64) -> QueryPlan {
    let pg = str.eq(d.name, dialect.DIALECT_POSTGRES)
    if pg && (!sql_ok(sql) || !sql_ok(count_sql)) {
        return fail_plan(dialect_name, tbl, tcol, ERR_INVALID_PLAN)
    }
    QueryPlan {
        ok: true,
        dialect: str.concat(d.name, ""),
        table: str.concat(tbl, ""),
        tenant_col: str.concat(tcol, ""),
        sql: str.concat(sql, ""),
        count_sql: str.concat(count_sql, ""),
        bind_count: bind_count,
        code: "",
    }
}

/// Builds a tenant-scoped SELECT plus its `count(*)` companion. Callers bind
/// #1=tenant, then `where_sql` args in `$N` order.
pub fn build_select(dialect_name: str, table: str, tenant_col: str,
    take columns: StrVec, where_sql: str, order_by: str,
    limit: i64, offset: i64, tenant: str) -> QueryPlan {
    if !valid_tenant(tenant) {
        return fail_plan(dialect_name, table, tenant_col, ERR_TENANT_MISSING)
    }
    let d = dialect.for_name(dialect_name)
    if str.len(d.name) == 0 {
        return fail_plan(dialect_name, table, tenant_col, ERR_INVALID_PLAN)
    }
    let tbl = dialect.render_ident(d, table)
    let tcol = dialect.render_ident(d, tenant_col)
    if str.len(tbl) == 0 || str.len(tcol) == 0 {
        return fail_plan(dialect_name, table, tenant_col, ERR_INVALID_PLAN)
    }
    if limit < 1 || limit > MAX_LIMIT || offset < 0 || offset > MAX_OFFSET {
        return fail_plan(dialect_name, table, tenant_col, ERR_LIMIT)
    }
    let lim = dialect.quote_int(limit)
    let off = dialect.quote_int(offset)
    if str.len(lim) == 0 || str.len(off) == 0 {
        return fail_plan(dialect_name, table, tenant_col, ERR_LIMIT)
    }
    let nc = columns.len()
    if nc > MAX_COLUMNS {
        return fail_plan(dialect_name, table, tenant_col, ERR_INVALID_PLAN)
    }
    var cb = StringBuilder.new()
    var ci: i64 = 0
    while ci < nc {
        let c = dialect.render_ident(d, columns.get(ci))
        if str.len(c) == 0 {
            return fail_plan(dialect_name, table, tenant_col, ERR_INVALID_PLAN)
        }
        if ci > 0 { cb.push_str(", ") }
        cb.push_str(c)
        ci += 1
    }
    let cols = if nc == 0 { "*" } else { cb.finish() }

    var wtoks = StrVec.new()
    if !parse_where(where_sql, d, mut wtoks) {
        return fail_plan(dialect_name, table, tenant_col, ERR_INVALID_PLAN)
    }
    var otoks = StrVec.new()
    if !parse_order_by(order_by, d, mut otoks) {
        return fail_plan(dialect_name, table, tenant_col, ERR_INVALID_PLAN)
    }

    let pg = str.eq(d.name, dialect.DIALECT_POSTGRES)
    let (filter, extra_binds) = render_where(d, pg, wtoks)
    let wc = where_clause(d, tcol, filter)

    var count_sb = StringBuilder.new()
    count_sb.push_str("SELECT count(*) FROM ")
    count_sb.push_str(tbl)
    count_sb.push_str(wc)
    let count_sql = count_sb.finish()

    var sb = StringBuilder.new()
    sb.push_str("SELECT ")
    sb.push_str(cols)
    sb.push_str(" FROM ")
    sb.push_str(tbl)
    sb.push_str(wc)
    let order = render_order_by(d, otoks)
    if str.len(order) > 0 {
        sb.push_str(" ORDER BY ")
        sb.push_str(order)
    }
    sb.push_str(" LIMIT ")
    sb.push_str(lim)
    if offset > 0 {
        sb.push_str(" OFFSET ")
        sb.push_str(off)
    }
    let sql = sb.finish()
    finish_plan(dialect_name, d, tbl, tcol, sql, count_sql, 1 + extra_binds)
}

/// Builds a tenant-scoped `count(*)` statement. The statement is stored in
/// `sql` and mirrored into `count_sql` so either field can be consumed.
pub fn build_count(dialect_name: str, table: str, tenant_col: str,
    where_sql: str, tenant: str) -> QueryPlan {
    if !valid_tenant(tenant) {
        return fail_plan(dialect_name, table, tenant_col, ERR_TENANT_MISSING)
    }
    let d = dialect.for_name(dialect_name)
    if str.len(d.name) == 0 {
        return fail_plan(dialect_name, table, tenant_col, ERR_INVALID_PLAN)
    }
    let tbl = dialect.render_ident(d, table)
    let tcol = dialect.render_ident(d, tenant_col)
    if str.len(tbl) == 0 || str.len(tcol) == 0 {
        return fail_plan(dialect_name, table, tenant_col, ERR_INVALID_PLAN)
    }
    var wtoks = StrVec.new()
    if !parse_where(where_sql, d, mut wtoks) {
        return fail_plan(dialect_name, table, tenant_col, ERR_INVALID_PLAN)
    }
    let pg = str.eq(d.name, dialect.DIALECT_POSTGRES)
    let (filter, extra_binds) = render_where(d, pg, wtoks)
    let wc = where_clause(d, tcol, filter)

    var sb = StringBuilder.new()
    sb.push_str("SELECT count(*) FROM ")
    sb.push_str(tbl)
    sb.push_str(wc)
    let sql = sb.finish()
    finish_plan(dialect_name, d, tbl, tcol, sql, sql, 1 + extra_binds)
}

/// Builds `UPDATE <table> SET <update_col> = <bind2> WHERE id = <bind3> AND
/// <tenant_col> = <bind1>`. Callers bind tenant, value, id in that order,
/// matching `data.pg_life_executor`.
pub fn build_update(dialect_name: str, table: str, tenant_col: str,
    update_col: str, tenant: str) -> QueryPlan {
    if !valid_tenant(tenant) {
        return fail_plan(dialect_name, table, tenant_col, ERR_TENANT_MISSING)
    }
    let d = dialect.for_name(dialect_name)
    if str.len(d.name) == 0 {
        return fail_plan(dialect_name, table, tenant_col, ERR_INVALID_PLAN)
    }
    let tbl = dialect.render_ident(d, table)
    let tcol = dialect.render_ident(d, tenant_col)
    let ucol = dialect.render_ident(d, update_col)
    if str.len(tbl) == 0 || str.len(tcol) == 0 || str.len(ucol) == 0 {
        return fail_plan(dialect_name, table, tenant_col, ERR_INVALID_PLAN)
    }

    var sb = StringBuilder.new()
    sb.push_str("UPDATE ")
    sb.push_str(tbl)
    sb.push_str(" SET ")
    sb.push_str(ucol)
    sb.push_str(" = ")
    sb.push_str(dialect.placeholder_at(d, 2))
    sb.push_str(" WHERE id = ")
    sb.push_str(dialect.placeholder_at(d, 3))
    sb.push_str(" AND ")
    sb.push_str(tcol)
    sb.push_str(" = ")
    sb.push_str(dialect.placeholder_at(d, 1))
    let sql = sb.finish()
    finish_plan(dialect_name, d, tbl, tcol, sql, "", 3)
}

/// Redacted JSON envelope: ok/dialect/table/tenant_col/bind_count/code only,
/// never the tenant value or any SQL text.
pub fn report_json(take plan: QueryPlan) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", plan.ok)
    jb.kv_str("dialect", plan.dialect)
    jb.kv_str("table", plan.table)
    jb.kv_str("tenant_col", plan.tenant_col)
    jb.kv_i64("bind_count", plan.bind_count)
    jb.kv_str("code", plan.code)
    jb.end_obj()
    let out = jb.finish()
    if json_valid(out) { out } else { "{}" }
}
