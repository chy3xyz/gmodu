//! Third-dialect MySQL plan layer with an explicit fail-closed driver gate
//! (P3.1-4).
//!
//! Pure value layer: compiles a tenant-scoped MySQL statement plus its
//! companion `count(*)` statement, with `?` positional placeholders. Tenant is
//! NEVER interpolated into SQL; for SELECT/COUNT it is always bind #1.
//! Identifiers pass `data.repository.valid_ident` plus the SQL keyword
//! blacklist and are emitted backtick-quoted. `where_sql` and `order_by` follow
//! the strict `data.query_ir` fragment grammar (no `;`, quotes, comments, `?`,
//! backslashes or control bytes); `$N` tokens are lowered to `?`.
//!
//! IMPORTANT bind-order divergence: `build_update` emits canonical MySQL SQL
//! `UPDATE <table> SET <update_col> = ? WHERE id = ? AND <tenant_col> = ?`,
//! so its positional order is #1 value / #2 id / #3 tenant — unlike the
//! PG/SQLite unified executor order (#1 tenant / #2 value / #3 id) in
//! `data.query_ir`. No MySQL executor exists: `driver_status()` always reports
//! the driver unavailable under `--strict-ffi`. Never claim a live connection.
//!
//! Fail closed: invalid tenant, identifier, fragment or limit returns
//! `ok=false`, empty SQL and registered `core.error_codes` codes. All SQL text
//! is assembled with `StringBuilder.push_str` statements (never keyword-literal
//! `+` concatenation). No `static mut`, no I/O, bounded loops.

use std.str
use std.json.{JsonBuilder, validate as json_valid}
use core.error_codes
use data.repository.{valid_ident}
use data.check_sql

pub const DIALECT_MYSQL: str = "mysql"
pub const ERR_MYSQL_PLAN: str = "mysql_invalid_plan"
pub const ERR_MYSQL_DRIVER_UNAVAILABLE: str = "mysql_driver_unavailable"
pub const MAX_LIMIT: i64 = 200

const MAX_OFFSET: i64 = 1000000000
const MAX_TENANT_LEN: i64 = 64
const MAX_PLACEHOLDER: i64 = 512
const MAX_COLUMNS: i64 = 64
const MAX_FRAGMENT_LEN: i64 = 1024
const MAX_SQL_BYTES: i64 = 8192

/// One compiled, tenant-scoped MySQL plan. `count_sql` carries the companion
/// `count(*)` statement for `build_select`; `build_count` mirrors its statement
/// in both `sql` and `count_sql`; `build_update` leaves `count_sql` empty.
pub struct MysqlPlan {
    pub ok: bool,
    pub sql: str,
    pub count_sql: str,
    pub bind_count: i64,
    pub code: str,
}

/// Honest capability status: MySQL planning is offline only; no driver exists.
pub struct MysqlDriverStatus {
    pub available: bool,
    pub code: str,
    pub reason: str,
}

fn fail_plan(code: str) -> MysqlPlan {
    if !error_codes.valid_code(code) {
        return MysqlPlan {
            ok: false, sql: "", count_sql: "", bind_count: 0,
            code: str.concat(ERR_MYSQL_PLAN, ""),
        }
    }
    MysqlPlan {
        ok: false,
        sql: "",
        count_sql: "",
        bind_count: 0,
        code: str.concat(code, ""),
    }
}

/// Full SQL keyword blacklist (case-insensitive via caller upper-casing),
/// same intent as `data.dialect.render_ident`. Bounded, static list.
fn is_sql_keyword(word: str) -> bool {
    var words = StrVec.new()
    words.push("SELECT")
    words.push("INSERT")
    words.push("UPDATE")
    words.push("DELETE")
    words.push("DROP")
    words.push("ALTER")
    words.push("CREATE")
    words.push("TRUNCATE")
    words.push("UNION")
    words.push("OR")
    words.push("AND")
    words.push("NOT")
    words.push("NULL")
    words.push("IS")
    words.push("IN")
    words.push("LIKE")
    words.push("ILIKE")
    words.push("BETWEEN")
    words.push("CASE")
    words.push("WHEN")
    words.push("THEN")
    words.push("ELSE")
    words.push("END")
    words.push("FROM")
    words.push("JOIN")
    words.push("ON")
    words.push("AS")
    words.push("BY")
    words.push("GROUP")
    words.push("HAVING")
    words.push("LIMIT")
    words.push("OFFSET")
    words.push("ORDER")
    words.push("RETURNING")
    words.push("GRANT")
    words.push("REVOKE")
    words.push("EXEC")
    words.push("EXECUTE")
    words.push("COPY")
    words.push("WITH")
    words.push("DO")
    words.push("BEGIN")
    words.push("COMMIT")
    words.push("ROLLBACK")
    words.push("LOCK")
    words.push("SET")
    words.push("VALUES")
    words.push("TABLE")
    words.push("INDEX")
    words.push("SCHEMA")
    words.push("DATABASE")
    words.push("TRIGGER")
    words.push("FUNCTION")
    words.push("VIEW")
    words.push("ROLE")
    words.push("USER")
    words.push("PASSWORD")
    words.push("CAST")
    words.push("COALESCE")
    words.push("TRUE")
    words.push("FALSE")
    words.push("ABORT")
    words.push("ACTION")
    words.push("ADD")
    words.push("ALL")
    words.push("ANALYZE")
    words.push("ANY")
    words.push("ARRAY")
    words.push("ASC")
    words.push("ATTACH")
    words.push("AUTOINCREMENT")
    words.push("BEFORE")
    words.push("CASCADE")
    words.push("CHECK")
    words.push("COLLATE")
    words.push("COLUMN")
    words.push("CONFLICT")
    words.push("CONSTRAINT")
    words.push("CROSS")
    words.push("CURRENT_DATE")
    words.push("CURRENT_TIME")
    words.push("CURRENT_TIMESTAMP")
    words.push("DEFAULT")
    words.push("DEFERRABLE")
    words.push("DESC")
    words.push("DETACH")
    words.push("DISTINCT")
    words.push("ESCAPE")
    words.push("EXCEPT")
    words.push("EXISTS")
    words.push("EXPLAIN")
    words.push("FAIL")
    words.push("FILTER")
    words.push("FIRST")
    words.push("FOLLOWING")
    words.push("FOR")
    words.push("FOREIGN")
    words.push("FULL")
    words.push("GENERATED")
    words.push("GLOB")
    words.push("IF")
    words.push("IGNORE")
    words.push("IMMEDIATE")
    words.push("INITIALLY")
    words.push("INNER")
    words.push("INSTEAD")
    words.push("INTERSECT")
    words.push("INTO")
    words.push("ISNULL")
    words.push("KEY")
    words.push("LAST")
    words.push("LEFT")
    words.push("MATERIALIZED")
    words.push("NATURAL")
    words.push("NO")
    words.push("NOTHING")
    words.push("NOTNULL")
    words.push("NULLS")
    words.push("OF")
    words.push("OUTER")
    words.push("OVER")
    words.push("PARTITION")
    words.push("PLAN")
    words.push("PRAGMA")
    words.push("PRECEDING")
    words.push("PRIMARY")
    words.push("QUERY")
    words.push("RAISE")
    words.push("RANGE")
    words.push("RECURSIVE")
    words.push("REFERENCES")
    words.push("REGEXP")
    words.push("REINDEX")
    words.push("RELEASE")
    words.push("RENAME")
    words.push("REPLACE")
    words.push("RESTRICT")
    words.push("RIGHT")
    words.push("ROW")
    words.push("ROWS")
    words.push("SAVEPOINT")
    words.push("TEMP")
    words.push("TEMPORARY")
    words.push("TIES")
    words.push("TO")
    words.push("TRANSACTION")
    words.push("UNBOUNDED")
    words.push("UNIQUE")
    words.push("USING")
    words.push("VACUUM")
    words.push("VIRTUAL")
    words.push("WHERE")
    words.push("WINDOW")
    words.push("WITHOUT")

    var i: i64 = 0
    while i < words.len() {
        if str.eq(word, words.get(i)) { return true }
        i += 1
    }
    false
}

/// Returns `"?"` for any 1-based bind index, `""` otherwise (MySQL has only
/// unnumbered positional placeholders).
pub fn placeholder_at(index: i64) -> str {
    if index < 1 { return "" }
    "?"
}

/// Validates `ident` via `data.repository.valid_ident` and the SQL keyword
/// blacklist, then returns it backtick-quoted (`` `ident` ``), or `""` on
/// failure. Backticks and semicolons are explicitly rejected as well;
/// `valid_ident` already excludes them.
pub fn render_ident(ident: str) -> str {
    if str.contains(ident, "`") || str.contains(ident, ";") { return "" }
    if !valid_ident(ident) { return "" }
    if is_sql_keyword(str.to_upper(ident)) { return "" }
    var sb = StringBuilder.new()
    sb.push_str("`")
    sb.push_str(ident)
    sb.push_str("`")
    sb.finish()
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
fn parse_where(raw: str, mut out: StrVec) -> bool {
    if str.len(raw) == 0 { return true }
    if str.len(raw) > MAX_FRAGMENT_LEN { return false }
    if !tokenize(raw, mut out) { return false }
    let count = out.len()
    if count == 0 { return true }
    if (count + 1) % 4 != 0 { return false }

    var seen = Vec[i64].new()
    var i: i64 = 0
    while i < count {
        if str.len(render_ident(out.get(i))) == 0 || !valid_op(out.get(i + 1)) {
            return false
        }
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

/// Renders validated where tokens with every `$N` lowered to `?`.
/// Returns `(filter_without_AND, extra_binds)`.
fn render_where(toks: StrVec) -> (str, i64) {
    var sb = StringBuilder.new()
    var i: i64 = 0
    while i < toks.len() {
        if i > 0 { sb.push_str(" AND ") }
        sb.push_str(render_ident(toks.get(i)))
        sb.push_str(" ")
        sb.push_str(toks.get(i + 1))
        sb.push_str(" ")
        sb.push_str(placeholder_at(1))
        i += 4
    }
    let n = toks.len()
    if n == 0 { return ("", 0) }
    (sb.finish(), (n + 1) / 4)
}

/// Accepts empty, `col`, `col ASC` or `col DESC` (single column only).
fn parse_order_by(raw: str, mut out: StrVec) -> bool {
    let trimmed = str.trim(raw)
    if str.len(trimmed) == 0 { return true }
    if str.len(trimmed) > MAX_FRAGMENT_LEN { return false }
    if !tokenize(trimmed, mut out) { return false }
    let count = out.len()
    if count < 1 || count > 2 { return false }
    if str.len(render_ident(out.get(0))) == 0 { return false }
    if count == 2 {
        let dir = str.to_upper(out.get(1))
        if !str.eq(dir, "ASC") && !str.eq(dir, "DESC") { return false }
    }
    true
}

fn render_order_by(toks: StrVec) -> str {
    if toks.len() == 0 { return "" }
    let col = render_ident(toks.get(0))
    if toks.len() == 1 { return col }
    var sb = StringBuilder.new()
    sb.push_str(col)
    sb.push_str(" ")
    sb.push_str(str.to_upper(toks.get(1)))
    sb.finish()
}

/// Head tenant predicate: `` `<tenant_col>` = ? ``; tenant value never appears.
fn tenant_predicate(tcol: str) -> str {
    var sb = StringBuilder.new()
    sb.push_str(" WHERE ")
    sb.push_str(tcol)
    sb.push_str(" = ")
    sb.push_str(placeholder_at(1))
    sb.finish()
}

fn where_clause(tcol: str, filter: str) -> str {
    let pred = tenant_predicate(tcol)
    if str.len(filter) == 0 { return pred }
    var sb = StringBuilder.new()
    sb.push_str(pred)
    sb.push_str(" AND ")
    sb.push_str(filter)
    sb.finish()
}

fn count_qmarks(sql: str) -> i64 {
    let n = str.len(sql)
    var c: i64 = 0
    var i: i64 = 0
    while i < n {
        if str.byte_at(sql, i) == 63 { c += 1 }
        i += 1
    }
    c
}

fn sql_ok(sql: str, bind_count: i64) -> bool {
    if str.len(sql) == 0 || str.len(sql) > MAX_SQL_BYTES { return false }
    if !str.eq(check_sql.check_placeholder_balance(sql), "") { return false }
    count_qmarks(sql) == bind_count
}

fn finish_plan(sql: str, count_sql: str, bind_count: i64) -> MysqlPlan {
    let has_companion = str.len(count_sql) > 0
    if !sql_ok(sql, bind_count) {
        return fail_plan(ERR_MYSQL_PLAN)
    }
    if has_companion && !sql_ok(count_sql, bind_count) {
        return fail_plan(ERR_MYSQL_PLAN)
    }
    MysqlPlan {
        ok: true,
        sql: str.concat(sql, ""),
        count_sql: str.concat(count_sql, ""),
        bind_count: bind_count,
        code: "",
    }
}

/// Builds a tenant-scoped MySQL SELECT plus its `count(*)` companion.
/// Callers bind #1=tenant, then `where_sql` args in `$N` order.
// @tenant_required
// @allowlist_ident
// @bounded(limit=200)
// @fail_closed
pub fn build_select(table: str, tenant_col: str, take columns: StrVec,
    where_sql: str, order_by: str, limit: i64, offset: i64, tenant: str) -> MysqlPlan {
    if !valid_tenant(tenant) {
        return fail_plan(ERR_MYSQL_PLAN)
    }
    if !valid_ident(table) || !valid_ident(tenant_col) {
        return fail_plan(ERR_MYSQL_PLAN)
    }
    let tbl = render_ident(table)
    let tcol = render_ident(tenant_col)
    if str.len(tbl) == 0 || str.len(tcol) == 0 {
        return fail_plan(ERR_MYSQL_PLAN)
    }
    if limit < 1 || limit > MAX_LIMIT || offset < 0 || offset > MAX_OFFSET {
        return fail_plan(ERR_MYSQL_PLAN)
    }
    let nc = columns.len()
    if nc > MAX_COLUMNS {
        return fail_plan(ERR_MYSQL_PLAN)
    }
    var cb = StringBuilder.new()
    var ci: i64 = 0
    while ci < nc {
        let c = render_ident(columns.get(ci))
        if str.len(c) == 0 {
            return fail_plan(ERR_MYSQL_PLAN)
        }
        if ci > 0 { cb.push_str(", ") }
        cb.push_str(c)
        ci += 1
    }
    let cols = if nc == 0 { "*" } else { cb.finish() }

    var wtoks = StrVec.new()
    if !parse_where(where_sql, mut wtoks) {
        return fail_plan(ERR_MYSQL_PLAN)
    }
    var otoks = StrVec.new()
    if !parse_order_by(order_by, mut otoks) {
        return fail_plan(ERR_MYSQL_PLAN)
    }

    let (filter, extra_binds) = render_where(wtoks)
    let wc = where_clause(tcol, filter)
    let bind_count = 1 + extra_binds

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
    let order = render_order_by(otoks)
    if str.len(order) > 0 {
        sb.push_str(" ORDER BY ")
        sb.push_str(order)
    }
    sb.push_str(" LIMIT ")
    sb.push_str(str.from_i64(limit))
    if offset > 0 {
        sb.push_str(" OFFSET ")
        sb.push_str(str.from_i64(offset))
    }
    let sql = sb.finish()
    finish_plan(sql, count_sql, bind_count)
}

/// Builds a tenant-scoped MySQL `count(*)` statement stored in both `sql` and
/// `count_sql`. Callers bind #1=tenant, then `where_sql` args in `$N` order.
// @tenant_required
// @allowlist_ident
// @bounded(limit=200)
// @fail_closed
pub fn build_count(table: str, tenant_col: str, where_sql: str,
    tenant: str) -> MysqlPlan {
    if !valid_tenant(tenant) {
        return fail_plan(ERR_MYSQL_PLAN)
    }
    if !valid_ident(table) || !valid_ident(tenant_col)
        || str.len(where_sql) > MAX_FRAGMENT_LEN {
        return fail_plan(ERR_MYSQL_PLAN)
    }
    let tbl = render_ident(table)
    let tcol = render_ident(tenant_col)
    if str.len(tbl) == 0 || str.len(tcol) == 0 {
        return fail_plan(ERR_MYSQL_PLAN)
    }
    var wtoks = StrVec.new()
    if !parse_where(where_sql, mut wtoks) {
        return fail_plan(ERR_MYSQL_PLAN)
    }
    let (filter, extra_binds) = render_where(wtoks)
    let wc = where_clause(tcol, filter)
    let bind_count = 1 + extra_binds

    var sb = StringBuilder.new()
    sb.push_str("SELECT count(*) FROM ")
    sb.push_str(tbl)
    sb.push_str(wc)
    let sql = sb.finish()
    finish_plan(sql, sql, bind_count)
}

/// Builds canonical MySQL
/// `UPDATE <table> SET <update_col> = ? WHERE id = ? AND <tenant_col> = ?`
/// with `bind_count = 3` and the tenant predicate always present.
///
/// BIND ORDER DIVERGENCE: MySQL positional order is #1 value / #2 id /
/// #3 tenant, differing from the PG/SQLite unified executor order
/// (#1 tenant / #2 value / #3 id) in `data.query_ir`. No MySQL executor exists
/// in this repository; plans are offline artifacts only.
// @tenant_required
// @allowlist_ident
// @bounded(limit=200)
// @fail_closed
pub fn build_update(table: str, tenant_col: str, update_col: str,
    tenant: str) -> MysqlPlan {
    if !valid_tenant(tenant) || str.len(tenant) > MAX_TENANT_LEN {
        return fail_plan(ERR_MYSQL_PLAN)
    }
    if !valid_ident(table) || !valid_ident(tenant_col) || !valid_ident(update_col) {
        return fail_plan(ERR_MYSQL_PLAN)
    }
    let tbl = render_ident(table)
    let tcol = render_ident(tenant_col)
    let ucol = render_ident(update_col)
    if str.len(tbl) == 0 || str.len(tcol) == 0 || str.len(ucol) == 0 {
        return fail_plan(ERR_MYSQL_PLAN)
    }

    var sb = StringBuilder.new()
    sb.push_str("UPDATE ")
    sb.push_str(tbl)
    sb.push_str(" SET ")
    sb.push_str(ucol)
    sb.push_str(" = ")
    sb.push_str(placeholder_at(1))
    sb.push_str(" WHERE id = ")
    sb.push_str(placeholder_at(2))
    sb.push_str(" AND ")
    sb.push_str(tcol)
    sb.push_str(" = ")
    sb.push_str(placeholder_at(3))
    let sql = sb.finish()
    finish_plan(sql, "", 3)
}

/// Honest driver gate: no `std.mysql` client exists and `--strict-ffi` forbids
/// loading a C driver. Never claim a working MySQL connection.
pub fn driver_status() -> MysqlDriverStatus {
    MysqlDriverStatus {
        available: false,
        code: str.concat(ERR_MYSQL_DRIVER_UNAVAILABLE, ""),
        reason: str.concat("no std.mysql client; --strict-ffi forbids a C driver", ""),
    }
}

/// Redacted JSON envelope: `ok`, `bind_count`, `code` only — never SQL text,
/// tenant values or identifiers.
// @redact
pub fn report_json(take plan: MysqlPlan) -> str {
    // redact: curated keys only — never SQL text, tenant values or identifiers.
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", plan.ok)
    jb.kv_i64("bind_count", plan.bind_count)
    jb.kv_str("code", plan.code)
    jb.end_obj()
    let out = jb.finish()
    if json_valid(out) { out } else { "{}" }
}
