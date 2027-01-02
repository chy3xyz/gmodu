//! sqlx-style query, pagination and tenant-predicate rendering over `std.postgres`.
//!
//! Design goals (MVP_HEALING §5.1):
//! - Every identifier is validated with `data.repository.valid_ident` and the
//!   SQL keyword blacklist; `where_sql` and `order_by` are parsed with a strict
//!   grammar instead of being concatenated raw.
//! - Every generated statement passes `data.check_sql.check_placeholder_balance`.
//! - The tenant predicate is always head-bound at `$1` (1-based binds); any
//!   `where_sql` `$N` placeholder is renumbered to `$(N + 1)` so head args never
//!   collide with caller args. Tenant values are bound by the caller, never
//!   interpolated here: there is no default-tenant fallback.
//! - Missing/blank tenant or invalid `tenant_col` fails closed with an empty
//!   `postgres.PgRows` (equivalent to `conn.query("SELECT 1 WHERE FALSE")`).
//! - Pure value layer: no `static mut`, no network I/O, no global slots.

use std.postgres
use std.collections.{StrMap}
use std.str
use std.json.{JsonBuilder}
use data.repository.{valid_ident}
use data.check_sql

pub const ERR_INVALID_QUERY: str = "invalid_query"
pub const ERR_TENANT_MISSING: str = "tenant_missing"
pub const ERR_ROW_LIMIT: str = "row_limit_exceeded"

const MAX_LIMIT: i64 = 200
const MAX_OFFSET: i64 = 1000000000
const MAX_PLACEHOLDER: i64 = 512
const MAX_TENANT_LEN: i64 = 64
const MAX_COLUMNS: i64 = 64

/// Query specification. `columns` empty means `*`, `where_sql` may be empty;
/// both must otherwise satisfy the strict safe grammar below.
pub struct QuerySpec {
    pub table: str,
    pub columns: StrVec,
    pub where_sql: str,
    pub order_by: str,
    pub limit: i64,
    pub offset: i64,
}

/// Page-ready SQL plus an equivalent empty result set on fail-closed paths.
/// Callers bind (1) = verified tenant claim, (2..1+M) = `where_sql` args in
/// order; `LIMIT`/`OFFSET` are validated integers and rendered as literals.
pub struct PageResult {
    pub rows: postgres.PgRows,
    pub count_query: str,
    pub sql: str,
}

fn is_digit(c: i64) -> bool {
    c >= 48 && c <= 57
}

fn sql_ok(sql: str) -> bool {
    str.eq(check_sql.check_placeholder_balance(sql), "")
}

/// Zero-row result set equivalent to `conn.query("SELECT 1 WHERE FALSE")`.
fn empty_rows() -> postgres.PgRows {
    postgres.PgRows {
        nrows: 0,
        ncols: 0,
        affected: 0,
        col_names: StrVec.new(),
        col_oids: Vec.new(),
        col_name_map: StrMap.new(),
        vals: Vec.new(),
        tags: Bytes.new(),
        slab: Bytes.new(),
    }
}

fn fail_page() -> PageResult {
    PageResult { rows: empty_rows(), count_query: "", sql: "" }
}

/// SQL keywords that must never appear as an identifier or filter token.
fn sql_keyword(w: str) -> bool {
    let up = str.to_upper(w)
    str.eq(up, "SELECT") || str.eq(up, "INSERT") || str.eq(up, "UPDATE")
        || str.eq(up, "DELETE") || str.eq(up, "DROP") || str.eq(up, "ALTER")
        || str.eq(up, "CREATE") || str.eq(up, "TRUNCATE") || str.eq(up, "UNION")
        || str.eq(up, "OR") || str.eq(up, "AND") || str.eq(up, "NOT")
        || str.eq(up, "NULL") || str.eq(up, "IS") || str.eq(up, "IN")
        || str.eq(up, "LIKE") || str.eq(up, "ILIKE") || str.eq(up, "BETWEEN")
        || str.eq(up, "CASE") || str.eq(up, "WHEN") || str.eq(up, "THEN")
        || str.eq(up, "ELSE") || str.eq(up, "END") || str.eq(up, "FROM")
        || str.eq(up, "JOIN") || str.eq(up, "INNER") || str.eq(up, "LEFT")
        || str.eq(up, "RIGHT") || str.eq(up, "FULL") || str.eq(up, "OUTER")
        || str.eq(up, "ON") || str.eq(up, "AS") || str.eq(up, "BY")
        || str.eq(up, "GROUP") || str.eq(up, "HAVING") || str.eq(up, "LIMIT")
        || str.eq(up, "OFFSET") || str.eq(up, "ORDER") || str.eq(up, "RETURNING")
        || str.eq(up, "GRANT") || str.eq(up, "REVOKE") || str.eq(up, "EXEC")
        || str.eq(up, "EXECUTE") || str.eq(up, "COPY") || str.eq(up, "WITH")
        || str.eq(up, "DO") || str.eq(up, "BEGIN") || str.eq(up, "COMMIT")
        || str.eq(up, "ROLLBACK") || str.eq(up, "LOCK") || str.eq(up, "SET")
        || str.eq(up, "VALUES") || str.eq(up, "TABLE") || str.eq(up, "INDEX")
        || str.eq(up, "SCHEMA") || str.eq(up, "DATABASE") || str.eq(up, "TRIGGER")
        || str.eq(up, "FUNCTION") || str.eq(up, "PROCEDURE") || str.eq(up, "VIEW")
        || str.eq(up, "ROLE") || str.eq(up, "USER") || str.eq(up, "PASSWORD")
        || str.eq(up, "CAST") || str.eq(up, "COALESCE")
        || str.eq(up, "TRUE") || str.eq(up, "FALSE")
}

fn safe_ident(s: str) -> bool {
    valid_ident(s) && !sql_keyword(s)
}

/// Only these bytes may appear inside `where_sql` / `order_by`; this rejects
/// semicolons, quotes, comments (`--`, `/*`), `?`, backslashes and newlines.
fn fragment_byte_ok(c: i64) -> bool {
    (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || is_digit(c) || c == 95
        || c == 36 || c == 61 || c == 60 || c == 62 || c == 33
}

fn is_space(c: i64) -> bool {
    c == 32 || c == 9 || c == 10 || c == 13
}

/// Splits a fragment on whitespace; returns false on any forbidden byte.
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

/// Accepts only `col <op> $N` clauses joined by `AND`, with placeholders
/// forming a contiguous `1..M` sequence and no duplicate indices.
fn valid_where(raw: str) -> bool {
    if str.len(raw) == 0 { return true }
    var toks = StrVec.new()
    if !tokenize(raw, mut toks) { return false }
    let count = toks.len()
    if count == 0 { return true }
    if (count + 1) % 4 != 0 { return false }

    var seen = Vec[i64].new()
    var i: i64 = 0
    while i < count {
        let col = toks.get(i)
        let op = toks.get(i + 1)
        let ph = toks.get(i + 2)
        if !safe_ident(col) || !valid_op(op) { return false }
        let idx = placeholder_index(ph)
        if idx <= 0 || contains_i64(seen, idx) { return false }
        seen.push(idx)
        if i + 3 < count && !str.eq(toks.get(i + 3), "AND") { return false }
        i += 4
    }
    var want: i64 = 1
    while want <= seen.len() {
        if !contains_i64(seen, want) { return false }
        want += 1
    }
    true
}

/// Renders validated `where_sql`, shifting each `$N` by `shift` (1-based).
fn render_where(raw: str, shift: i64) -> str {
    var toks = StrVec.new()
    if !tokenize(raw, mut toks) { return "" }
    let count = toks.len()
    if count == 0 { return "" }
    var sb = StringBuilder.new()
    var i: i64 = 0
    while i < count {
        if i > 0 { sb.push_str(" AND ") }
        sb.push_str(toks.get(i))
        sb.push_str(" ")
        sb.push_str(toks.get(i + 1))
        sb.push_str(" $$")
        sb.push_i64(placeholder_index(toks.get(i + 2)) + shift)
        i += 4
    }
    sb.finish()
}

/// Accepts empty, `col`, `col ASC` or `col DESC` (single column only).
fn valid_order_by(raw: str) -> bool {
    let trimmed = str.trim(raw)
    if str.len(trimmed) == 0 { return true }
    var toks = StrVec.new()
    if !tokenize(trimmed, mut toks) { return false }
    let count = toks.len()
    if count < 1 || count > 2 { return false }
    if !safe_ident(toks.get(0)) { return false }
    if count == 2 {
        let dir = str.to_upper(toks.get(1))
        if !str.eq(dir, "ASC") && !str.eq(dir, "DESC") { return false }
    }
    true
}

fn render_order_by(raw: str) -> str {
    let trimmed = str.trim(raw)
    var toks = StrVec.new()
    if !tokenize(trimmed, mut toks) { return "" }
    if toks.len() == 2 {
        toks.set(1, str.to_upper(toks.get(1)))
    }
    toks.join(" ")
}

/// Renders a bare, whitelisted tenant predicate `tenant_col = $next_index`.
/// Returns "" when `tenant_col` is not a safe identifier or `next_index` is
/// outside `1..=MAX_PLACEHOLDER` (fail closed).
pub fn render_tenant_predicate(tenant_col: str, next_index: i64) -> str {
    if !safe_ident(tenant_col) || next_index < 1 || next_index > MAX_PLACEHOLDER { return "" }
    var sb = StringBuilder.new()
    sb.push_str(tenant_col)
    sb.push_str(" = $$")
    sb.push_i64(next_index)
    sb.finish()
}

/// Returns "" when the spec is valid, otherwise `ERR_INVALID_QUERY` or
/// `ERR_ROW_LIMIT`. Tenant presence is checked separately by `build_page`.
pub fn validate_query_spec(spec: QuerySpec) -> str {
    if !safe_ident(spec.table) { return ERR_INVALID_QUERY }
    let nc = spec.columns.len()
    if nc > MAX_COLUMNS { return ERR_INVALID_QUERY }
    var i: i64 = 0
    while i < nc {
        if !safe_ident(spec.columns.get(i)) { return ERR_INVALID_QUERY }
        i += 1
    }
    if !valid_where(spec.where_sql) { return ERR_INVALID_QUERY }
    if !valid_order_by(spec.order_by) { return ERR_INVALID_QUERY }
    if spec.limit < 1 || spec.limit > MAX_LIMIT { return ERR_ROW_LIMIT }
    if spec.offset < 0 || spec.offset > MAX_OFFSET { return ERR_ROW_LIMIT }
    ""
}

/// Renders `(count_query, page_sql)` for a validated spec. The tenant predicate
/// occupies `$1` and caller `where_sql` placeholders are shifted by +1.
fn render_pair(spec: QuerySpec, tenant_col: str) -> (str, str) {
    let pred = render_tenant_predicate(tenant_col, 1)
    if str.len(pred) == 0 { return ("", "") }
    let cols = if spec.columns.len() == 0 { "*" } else { spec.columns.join(", ") }
    let shifted = render_where(spec.where_sql, 1)

    var wc = StringBuilder.new()
    wc.push_str(" WHERE ")
    wc.push_str(pred)
    if str.len(shifted) > 0 {
        wc.push_str(" AND ")
        wc.push_str(shifted)
    }
    let where_clause = wc.finish()

    var cb = StringBuilder.new()
    cb.push_str("SELECT COUNT(*) FROM ")
    cb.push_str(spec.table)
    cb.push_str(where_clause)
    let count_query = cb.finish()
    if !sql_ok(count_query) { return ("", "") }

    var pb = StringBuilder.new()
    pb.push_str("SELECT ")
    pb.push_str(cols)
    pb.push_str(" FROM ")
    pb.push_str(spec.table)
    pb.push_str(where_clause)
    let order = render_order_by(spec.order_by)
    if str.len(order) > 0 {
        pb.push_str(" ORDER BY ")
        pb.push_str(order)
    }
    pb.push_str(" LIMIT ")
    pb.push_i64(spec.limit)
    pb.push_str(" OFFSET ")
    pb.push_i64(spec.offset)
    let page_sql = pb.finish()
    if !sql_ok(page_sql) { return ("", "") }
    (count_query, page_sql)
}

/// Builds a parameterized SELECT template with tenant placeholder at `$1`.
/// Returns "" on any validation failure (fail closed).
pub fn build_select(take spec: QuerySpec, tenant_col: str) -> str {
    if !str.eq(validate_query_spec(spec), "") { return "" }
    let (_, page_sql) = render_pair(spec, tenant_col)
    page_sql
}

/// Builds a page query and its `COUNT(*)` companion. Tenant is required and is
/// bound by the caller at `$1`; blank tenant, invalid `tenant_col` or invalid
/// spec returns an empty `PgRows` with empty SQL strings (never a default tenant).
// @tenant_required
// @bounded(limit=200)
pub fn build_page(take spec: QuerySpec, tenant_col: str, tenant: str) -> PageResult with net.Tcp {
    let tid = str.trim(tenant)
    if str.len(tid) == 0 || str.len(tenant) > MAX_TENANT_LEN { return fail_page() }
    if !safe_ident(tenant_col) { return fail_page() }
    if !str.eq(validate_query_spec(spec), "") { return fail_page() }
    let (count_query, page_sql) = render_pair(spec, tenant_col)
    if str.len(page_sql) == 0 || str.len(count_query) == 0 { return fail_page() }
    PageResult { rows: empty_rows(), count_query: count_query, sql: page_sql }
}

/// Stable JSON envelope for CLI / CI consumers. `code` is `ERR_TENANT_MISSING`
/// on the fail-closed empty result and `""` on a rendered page.
pub fn report_json(take res: PageResult) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    let ok = str.len(res.sql) > 0
    jb.kv_bool("ok", ok)
    jb.kv_i64("rows", res.rows.nrows)
    jb.kv_str("code", if ok { "" } else { ERR_TENANT_MISSING })
    jb.kv_str("count_query", res.count_query)
    jb.kv_str("sql", res.sql)
    jb.end_obj()
    jb.finish()
}
