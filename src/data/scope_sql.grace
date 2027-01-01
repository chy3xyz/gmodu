//! Tenant-scoped SQL rendering with collision-free placeholder renumbering.
//!
//! Port of zmodu's `zent.scope.renderScoped`: manually concatenating a query
//! with `head_args` and a tenant predicate containing `$1` binds the first
//! argument into the tenant condition. `render_scoped` validates that the
//! scope's PostgreSQL `$N` placeholders are contiguous from 1 and renumbers
//! every `$N` to `$(N + head_args)` before appending the clause.
//!
//! Identifiers used by `tenant_scope` are checked against an ASCII whitelist
//! and double-quoted; invalid identifiers yield an empty clause (fail closed).

use std.str

pub const ERR_PARAM_GAP: str = "sql_scope_param_gap"
pub const ERR_PARAM_ZERO: str = "sql_scope_param_zero"
pub const ERR_SCOPE_EMPTY: str = "sql_scope_empty"

const MAX_PLACEHOLDER: i64 = 100000
const MAX_HEAD_ARGS: i64 = 100000

/// Result of a scoped SQL render: `code` is non-empty on validation failure.
pub struct ScopedSql {
    pub sql: str,
    pub arg_count: i64,
    pub valid: bool,
    pub code: str,
}

fn copy_str(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s))
    sb.push_str(s)
    sb.finish()
}

fn invalid(code: str) -> ScopedSql {
    ScopedSql { sql: "", arg_count: 0, valid: false, code: copy_str(code) }
}

fn is_digit(c: i64) -> bool {
    c >= 48 && c <= 57
}

fn is_ident_start(c: i64) -> bool {
    (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 95
}

fn is_ident_char(c: i64) -> bool {
    is_ident_start(c) || is_digit(c)
}

/// Returns a double-quoted identifier, or "" when it fails `[a-zA-Z_][a-zA-Z0-9_]*`.
fn sql_quote_safe_ident(s: str) -> str {
    let n = str.len(s)
    if n == 0 || !is_ident_start(str.byte_at(s, 0)) { return "" }
    var i: i64 = 1
    while i < n {
        if !is_ident_char(str.byte_at(s, i)) { return "" }
        i += 1
    }
    var sb = StringBuilder.with_capacity(n + 2)
    sb.push_byte(34)
    sb.push_str(s)
    sb.push_byte(34)
    sb.finish()
}

/// Parses a `$N` placeholder at `i`, returning `(N, next_index)`.
/// Returns `(-1, i + 1)` for a non-placeholder, `(-2, next)` for `$0` and
/// `(-3, next)` for out-of-range numbers.
fn read_placeholder(sql: str, i: i64) -> (i64, i64) {
    var next: i64 = i + 1
    if i + 1 >= str.len(sql) || !is_digit(str.byte_at(sql, i + 1)) { return (-1, next) }
    var num: i64 = 0
    var j: i64 = i + 1
    while j < str.len(sql) && is_digit(str.byte_at(sql, j)) {
        num = num * 10 + (str.byte_at(sql, j) - 48)
        if num > MAX_PLACEHOLDER { return (-3, j) }
        j += 1
    }
    next = j
    if num == 0 { return (-2, next) }
    (num, next)
}

/// Validates `$N` continuity in `scope_sql` and returns the maximum N, or -1.
/// Negative sentinel values are mapped to the matching error code.
fn validate_scope(scope_sql: str) -> i64 {
    let n = str.len(scope_sql)
    var max_n: i64 = 0
    var count_n: i64 = 0
    var seen = Vec[i64].new()
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(scope_sql, i)
        if c == 39 {
            // Skip single-quoted SQL literal, including '' escapes.
            i += 1
            while i < n {
                if str.byte_at(scope_sql, i) == 39 {
                    if i + 1 < n && str.byte_at(scope_sql, i + 1) == 39 {
                        i += 2
                    } else {
                        i += 1
                        break
                    }
                } else {
                    i += 1
                }
            }
        } else if c == 45 && i + 1 < n && str.byte_at(scope_sql, i + 1) == 45 {
            i += 2
            while i < n && str.byte_at(scope_sql, i) != 10 { i += 1 }
        } else if c == 36 {
            let (num, next) = read_placeholder(scope_sql, i)
            if num == -2 { return -2 }
            if num == -3 { return -3 }
            if num > 0 {
                var dup = false
                var k: i64 = 0
                while k < seen.len() {
                    if seen[k] == num { dup = true }
                    k += 1
                }
                if dup { return -3 }
                seen.push(num)
                count_n += 1
                if num > max_n { max_n = num }
                i = next
            } else {
                i += 1
            }
        } else {
            i += 1
        }
    }
    if max_n == 0 { return -1 }
    if count_n != max_n { return -3 }
    max_n
}

/// Appends `scope_sql` to `sb`, renumbering each `$N` to `$(N + head_args)`.
fn append_renumbered(mut sb: StringBuilder, scope_sql: str, head_args: i64) {
    let n = str.len(scope_sql)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(scope_sql, i)
        if c == 39 {
            sb.push_slice(scope_sql, i, i + 1)
            i += 1
            while i < n {
                sb.push_slice(scope_sql, i, i + 1)
                if str.byte_at(scope_sql, i) == 39 {
                    if i + 1 < n && str.byte_at(scope_sql, i + 1) == 39 {
                        i += 1
                        sb.push_slice(scope_sql, i, i + 1)
                        i += 1
                    } else {
                        i += 1
                        break
                    }
                } else {
                    i += 1
                }
            }
        } else if c == 45 && i + 1 < n && str.byte_at(scope_sql, i + 1) == 45 {
            while i < n && str.byte_at(scope_sql, i) != 10 {
                sb.push_slice(scope_sql, i, i + 1)
                i += 1
            }
        } else if c == 36 {
            let (num, next) = read_placeholder(scope_sql, i)
            if num > 0 {
                sb.push_byte(36)
                sb.push_i64(num + head_args)
                i = next
            } else {
                sb.push_slice(scope_sql, i, i + 1)
                i += 1
            }
        } else {
            sb.push_slice(scope_sql, i, i + 1)
            i += 1
        }
    }
}

/// Renders `head_sql + scope_sql` with scope `$N` shifted past `head_args`.
/// Returns `valid = false` with `ERR_PARAM_ZERO`, `ERR_PARAM_GAP` or
/// `ERR_SCOPE_EMPTY` on invalid input.
pub fn render_scoped(head_sql: str, scope_sql: str, head_args: i64) -> ScopedSql {
    if head_args < 0 || head_args > MAX_HEAD_ARGS { return invalid(ERR_PARAM_GAP) }
    let max_n = validate_scope(scope_sql)
    if max_n == -1 { return invalid(ERR_SCOPE_EMPTY) }
    if max_n == -2 { return invalid(ERR_PARAM_ZERO) }
    if max_n < 0 { return invalid(ERR_PARAM_GAP) }
    var sb = StringBuilder.with_capacity(str.len(head_sql) + str.len(scope_sql) + 8)
    sb.push_str(head_sql)
    append_renumbered(mut sb, scope_sql, head_args)
    ScopedSql {
        sql: sb.finish(),
        arg_count: head_args + max_n,
        valid: true,
        code: "",
    }
}

/// Counts positional `?` placeholders in `sql` (outside literals/comments)
/// and adds `extra_args` to the expected argument count.
pub fn render_args(sql: str, extra_args: i64) -> ScopedSql {
    if extra_args < 0 || extra_args > MAX_HEAD_ARGS { return invalid(ERR_PARAM_GAP) }
    let n = str.len(sql)
    var qmarks: i64 = 0
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(sql, i)
        if c == 39 {
            i += 1
            while i < n {
                if str.byte_at(sql, i) == 39 {
                    if i + 1 < n && str.byte_at(sql, i + 1) == 39 {
                        i += 2
                    } else {
                        i += 1
                        break
                    }
                } else {
                    i += 1
                }
            }
        } else if c == 45 && i + 1 < n && str.byte_at(sql, i + 1) == 45 {
            i += 2
            while i < n && str.byte_at(sql, i) != 10 { i += 1 }
        } else {
            if c == 63 { qmarks += 1 }
            i += 1
        }
    }
    ScopedSql {
        sql: copy_str(sql),
        arg_count: extra_args + qmarks,
        valid: true,
        code: "",
    }
}

/// Renders a whitelisted, double-quoted tenant predicate using `$1`.
/// Returns "" if either identifier is not `[a-zA-Z_][a-zA-Z0-9_]*`.
pub fn tenant_scope(table: str, tenant_col: str) -> str {
    let qtable = sql_quote_safe_ident(table)
    if str.len(qtable) == 0 { return "" }
    let qcol = sql_quote_safe_ident(tenant_col)
    if str.len(qcol) == 0 { return "" }
    " AND " + qtable + "." + qcol + " = $$1"
}
