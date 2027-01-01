//! Offline SQL placeholder balance and source-level injection-risk checks.
//!
//! Counterpart to zmodu's `check-sql`: runs without a database connection, so
//! it can be wired into `gmodu ci` before deployment. `check_placeholder_balance`
//! verifies that positional `?` placeholders are not mixed with numbered `$N`
//! placeholders and that `$N` covers exactly `1..n` with no zero, gap or
//! duplicate. `check_source` scans a single Grace source string for double-quoted
//! SQL literals and single-quoted strings containing `$var` interpolation.

use std.str
use std.json.{JsonBuilder}

pub const CODE_PARAM_GAP: str = "sql_param_gap"
pub const CODE_PARAM_ZERO: str = "sql_param_zero"
pub const CODE_MIXED: str = "sql_mixed_placeholders"
pub const CODE_INJECTION: str = "sql_injection_risk"

const MAX_NUMBERED_PARAMS: i64 = 512

pub struct SqlIssue {
    pub file: str,
    pub line: i64,
    pub code: str,
    pub detail: str,
}

pub struct SqlCheckReport {
    pub checked: i64,
    pub issues: Vec[SqlIssue],
}

fn is_digit(c: i64) -> bool {
    c >= 48 && c <= 57
}

fn is_ident_start(c: i64) -> bool {
    (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 95
}

/// Checks placeholder balance in one SQL statement. Returns `""` when sound,
/// otherwise `sql_param_zero`, `sql_param_gap` or `sql_mixed_placeholders`.
/// Single-quoted SQL literals and `--` line comments are skipped.
pub fn check_placeholder_balance(sql: str) -> str {
    let n = str.len(sql)
    var qmarks: i64 = 0
    var max_n: i64 = 0
    var count_n: i64 = 0
    var seen = Vec[i64].new()
    var dup = false
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(sql, i)
        if c == 39 {
            // Skip a single-quoted SQL literal, including '' escapes.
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
            // Skip a `--` comment to end of line.
            i += 2
            while i < n && str.byte_at(sql, i) != 10 { i += 1 }
        } else if c == 63 {
            qmarks += 1
            i += 1
        } else if c == 36 && i + 1 < n && is_digit(str.byte_at(sql, i + 1)) {
            var num: i64 = 0
            i += 1
            while i < n && is_digit(str.byte_at(sql, i)) {
                num = num * 10 + (str.byte_at(sql, i) - 48)
                if num > MAX_NUMBERED_PARAMS { return CODE_PARAM_GAP }
                i += 1
            }
            if num <= 0 { return CODE_PARAM_ZERO }
            var j: i64 = 0
            while j < seen.len() {
                if seen[j] == num { dup = true }
                j += 1
            }
            seen.push(num)
            count_n += 1
            if num > max_n { max_n = num }
        } else {
            i += 1
        }
    }
    if qmarks > 0 && max_n > 0 { return CODE_MIXED }
    if max_n > 0 && (dup || count_n != max_n) { return CODE_PARAM_GAP }
    ""
}

fn push_issue(mut issues: Vec[SqlIssue], file: str, line: i64, code: str, detail: str) {
    issues.push(SqlIssue {
        file: str.concat(file, ""),
        line: line,
        code: str.concat(code, ""),
        detail: str.concat(detail, ""),
    })
}

/// Returns the index of the closing `"` for a literal opened at `open_idx`, or `-1`.
fn find_close_quote(line: str, open_idx: i64) -> i64 {
    let n = str.len(line)
    var i: i64 = open_idx + 1
    while i < n {
        let c = str.byte_at(line, i)
        if c == 92 && i + 1 < n {
            i += 2
        } else if c == 34 {
            return i
        } else {
            i += 1
        }
    }
    -1
}

/// Extracts the unescaped text in `[start..end)` into an owned string.
fn quoted_body(line: str, start: i64, end: i64) -> str {
    var sb = StringBuilder.new()
    var i: i64 = start
    while i < end {
        let c = str.byte_at(line, i)
        if c == 92 && i + 1 < end {
            sb.push_slice(line, i + 1, i + 2)
            i += 2
        } else {
            sb.push_slice(line, i, i + 1)
            i += 1
        }
    }
    sb.finish()
}

/// Returns `true` when the double quote at `quote_idx` is prefixed by `sql"`.
fn is_tagged_sql(line: str, quote_idx: i64) -> bool {
    if quote_idx < 3 { return false }
    if str.byte_at(line, quote_idx - 3) != 115
        || str.byte_at(line, quote_idx - 2) != 113
        || str.byte_at(line, quote_idx - 1) != 108 {
        return false
    }
    if quote_idx >= 4 && is_ident_start(str.byte_at(line, quote_idx - 4)) { return false }
    true
}

fn is_sql_literal(body: str) -> bool {
    let upper = str.to_upper(body)
    str.starts_with(upper, "SELECT ") || str.starts_with(upper, "INSERT ")
        || str.starts_with(upper, "UPDATE ") || str.starts_with(upper, "DELETE ")
}

/// Returns `true` when a single-quoted literal in `line` contains `$var`.
fn has_single_quote_interp(line: str) -> bool {
    let n = str.len(line)
    var i: i64 = 0
    while i < n {
        if str.byte_at(line, i) == 39 {
            i += 1
            while i < n {
                let c = str.byte_at(line, i)
                if c == 92 && i + 1 < n {
                    i += 2
                } else if c == 39 {
                    i += 1
                    break
                } else {
                    if c == 36 && i + 1 < n {
                        let nxt = str.byte_at(line, i + 1)
                        if is_ident_start(nxt) || nxt == 123 { return true }
                    }
                    i += 1
                }
            }
        } else {
            i += 1
        }
    }
    false
}

/// Scans `source` line by line (1-based line numbers) for SQL literals and
/// single-quoted interpolation risks. `checked` counts SQL literals inspected.
pub fn check_source(source_path: str, source: str) -> SqlCheckReport {
    let lines = str.lines(source)
    var issues = Vec[SqlIssue].new()
    var checked: i64 = 0
    var li: i64 = 0
    while li < lines.len() {
        let line = lines.get(li)
        let line_no = li + 1
        if !str.starts_with(str.trim(line), "//") {
            if has_single_quote_interp(line) {
                push_issue(issues, source_path, line_no, CODE_INJECTION, "interpolation inside single-quoted string")
            }
            let n = str.len(line)
            var i: i64 = 0
            while i < n {
                if str.byte_at(line, i) == 34 && !(i > 0 && str.byte_at(line, i - 1) == 92) {
                    let close_idx = find_close_quote(line, i)
                    if close_idx > i {
                        let tagged = is_tagged_sql(line, i)
                        let body = quoted_body(line, i + 1, close_idx)
                        if tagged || is_sql_literal(body) {
                            checked += 1
                            let err = check_placeholder_balance(body)
                            if str.len(err) > 0 {
                                push_issue(issues, source_path, line_no, err, "invalid placeholders in SQL literal")
                            }
                        }
                        i = close_idx + 1
                    } else {
                        i += 1
                    }
                } else {
                    i += 1
                }
            }
        }
        li += 1
    }
    SqlCheckReport { checked: checked, issues: issues }
}

/// Serializes the report as `{"checked":N,"issues":[...]}`.
pub fn report_json(take report: SqlCheckReport) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("checked", report.checked)
    jb.key("issues")
    jb.begin_arr()
    var i: i64 = 0
    while i < report.issues.len() {
        let issue = report.issues[i]
        jb.begin_obj()
        jb.kv_str("file", issue.file)
        jb.kv_i64("line", issue.line)
        jb.kv_str("code", issue.code)
        jb.kv_str("detail", issue.detail)
        jb.end_obj()
        i += 1
    }
    jb.end_arr()
    jb.end_obj()
    jb.finish()
}
