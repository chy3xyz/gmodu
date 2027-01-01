//! Pure startup secret gate: refuses default dev credentials and low-entropy keys.
//!
//! No environment access and no I/O happen here; the caller loads the secret
//! and passes it in, then branches on `secret_error` before serving traffic.
//! Error codes are stable so startup logs and audit gates can match on them:
//! `secret_missing`, `secret_default_dev`, `secret_too_short`,
//! `secret_low_entropy`, or `""` when the secret passes.

use std.str

pub const DEFAULT_DEV_SECRET: str = "example-only-dev-secret-change-me"

fn distinct_bytes(s: str) -> i64 {
    let n = str.len(s)
    var distinct: i64 = 0
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        var seen = false
        var j: i64 = 0
        while j < i {
            if str.byte_at(s, j) == c { seen = true }
            j += 1
        }
        if !seen { distinct += 1 }
        i += 1
    }
    distinct
}

fn has_weak_token(lower: str) -> bool {
    if str.contains(lower, "password") { return true }
    if str.contains(lower, "passwd") { return true }
    if str.contains(lower, "secret") { return true }
    if str.contains(lower, "123456") { return true }
    if str.contains(lower, "12345") { return true }
    if str.contains(lower, "000000") { return true }
    if str.contains(lower, "qwerty") { return true }
    if str.contains(lower, "abcdef") { return true }
    if str.contains(lower, "changeme") { return true }
    if str.contains(lower, "letmein") { return true }
    if str.contains(lower, "welcome") { return true }
    if str.contains(lower, "example") { return true }
    if str.contains(lower, "admin") { return true }
    false
}

fn is_low_entropy(s: str) -> bool {
    if distinct_bytes(s) < 6 { return true }
    if has_weak_token(str.to_lower(s)) { return true }
    var classes: i64 = 0
    var has_lower = false
    var has_upper = false
    var has_digit = false
    var has_symbol = false
    var i: i64 = 0
    let n = str.len(s)
    while i < n {
        let c = str.byte_at(s, i)
        if c >= 97 && c <= 122 {
            has_lower = true
        } else if c >= 65 && c <= 90 {
            has_upper = true
        } else if c >= 48 && c <= 57 {
            has_digit = true
        } else {
            has_symbol = true
        }
        i += 1
    }
    if has_lower { classes += 1 }
    if has_upper { classes += 1 }
    if has_digit { classes += 1 }
    if has_symbol { classes += 1 }
    classes < 3
}

/// Returns `""` on success or a stable `secret_*` error code.
pub fn secret_error(secret: str, min_len: i64) -> str {
    let n = str.len(secret)
    if n == 0 { return "secret_missing" }
    if str.eq(secret, DEFAULT_DEV_SECRET) { return "secret_default_dev" }
    if n < min_len { return "secret_too_short" }
    if is_low_entropy(secret) { return "secret_low_entropy" }
    ""
}

pub fn validate_secret(secret: str, min_len: i64) -> bool {
    str.eq(secret_error(secret, min_len), "")
}
