//! Declarative semantic-invariant annotations for AI-First P0.
//!
//! Annotations declare tenant isolation, identifier allowlists, bounded work,
//! redaction, idempotency and fail-closed behavior once, so a single checker
//! can enforce them instead of hand-written guards in every module. Only
//! `std.str` and `std.json` are imported (core layer), and no mutable global
//! state is used. All rendered text is bounded and redacted.

use std.str
use std.json.{JsonBuilder}

pub const ANN_TENANT: str = "@tenant_required"
pub const ANN_ALLOWLIST: str = "@allowlist_ident"
pub const ANN_BOUNDED: str = "@bounded"
pub const ANN_REDACT: str = "@redact"
pub const ANN_IDEMPOTENT: str = "@idempotent"
pub const ANN_FAIL_CLOSED: str = "@fail_closed"
pub const KEY_LIMIT: str = "limit"
pub const KEY_PAYLOAD: str = "payload"
pub const LIMIT_MAX: i64 = 200
pub const PAYLOAD_MAX: i64 = 8000

/// Parsed annotation value; `raw` is a canonical, redacted declaration string.
pub struct Annotation {
    pub name: str,
    pub key: str,
    pub value: i64,
    pub raw: str,
}

fn empty() -> Annotation {
    Annotation { name: "", key: "", value: 0, raw: "" }
}

/// Bounds and redacts any untrusted text fragment before serialization.
fn safe_raw(raw: str) -> str {
    var t = str.trim(raw)
    if str.len(t) > 80 { t = str.slice(t, 0, 80) }
    str.replace_all(t, "sk-", "sk-<redacted>")
}

/// Strips leading line/block comment decorations so `// @redact` and
/// `@redact` both parse to the same declaration.
fn strip_decoration(line: str) -> str {
    var t = str.trim(line)
    var guard = 0
    while guard < 16 {
        if str.starts_with(t, "//") {
            t = str.trim(str.slice(t, 2, str.len(t)))
        } else if str.starts_with(t, "/*") {
            t = str.trim(str.slice(t, 2, str.len(t)))
        } else if str.starts_with(t, "*") || str.starts_with(t, "!") || str.starts_with(t, "/") {
            t = str.trim(str.slice(t, 1, str.len(t)))
        } else {
            break
        }
        guard += 1
    }
    t
}

fn all_digits(s: str) -> bool {
    if str.len(s) == 0 { return false }
    var i = 0
    while i < str.len(s) {
        let c = str.byte_at(s, i)
        if c < 48 || c > 57 { return false }
        i += 1
    }
    true
}

fn is_plain(name: str) -> bool {
    str.eq(name, ANN_TENANT) || str.eq(name, ANN_ALLOWLIST)
        || str.eq(name, ANN_REDACT) || str.eq(name, ANN_IDEMPOTENT)
        || str.eq(name, ANN_FAIL_CLOSED)
}

/// Parses one annotation declaration; unknown names, malformed arguments,
/// negative numbers and out-of-range bounds yield the zero-value Annotation.
pub fn parse_annotation(line: str) -> Annotation {
    let trimmed = str.trim(line)
    if !str.starts_with(trimmed, "@") && !str.starts_with(trimmed, "//")
        && !str.starts_with(trimmed, "/*") && !str.starts_with(trimmed, "*") {
        return empty()
    }
    let t = strip_decoration(line)
    if !str.starts_with(t, "@") || str.len(t) > 80 { return empty() }
    let open = str.find(t, "(")
    if open >= 0 {
        if !str.ends_with(t, ")") { return empty() }
        let name = str.trim(str.slice(t, 0, open))
        if !str.eq(name, ANN_BOUNDED) { return empty() }
        let args = str.trim(str.slice(t, open + 1, str.len(t) - 1))
        let eq = str.find(args, "=")
        if eq <= 0 { return empty() }
        let key = str.trim(str.slice(args, 0, eq))
        let val = str.trim(str.slice(args, eq + 1, str.len(args)))
        if !all_digits(val) { return empty() }
        let v = str.parse_i64_or(val, -1)
        if str.eq(key, KEY_LIMIT) && v >= 1 && v <= LIMIT_MAX {
            return Annotation {
                name: ANN_BOUNDED,
                key: KEY_LIMIT,
                value: v,
                raw: ANN_BOUNDED + "(" + KEY_LIMIT + "=" + str.from_i64(v) + ")",
            }
        }
        if str.eq(key, KEY_PAYLOAD) && v >= 1 && v <= PAYLOAD_MAX {
            return Annotation {
                name: ANN_BOUNDED,
                key: KEY_PAYLOAD,
                value: v,
                raw: ANN_BOUNDED + "(" + KEY_PAYLOAD + "=" + str.from_i64(v) + ")",
            }
        }
        return empty()
    }
    if is_plain(t) {
        return Annotation { name: t, key: "", value: 0, raw: t }
    }
    empty()
}

/// Validates a parsed or constructed declaration against the fixed grammar.
pub fn valid_annotation(a: Annotation) -> bool {
    if !str.eq(a.raw, safe_raw(a.raw)) || str.len(a.raw) == 0 { return false }
    if is_plain(a.name) {
        return str.eq(a.key, "") && a.value == 0
    }
    if str.eq(a.name, ANN_BOUNDED) {
        if str.eq(a.key, KEY_LIMIT) { return a.value >= 1 && a.value <= LIMIT_MAX }
        if str.eq(a.key, KEY_PAYLOAD) { return a.value >= 1 && a.value <= PAYLOAD_MAX }
    }
    false
}

/// Serializes one annotation as compact machine-readable JSON.
pub fn to_json(a: Annotation) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("name", safe_raw(a.name))
    jb.kv_str("key", safe_raw(a.key))
    jb.kv_i64("value", a.value)
    jb.kv_str("raw", safe_raw(a.raw))
    jb.end_obj()
    jb.finish()
}

/// Serializes one annotation plus its validity for diagnostic reports.
pub fn report_json(a: Annotation) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("name", safe_raw(a.name))
    jb.kv_str("key", safe_raw(a.key))
    jb.kv_i64("value", a.value)
    jb.kv_str("raw", safe_raw(a.raw))
    jb.kv_bool("valid", valid_annotation(a))
    jb.end_obj()
    jb.finish()
}
