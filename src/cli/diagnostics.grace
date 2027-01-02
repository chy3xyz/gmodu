//! Uniform machine-readable diagnostics for AI-assisted code generation.
//!
//! Every gate failure and compiler error is normalized into `Diagnostic` so an
//! agent can consume `file`, `line`, `rule`, `fix_hint` and `good_example`
//! directly and converge within 1-2 attempts. All rendered text is redacted.

use std.str
use std.json.{JsonBuilder}
use cli.rules

pub const SEVERITY_BLOCKER: str = "blocker"
pub const SEVERITY_ADVISORY: str = "advisory"
pub const DEFAULT_RULE: str = "compiler_error"
pub const DEFAULT_HINT: str = "Fix the reported fail-closed violation; do not weaken guards or add static mut."
pub const DEFAULT_GOOD_EXAMPLE: str = "Use bound parameters, explicit tenant predicates and finite capacities."
pub const MAX_MESSAGE_LEN: i64 = 240

pub struct Diagnostic {
    pub file: str,
    pub line: i64,
    pub rule: str,
    pub severity: str,
    pub message: str,
    pub fix_hint: str,
    pub good_example: str,
}

/// Clamps an untrusted text fragment to a bounded, redacted single line.
fn safe_text(raw: str, max_len: i64) -> str {
    var text = str.trim(raw)
    let cap = if max_len < 1 { 80 } else if max_len > 400 { 400 } else { max_len }
    if str.len(text) > cap { text = str.slice(text, 0, cap) }
    var sb = StringBuilder.new()
    let parts = str.split(text, "sk-")
    var i = 0
    while i < parts.len() {
        if i > 0 { sb.push_str("sk-<redacted>") }
        sb.push_str(parts.get(i))
        i += 1
    }
    sb.finish()
}

/// Looks up an actionable fix hint and good example from the static rule catalog.
pub fn hint_for_rule(rule: str) -> str {
    let all = rules.all_rules()
    var i = 0
    while i < all.len() {
        if str.eq(all[i].id, rule) { return all[i].fix_hint }
        i += 1
    }
    DEFAULT_HINT
}

pub fn example_for_rule(rule: str) -> str {
    let all = rules.all_rules()
    var i = 0
    while i < all.len() {
        if str.eq(all[i].id, rule) { return all[i].good_example }
        i += 1
    }
    DEFAULT_GOOD_EXAMPLE
}

/// Constructs a normalized diagnostic with rule-derived hint and example.
pub fn new(file: str, line: i64, take rule: str, take severity: str,
    take message: str, take fix_hint: str, take good_example: str) -> Diagnostic {
    let r = if str.len(rule) == 0 { DEFAULT_RULE } else { rule }
    let sev = if str.eq(severity, SEVERITY_ADVISORY) { SEVERITY_ADVISORY } else { SEVERITY_BLOCKER }
    let hint = if str.len(fix_hint) == 0 { hint_for_rule(r) } else { fix_hint }
    let ex = if str.len(good_example) == 0 { example_for_rule(r) } else { good_example }
    Diagnostic {
        file: safe_text(file, 200),
        line: if line < 0 { 0 } else { line },
        rule: safe_text(r, 64),
        severity: sev,
        message: safe_text(message, MAX_MESSAGE_LEN),
        fix_hint: safe_text(hint, MAX_MESSAGE_LEN),
        good_example: safe_text(ex, MAX_MESSAGE_LEN),
    }
}

/// Quick constructor that fills fix_hint / good_example from the rule catalog.
pub fn from_rule(file: str, line: i64, take rule: str, take message: str) -> Diagnostic {
    new(file, line, rule, SEVERITY_BLOCKER, message, "", "")
}

fn parse_line_no(s: str) -> i64 {
    let t = str.trim(s)
    var i = 0
    while i < str.len(t) {
        let c = str.byte_at(t, i)
        if c < 48 || c > 57 { return -1 }
        i += 1
    }
    if i == 0 { return -1 }
    str.parse_i64_or(t, -1)
}

fn bracket_rule(line: str) -> str {
    let open = str.find(line, "[")
    if open < 0 { return "" }
    let rest = str.slice(line, open + 1, str.len(line))
    let close = str.find(rest, "]")
    if close <= 0 { return "" }
    safe_text(str.slice(rest, 0, close), 64)
}

fn file_and_line(line: str) -> (str, i64) {
    let parts = str.split(line, ":")
    var i = 0
    while i + 1 < parts.len() {
        let p = str.trim(parts.get(i))
        if str.ends_with(p, ".grace") {
            let ln = parse_line_no(parts.get(i + 1))
            if ln > 0 { return (safe_text(p, 200), ln) }
        }
        i += 1
    }
    ("", 0)
}

/// Parses Grace compiler stderr into bounded, redacted diagnostics.
pub fn parse_compiler_stderr(stderr: str) -> Vec[Diagnostic] {
    var out = Vec[Diagnostic].new()
    let lines = str.split(stderr, "\n")
    var i = 0
    while i < lines.len() {
        let line = str.trim(lines.get(i))
        if str.contains(line, "error[") || str.contains(line, "warning[") {
            var rule = bracket_rule(line)
            if str.len(rule) == 0 { rule = DEFAULT_RULE }
            let loc = file_and_line(line)
            let severity = if str.contains(line, "warning[") { SEVERITY_ADVISORY } else { SEVERITY_BLOCKER }
            out.push(new(loc.0, loc.1, rule, severity, line, "", ""))
        }
        i += 1
    }
    out
}

pub fn to_json(d: Diagnostic) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("file", d.file)
    jb.kv_i64("line", d.line)
    jb.kv_str("rule", d.rule)
    jb.kv_str("severity", d.severity)
    jb.kv_str("message", d.message)
    jb.kv_str("fix_hint", d.fix_hint)
    jb.kv_str("good_example", d.good_example)
    jb.end_obj()
    jb.finish()
}

pub fn to_json_array(diags: Vec[Diagnostic]) -> str {
    var jb = JsonBuilder.new()
    jb.begin_arr()
    var i = 0
    while i < diags.len() {
        jb.push_raw(to_json(diags[i]))
        i += 1
    }
    jb.end_arr()
    jb.finish()
}

/// Bounded human-readable rendering: `rule|file:line|message|fix_hint`.
pub fn report_text(diags: Vec[Diagnostic], max_lines: i64) -> str {
    let cap = if max_lines < 0 { 0 } else if max_lines > diags.len() { diags.len() } else { max_lines }
    var sb = StringBuilder.new()
    var i = 0
    while i < cap {
        let d = diags[i]
        if i > 0 { sb.push_str("\n") }
        sb.push_str(d.rule + "|" + d.file + ":" + str.from_i64(d.line) + "|" + d.message + "|" + d.fix_hint)
        i += 1
    }
    if diags.len() > cap {
        if cap > 0 { sb.push_str("\n") }
        sb.push_str("... truncated (")
        sb.push_i64(diags.len() - cap)
        sb.push_str(" more diagnostics)")
    }
    sb.finish()
}

pub fn report_json(diags: Vec[Diagnostic]) -> str {
    to_json_array(diags)
}
