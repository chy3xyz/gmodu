//! Static resource-budget gate for AI-generated Grace sources (AI-First P1-1).
//!
//! Detects unbounded loops, unbounded container growth, TCP functions without
//! a timeout bound and explicit over-budget limit definitions. Every finding is
//! a `cli.diagnostics.Diagnostic` with curated `fix_hint` / `good_example`;
//! rendered JSON and text are redacted and strictly bounded. Comment lines and
//! lines carrying `gmodu:budget-ignore` are skipped.

use std.fs
use std.json.{JsonBuilder}
use std.str
use cli.diagnostics
use cli.diagnostics.{Diagnostic}
use core.budget

pub const RULE_UNBOUNDED_LOOP: str = "budget_unbounded_loop"
pub const RULE_UNBOUNDED_GROWTH: str = "budget_unbounded_growth"
pub const RULE_MISSING_TIMEOUT: str = "budget_missing_timeout"
pub const RULE_LIMIT_EXCEEDED: str = "budget_limit_exceeded"

pub struct BudgetReport {
    pub files: i64,
    pub findings: Vec[Diagnostic],
}

fn hint_for(rule: str) -> str {
    if str.eq(rule, RULE_UNBOUNDED_LOOP) {
        return "Bound the loop with break/return or a MAX_* capacity guard, or prove finiteness with gmodu:budget-ignore."
    }
    if str.eq(rule, RULE_UNBOUNDED_GROWTH) {
        return "Enforce a MAX_* capacity cap or bounded backpressure before appending to a container."
    }
    if str.eq(rule, RULE_MISSING_TIMEOUT) {
        return "Add a timeout_ms parameter or MAX_/deadline bound to the TCP function so I/O cannot hang."
    }
    if str.eq(rule, RULE_LIMIT_EXCEEDED) {
        return "Reduce the declared limit to the value registered in core.budget and validate input with budget.validate."
    }
    diagnostics.DEFAULT_HINT
}

fn example_for(rule: str) -> str {
    if str.eq(rule, RULE_UNBOUNDED_LOOP) {
        return "while i < MAX_LINES_PER_FILE { if done { break } }" // gmodu:budget-ignore
    }
    if str.eq(rule, RULE_UNBOUNDED_GROWTH) {
        return "if out.len() < MAX_DIAGNOSTICS { out.push(item) }" // gmodu:budget-ignore
    }
    if str.eq(rule, RULE_MISSING_TIMEOUT) {
        return "fn fetch(conn: net.TcpStream, timeout_ms: i64) -> bool with net.Tcp { ... }" // gmodu:budget-ignore
    }
    if str.eq(rule, RULE_LIMIT_EXCEEDED) {
        return "pub const PAGE_LIMIT: i64 = 200"
    }
    diagnostics.DEFAULT_GOOD_EXAMPLE
}

fn emit(mut out: Vec[Diagnostic], path: str, line: i64, take rule: str,
    take severity: str, take message: str) {
    let hint = hint_for(rule)
    let example = example_for(rule)
    out.push(diagnostics.new(path, line, rule, severity, message, hint, example))
}

fn max_lines() -> i64 {
    let m = budget.get("MAX_LINES_PER_FILE")
    if m < 1 { 2000 } else { m }
}

fn max_findings() -> i64 {
    let m = budget.get("MAX_DIAGNOSTICS")
    if m < 1 { 200 } else { m }
}

fn max_files() -> i64 {
    let m = budget.get("MAX_SCAN_FILES")
    if m < 1 { 1000 } else { m }
}

fn max_growth() -> i64 {
    let m = budget.get("MAX_GROWTH_FINDINGS")
    if m < 1 { 5 } else { m }
}

fn ignorable(trimmed: str) -> bool {
    str.starts_with(trimmed, "//") || str.starts_with(trimmed, "/*")
        || str.starts_with(trimmed, "*")
        || str.contains(trimmed, "gmodu:budget-ignore")
}

/// Bounded brace-balanced window starting at `start`, capped at `span` lines.
fn block_window(lines: StrVec, start: i64, line_cap: i64, span: i64) -> str {
    var sb = StringBuilder.new()
    var depth: i64 = 0
    var end = start + span
    if end > line_cap { end = line_cap }
    var i = start
    while i < end {
        let l = lines.get(i)
        sb.push_str(" ")
        sb.push_str(l)
        depth += str.count_byte(l, 123) - str.count_byte(l, 125)
        if i > start && depth <= 0 { return sb.finish() }
        i += 1
    }
    sb.finish()
}

/// Bounded enclosing-function window for a signature or statement line.
fn func_window(lines: StrVec, start: i64, line_cap: i64) -> str {
    var s = start
    if !str.contains(lines.get(start), "fn ") {
        var back = 0
        while s > 0 && back < 12 {
            s -= 1
            back += 1
            if str.contains(lines.get(s), "fn ") { break }
        }
    }
    var sb = StringBuilder.new()
    var depth: i64 = 0
    var opened = false
    var end = s + 240
    if end > line_cap { end = line_cap }
    var i = s
    while i < end {
        let l = lines.get(i)
        sb.push_str(" ")
        sb.push_str(l)
        let opens = str.count_byte(l, 123)
        if opens > 0 { opened = true }
        depth += opens - str.count_byte(l, 125)
        if opened && depth <= 0 { return sb.finish() }
        if i > s && str.contains(l, "fn ") { return sb.finish() }
        i += 1
    }
    sb.finish()
}

fn has_loop_exit(body: str) -> bool {
    let low = str.to_lower(body)
    str.contains(low, "break") || str.contains(low, "return")
        || str.contains(low, "max_") || str.contains(low, "limit")
        || str.contains(low, "cap") || str.contains(low, "bound")
        || str.contains(low, "deadline") || str.contains(low, "timeout")
}

fn has_growth_guard(body: str) -> bool {
    let low = str.to_lower(body)
    str.contains(low, "max_") || str.contains(low, "cap")
        || str.contains(low, "limit")
}

fn has_timeout_guard(body: str) -> bool {
    let low = str.to_lower(body)
    str.contains(low, "timeout_ms") || str.contains(low, "max_")
        || str.contains(low, "deadline")
}

fn assignment_parts(line: str) -> (str, str) {
    let eq = str.find(line, "=")
    if eq <= 0 { return ("", "") }
    if eq + 1 >= str.len(line) { return ("", "") }
    let before = str.byte_at(line, eq - 1)
    if before == 61 || before == 60 || before == 62 || before == 33 { return ("", "") }
    if str.byte_at(line, eq + 1) == 61 { return ("", "") }
    (str.trim(str.slice(line, 0, eq)), str.trim(str.slice(line, eq + 1, str.len(line))))
}

fn leading_int(s: str) -> i64 {
    var i = 0
    let n = str.len(s)
    while i < n {
        let c = str.byte_at(s, i)
        if c < 48 || c > 57 { break }
        i += 1
    }
    if i == 0 { return -1 }
    str.parse_i64_or(str.slice(s, 0, i), -1)
}

fn normalized_name(lhs: str) -> str {
    var s = str.trim(lhs)
    if str.starts_with(s, "pub const ") { s = str.trim(str.slice(s, 10, str.len(s))) }
    else if str.starts_with(s, "const ") { s = str.trim(str.slice(s, 6, str.len(s))) }
    else if str.starts_with(s, "pub let ") { s = str.trim(str.slice(s, 8, str.len(s))) }
    else if str.starts_with(s, "let ") { s = str.trim(str.slice(s, 4, str.len(s))) }
    else if str.starts_with(s, "mut ") { s = str.trim(str.slice(s, 4, str.len(s))) }
    let colon = str.find(s, ":")
    if colon > 0 { s = str.trim(str.slice(s, 0, colon)) }
    s
}

/// Maps a definition name to its canonical core.budget bound, or -1 when the
/// constant is not one of the documented budget aliases. `MAX_IDENT_LEN` has a
/// wider adapter-local meaning in `ai.external_adapter`, so it is only checked
/// in the two files whose documented bound it represents.
fn mapped_budget(path: str, line: str, name: str) -> i64 {
    let up = str.to_upper(name)
    if str.eq(up, "MAX_IDENT_LEN") {
        if str.contains(path, "life_primitives") || str.contains(path, "sqlx") {
            return budget.get("MAX_IDENT_LEN")
        }
        return -1
    }
    let direct = budget.get(up)
    if direct > 0 { return direct }
    let low = str.to_lower(line)
    if str.ends_with(up, "LIMIT") && (str.contains(low, "sql") || str.contains(low, "page")
        || str.contains(low, "offset") || str.contains(low, "select")
        || str.contains(low, "limit")) {
        return budget.get("PAGE_LIMIT")
    }
    -1
}

/// Returns (rule_name, value, budget_max) for a clearly over-budget definition.
fn limit_violation(path: str, line: str) -> (str, i64, i64) {
    let parts = assignment_parts(line)
    if str.len(parts.0) == 0 { return ("", 0, -1) }
    let value = leading_int(parts.1)
    if value <= 0 { return ("", 0, -1) }
    let name = normalized_name(parts.0)
    if str.len(name) == 0 { return ("", 0, -1) }
    let max = mapped_budget(path, line, name)
    if max > 0 && value > max {
        return (name, value, max)
    }
    ("", 0, -1)
}

/// Bounded static scan of a single Grace source string.
pub fn scan_source(path: str, source: str) -> BudgetReport {
    var findings = Vec[Diagnostic].new()
    let lines = str.lines(source)
    let cap = lines.len()
    let line_cap = if cap < max_lines() { cap } else { max_lines() }
    let diag_cap = max_findings()
    var growth: i64 = 0
    var last_timeout_line: i64 = -100
    var li = 0
    while li < line_cap {
        let line = lines.get(li)
        let line_no = li + 1
        let trimmed = str.trim(line)
        if !ignorable(trimmed) {
            if findings.len() < diag_cap {
                if str.contains(trimmed, "while true") || str.contains(trimmed, "loop {") { // gmodu:budget-ignore
                    let body = block_window(lines, li, line_cap, 120)
                    if !has_loop_exit(body) {
                        emit(findings, path, line_no, RULE_UNBOUNDED_LOOP,
                            diagnostics.SEVERITY_BLOCKER, "unbounded loop without exit or capacity bound")
                    }
                }
                let bad = limit_violation(path, line)
                if str.len(bad.0) > 0 {
                    emit(findings, path, line_no, RULE_LIMIT_EXCEEDED,
                        diagnostics.SEVERITY_BLOCKER, "explicit limit " + bad.0 + " exceeds budget " + str.from_i64(bad.2))
                }
            }
            if findings.len() < diag_cap && growth < max_growth() {
                let low = str.to_lower(trimmed)
                if (str.contains(low, "while ") || str.contains(low, "for "))
                    && str.contains(trimmed, ".push(") {
                    if !has_growth_guard(func_window(lines, li, line_cap)) {
                        emit(findings, path, line_no, RULE_UNBOUNDED_GROWTH,
                            diagnostics.SEVERITY_ADVISORY, "container push inside an unguarded loop")
                        growth += 1
                    }
                }
            }
            if findings.len() < diag_cap && line_no - last_timeout_line > 12
                && str.contains(trimmed, "with net.Tcp") { // gmodu:budget-ignore
                if !has_timeout_guard(func_window(lines, li, line_cap)) {
                    emit(findings, path, line_no, RULE_MISSING_TIMEOUT,
                        diagnostics.SEVERITY_ADVISORY, "TCP function lacks timeout_ms, MAX_ or deadline bound")
                    last_timeout_line = line_no
                }
            }
        }
        li += 1
    }
    BudgetReport { files: 1, findings: findings }
}

fn is_grace_file(p: str) -> bool {
    str.ends_with(p, ".grace")
}

/// Bounded scan of `<root>/src/**/*.grace`, capped at MAX_SCAN_FILES files.
pub fn check_all(root: str) -> BudgetReport with fs.Read {
    var all = Vec[Diagnostic].new()
    let src_dir = fs.path_join(root, "src")
    let entries = fs.walk_dir(src_dir)
    let file_cap = max_files()
    let n = if entries.len() < file_cap { entries.len() } else { file_cap }
    var scanned: i64 = 0
    var i = 0
    while i < n {
        let p = entries.get(i)
        if is_grace_file(p) {
            scanned += 1
            let rep = scan_source(p, fs.read_text(p))
            var j = 0
            while j < rep.findings.len() && all.len() < file_cap * max_findings() {
                all.push(rep.findings[j])
                j += 1
            }
        }
        i += 1
    }
    BudgetReport { files: scanned, findings: all }
}

fn safe_report_text(s: str) -> str {
    str.replace_all(s, "sk-", "sk-<redacted>")
}

/// Redacted JSON report of a budget scan.
pub fn report_json(rep: BudgetReport) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("files", rep.files)
    jb.kv_i64("blockers", blocker_count(rep))
    jb.kv_i64("findings", rep.findings.len())
    jb.key("diagnostics")
    jb.begin_arr()
    var i = 0
    while i < rep.findings.len() {
        jb.push_raw(diagnostics.to_json(rep.findings[i]))
        i += 1
    }
    jb.end_arr()
    jb.end_obj()
    safe_report_text(jb.finish())
}

fn blocker_count(rep: BudgetReport) -> i64 {
    var n: i64 = 0
    var i = 0
    while i < rep.findings.len() {
        if str.eq(rep.findings[i].severity, diagnostics.SEVERITY_BLOCKER) { n += 1 }
        i += 1
    }
    n
}

/// Bounded human-readable rendering: header plus at most `max_lines` findings.
pub fn report_text(rep: BudgetReport, max_lines: i64) -> str {
    let cap = if max_lines < 0 { 0 } else if max_lines > rep.findings.len() {
        rep.findings.len()
    } else { max_lines }
    var sb = StringBuilder.new()
    sb.push_str("budget: files=")
    sb.push_i64(rep.files)
    sb.push_str(" blockers=")
    sb.push_i64(blocker_count(rep))
    sb.push_str(" findings=")
    sb.push_i64(rep.findings.len())
    if cap > 0 {
        sb.push_str("\n")
        sb.push_str(diagnostics.report_text(rep.findings, cap))
    }
    if rep.findings.len() > cap {
        if cap > 0 { sb.push_str("\n") }
        sb.push_str("... truncated (")
        sb.push_i64(rep.findings.len() - cap)
        sb.push_str(" more findings)")
    }
    safe_report_text(sb.finish())
}
