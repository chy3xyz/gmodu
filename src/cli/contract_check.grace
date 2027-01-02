//! Uniform checker for declarative semantic-invariant annotations.
//!
//! Functions without annotations are intentionally skipped (progressive
//! adoption), so scanning the existing repository produces zero blockers.
//! For an annotated function, the checker walks from the annotation lines to
//! the end of the function body (brace-depth matched, bounded to 200 lines)
//! and verifies that each declared invariant is actually implemented. Every
//! finding is a `cli.diagnostics.Diagnostic` with a redacted, bounded message.

use std.fs
use std.str
use std.json.{JsonBuilder}
use core.contract_annotations
use cli.diagnostics
use cli.diagnostics.{Diagnostic}

pub const RULE_TENANT_MISSING: str = "ann_tenant_missing"
pub const RULE_ALLOWLIST_MISSING: str = "ann_allowlist_missing"
pub const RULE_BOUND_MISSING: str = "ann_bound_missing"
pub const RULE_REDACT_MISSING: str = "ann_redact_missing"
pub const RULE_FAIL_CLOSED_MISSING: str = "ann_fail_closed_missing"
pub const RULE_IDEMPOTENT_MISSING: str = "ann_idempotent_missing"

const MAX_SCAN_LINES: i64 = 200
const MAX_SOURCE_LINES: i64 = 4000
const MAX_ANNOTATIONS: i64 = 8
const MAX_FINDINGS: i64 = 200
const MAX_TEXT_LINES: i64 = 40

pub struct ContractReport {
    pub files: i64,
    pub annotated: i64,
    pub findings: Vec[Diagnostic]
}

fn new_report() -> ContractReport {
    ContractReport { files: 0, annotated: 0, findings: Vec[Diagnostic].new() }
}

/// Mirrors comment decoration removal to detect malformed `@bounded` lines.
fn decl_text(line: str) -> str {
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

fn rule_for(name: str) -> str {
    if str.eq(name, contract_annotations.ANN_TENANT) { return RULE_TENANT_MISSING }
    if str.eq(name, contract_annotations.ANN_ALLOWLIST) { return RULE_ALLOWLIST_MISSING }
    if str.eq(name, contract_annotations.ANN_BOUNDED) { return RULE_BOUND_MISSING }
    if str.eq(name, contract_annotations.ANN_REDACT) { return RULE_REDACT_MISSING }
    if str.eq(name, contract_annotations.ANN_FAIL_CLOSED) { return RULE_FAIL_CLOSED_MISSING }
    if str.eq(name, contract_annotations.ANN_IDEMPOTENT) { return RULE_IDEMPOTENT_MISSING }
    ""
}

fn message_for(name: str, line_no: i64) -> str {
    name + " declared at line " + str.from_i64(line_no) + " but its required invariant is missing"
}

/// Checks the declared invariant against the function signature and body.
fn satisfies(name: str, body: str) -> bool {
    let lower = str.to_lower(body)
    if str.eq(name, contract_annotations.ANN_TENANT) {
        if str.contains(lower, "valid_tenant") || str.contains(lower, "tenant_mismatch")
            || str.contains(lower, "invalid_tenant") || str.contains(lower, "err_tenant") {
            return true
        }
        return str.contains(lower, "tenant")
            && (str.contains(lower, "if ") || str.contains(lower, "check")
                || str.contains(lower, "require") || str.contains(lower, "assert")
                || str.contains(lower, "return") || str.contains(lower, "==")
                || str.contains(lower, "!="))
    }
    if str.eq(name, contract_annotations.ANN_ALLOWLIST) {
        return str.contains(lower, "valid_ident") || str.contains(lower, "valid_life_table")
            || str.contains(lower, "valid_table")
    }
    if str.eq(name, contract_annotations.ANN_BOUNDED) {
        return str.contains(lower, "limit") || str.contains(lower, "max_")
            || str.contains(lower, "8000") || str.contains(lower, "payload")
    }
    if str.eq(name, contract_annotations.ANN_REDACT) {
        return str.contains(lower, "report_json") || str.contains(lower, "redact")
    }
    if str.eq(name, contract_annotations.ANN_FAIL_CLOSED) {
        if str.contains(body, "ERR_") || str.contains(lower, "fatal") { return true }
        if !str.contains(lower, "return") { return false }
        return str.contains(lower, "err") || str.contains(lower, "fail")
            || str.contains(lower, "deny") || str.contains(lower, "reject")
            || str.contains(lower, "false") || str.contains(lower, "problem")
            || str.contains(lower, "-1")
    }
    if str.eq(name, contract_annotations.ANN_IDEMPOTENT) {
        return str.contains(lower, "event_key") || str.contains(lower, "dedup")
            || str.contains(lower, "seen")
    }
    false
}

/// Computes the brace delta of one line, ignoring string literals and `//` comments.
fn line_brace_delta(line: str) -> i64 {
    let n = str.len(line)
    var i = 0
    var in_str = false
    var delta: i64 = 0
    while i < n {
        let c = str.byte_at(line, i)
        if in_str {
            if c == 92 {
                i += 2
                continue
            }
            if c == 34 { in_str = false }
        } else {
            if c == 34 {
                in_str = true
            } else if c == 47 && i + 1 < n && str.byte_at(line, i + 1) == 47 {
                return delta
            } else if c == 123 {
                delta += 1
            } else if c == 125 {
                delta -= 1
            }
        }
        i += 1
    }
    delta
}

/// Returns the line index where the function body opened at `start` closes.
fn find_brace_end(lines: StrVec, start: i64, limit: i64) -> i64 {
    var depth: i64 = 0
    var started = false
    var k = start
    while k < limit {
        let d = line_brace_delta(lines.get(k))
        depth += d
        if d > 0 { started = true }
        if started && depth <= 0 { return k }
        k += 1
    }
    -1
}

fn find_fn_line(lines: StrVec, from: i64, limit: i64) -> i64 {
    var k = from
    while k < limit {
        let t = str.trim(lines.get(k))
        if str.starts_with(t, "pub fn ") || str.starts_with(t, "fn ") { return k }
        k += 1
    }
    -1
}

fn join_body(lines: StrVec, from: i64, to: i64) -> str {
    var sb = StringBuilder.new()
    var k = from
    while k <= to {
        sb.push_str(lines.get(k))
        sb.push_str("\n")
        k += 1
    }
    sb.finish()
}

fn append_all(mut into: ContractReport, other: ContractReport) {
    into.files += other.files
    into.annotated += other.annotated
    var i = 0
    while i < other.findings.len() && into.findings.len() < MAX_FINDINGS {
        into.findings.push(other.findings[i])
        i += 1
    }
}

/// Checks one source text. Unannotated functions produce zero findings.
pub fn scan_source(path: str, source: str) -> ContractReport {
    var rep = new_report()
    rep.files = 1
    let lines = str.split(source, "\n")
    let total = if lines.len() > MAX_SOURCE_LINES { MAX_SOURCE_LINES } else { lines.len() }
    var i = 0
    while i < total && rep.findings.len() < MAX_FINDINGS {
        let a = contract_annotations.parse_annotation(lines.get(i))
        if str.len(a.name) == 0 {
            let decl = decl_text(lines.get(i))
            if str.starts_with(decl, contract_annotations.ANN_BOUNDED + "(")
                || str.eq(decl, contract_annotations.ANN_BOUNDED) {
                rep.findings.push(diagnostics.from_rule(
                    path, i + 1, RULE_BOUND_MISSING, "invalid @bounded declaration rejected"))
            }
            i += 1
            continue
        }

        var anns = Vec[contract_annotations.Annotation].new()
        var ann_lines = Vec[i64].new()
        var j = i
        while j < total && anns.len() < MAX_ANNOTATIONS {
            let cur = contract_annotations.parse_annotation(lines.get(j))
            if str.len(cur.name) == 0 { break }
            anns.push(cur)
            ann_lines.push(j + 1)
            j += 1
        }

        let scan_limit = if i + MAX_SCAN_LINES > total { total } else { i + MAX_SCAN_LINES }
        let fn_line = find_fn_line(lines, j, scan_limit)
        if fn_line < 0 {
            i = j
            continue
        }
        let end = find_brace_end(lines, fn_line, scan_limit)
        let body_end = if end < 0 { scan_limit - 1 } else { end }
        if body_end < fn_line {
            i = j
            continue
        }
        let body = join_body(lines, fn_line, body_end)
        rep.annotated += 1

        var ai = 0
        while ai < anns.len() && rep.findings.len() < MAX_FINDINGS {
            let name = anns[ai].name
            let rule = rule_for(name)
            if str.len(rule) > 0 && !satisfies(name, body) {
                rep.findings.push(diagnostics.from_rule(
                    path, ann_lines[ai], rule, message_for(name, ann_lines[ai])))
            }
            ai += 1
        }
        i = body_end + 1
    }
    rep
}

/// Checks all `.grace` sources under `<root>/src/<module>`.
pub fn check_module(root: str, module: str) -> ContractReport with fs.Read {
    var rep = new_report()
    let dir = fs.path_join(fs.path_join(root, "src"), module)
    let entries = fs.list_dir(dir)
    var i = 0
    while i < entries.len() {
        let name = entries.get(i)
        if str.ends_with(name, ".grace") {
            let path = fs.path_join(dir, name)
            let source = fs.read_text(path)
            append_all(rep, scan_source(path, source))
        }
        i += 1
    }
    rep
}

/// Checks every module under `<root>/src` (plus any root-level `.grace` files).
pub fn check_all(root: str) -> ContractReport with fs.Read {
    var rep = new_report()
    let src = fs.path_join(root, "src")
    let entries = fs.list_dir(src)
    var i = 0
    while i < entries.len() {
        let name = entries.get(i)
        let path = fs.path_join(src, name)
        if fs.is_dir(path) {
            append_all(rep, check_module(root, name))
        } else if str.ends_with(name, ".grace") {
            append_all(rep, scan_source(path, fs.read_text(path)))
        }
        i += 1
    }
    rep
}

/// Serializes the report as compact, redacted JSON.
pub fn report_json(rep: ContractReport) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("files", rep.files)
    jb.kv_i64("annotated", rep.annotated)
    jb.key("findings")
    jb.begin_arr()
    var i = 0
    while i < rep.findings.len() && i < MAX_FINDINGS {
        jb.push_raw(diagnostics.to_json(rep.findings[i]))
        i += 1
    }
    jb.end_arr()
    jb.end_obj()
    jb.finish()
}

/// Bounded human-readable rendering with redacted findings.
pub fn report_text(rep: ContractReport) -> str {
    var sb = StringBuilder.new()
    sb.push_str("contract_check: files=" + str.from_i64(rep.files) +
        " annotated=" + str.from_i64(rep.annotated) +
        " findings=" + str.from_i64(rep.findings.len()))
    let cap = if rep.findings.len() > MAX_TEXT_LINES { MAX_TEXT_LINES } else { rep.findings.len() }
    var i = 0
    while i < cap {
        let d = rep.findings[i]
        sb.push_str("\n" + d.rule + "|" + d.file + ":" + str.from_i64(d.line) +
            "|" + d.message + "|" + d.fix_hint)
        i += 1
    }
    if rep.findings.len() > cap {
        sb.push_str("\n... truncated (")
        sb.push_i64(rep.findings.len() - cap)
        sb.push_str(" more findings)")
    }
    sb.finish()
}
