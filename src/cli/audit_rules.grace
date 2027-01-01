//! Offline multi-tenant, route-permission and response-exposure audit rules.
//!
//! Pure in-memory text scanner (no I/O) aligned with zmodu's b32/b33/b34/b35
//! gates: b32 blocks id-only SQL on tenant-scoped tables, while b33/b34/b35
//! emit non-blocking advisories. Inline or preceding-line annotations
//! (`// audit: ignore`, `// audit: ignore b32`, `// audit: ignore 32`,
//! `// tenant: global`) opt a line out of the corresponding rule.

use std.str
use std.json.{JsonBuilder}

pub const RULE_B32: str = "b32"
pub const RULE_B33: str = "b33"
pub const RULE_B34: str = "b34"
pub const RULE_B35: str = "b35"
pub const SEVERITY_BLOCKER: str = "blocker"
pub const SEVERITY_ADVISORY: str = "advisory"

const MARKER_AUDIT_IGNORE: str = "// audit: ignore"
const MARKER_TENANT_GLOBAL: str = "// tenant: global"

pub struct AuditFinding {
    pub file: str,
    pub line: i64,
    pub rule: str,
    pub severity: str,
    pub message: str,
}

pub struct AuditReport {
    pub checked: i64,
    pub findings: Vec[AuditFinding],
    pub blockers: i64,
    pub advisories: i64,
}

fn copy_str(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s))
    sb.push_str(s)
    sb.finish()
}

fn slice_str(s: str, start: i64, end: i64) -> str {
    var sb = StringBuilder.new()
    sb.push_slice(s, start, end)
    sb.finish()
}

fn is_digit(c: i64) -> bool {
    c >= 48 && c <= 57
}

fn is_alnum(c: i64) -> bool {
    (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
}

/// Normalizes a rule token (`B32`, `b32`, `32`) to its bare digits.
fn norm_rule(raw: str) -> str {
    let low = str.to_lower(str.trim(raw))
    var start: i64 = 0
    var end: i64 = str.len(low)
    while start < end && !is_alnum(str.byte_at(low, start)) { start += 1 }
    while end > start && !is_alnum(str.byte_at(low, end - 1)) { end -= 1 }
    if end <= start { return "" }
    if str.byte_at(low, start) == 98 && start + 1 < end && is_digit(str.byte_at(low, start + 1)) {
        start += 1
    }
    slice_str(low, start, end)
}

/// Returns true when `line` opts out of `rule` (case-insensitive; rule may
/// carry a `b` prefix). A bare `// audit: ignore` ignores every rule;
/// `// tenant: global` only exempts `b32`.
pub fn is_ignored(line: str, rule: str) -> bool {
    let low = str.to_lower(line)
    let want = norm_rule(rule)
    if str.contains(low, MARKER_TENANT_GLOBAL) && str.eq(want, "32") { return true }
    let pos = str.find(low, MARKER_AUDIT_IGNORE)
    if pos < 0 { return false }
    let after = slice_str(low, pos + str.len(MARKER_AUDIT_IGNORE), str.len(low))
    let end = str.find(after, "//")
    let body = if end < 0 { after } else { slice_str(after, 0, end) }
    let words = str.split(body, " ")
    var saw_rule = false
    var i: i64 = 0
    while i < words.len() {
        let parts = str.split(words.get(i), ",")
        var j: i64 = 0
        while j < parts.len() {
            let tok = norm_rule(parts.get(j))
            if str.len(tok) > 0 {
                saw_rule = true
                if str.eq(tok, "all") || str.eq(tok, want) { return true }
            }
            j += 1
        }
        i += 1
    }
    !saw_rule
}

fn has_sql_verb(upper: str) -> bool {
    str.contains(upper, "\"SELECT ") || str.contains(upper, "\"UPDATE ")
        || str.contains(upper, "\"DELETE ")
}

fn is_by_id_without_tenant(upper: str) -> bool {
    // Framework-internal gmodu_* metadata tables have no tenant column.
    if str.contains(upper, "GMODU_") { return false }
    if !has_sql_verb(upper) || str.contains(upper, "TENANT") { return false }
    if !str.contains(upper, "WHERE ") { return false }
    str.contains(upper, "WHERE ID") || str.contains(upper, " ID =")
        || str.contains(upper, " ID=") || str.contains(upper, " ID IN")
}

fn has_tenant_fallback(low: str) -> bool {
    (str.contains(low, "gettenantid") || str.contains(low, "tenant_id"))
        && (str.contains(low, "catch 1") || str.contains(low, "orelse 1")
            || str.contains(low, "return 1") || str.contains(low, "?? 1"))
}

fn jwt_route_missing_permission(line: str, next_line: str) -> bool {
    if !str.contains(line, "RouteSpec.new") { return false }
    if !str.contains(line, "AUTH_JWT") && !str.contains(line, "\"jwt\"")
        && !str.contains(line, "'jwt'") {
        return false
    }
    if str.contains(line, "permission") { return false }
    !str.contains(next_line, ".permission = \"\"")
}

fn response_exposes_entity_field(low: str) -> bool {
    str.contains(low, "response.json")
        && (str.contains(low, "password_hash") || str.contains(low, "secret")
            || str.contains(low, "token") || str.contains(low, "private_key"))
}

fn push_finding(mut findings: Vec[AuditFinding], path: str, line_no: i64, rule: str,
                severity: str, message: str) {
    findings.push(AuditFinding {
        file: copy_str(path),
        line: line_no,
        rule: copy_str(rule),
        severity: copy_str(severity),
        message: copy_str(message),
    })
}

/// Scans `source` line by line (1-based line numbers). Comment lines are
/// skipped, but ignore markers in a comment apply to the next code line.
/// `checked` counts every scanned line.
pub fn scan_source(path: str, source: str) -> AuditReport {
    let lines = str.lines(source)
    var findings = Vec[AuditFinding].new()
    var blockers: i64 = 0
    var advisories: i64 = 0
    var pending_comment: str = ""
    var li: i64 = 0
    while li < lines.len() {
        let line = lines.get(li)
        let line_no = li + 1
        let trimmed = str.trim(line)
        if str.starts_with(trimmed, "//") {
            let low = str.to_lower(line)
            if str.contains(low, MARKER_AUDIT_IGNORE) || str.contains(low, MARKER_TENANT_GLOBAL) {
                pending_comment = copy_str(line)
            } else {
                pending_comment = ""
            }
            li += 1
            continue
        }
        let active_comment = copy_str(pending_comment)
        pending_comment = ""
        let next_line = if li + 1 < lines.len() { lines.get(li + 1) } else { "" }
        let low = str.to_lower(line)
        let upper = str.to_upper(line)

        var sql_text = line
        var combined = false
        if has_sql_verb(upper) && !str.contains(upper, "WHERE ")
            && !str.starts_with(str.trim(next_line), "//") {
            sql_text = line + " " + next_line
            combined = true
        }
        let sql_upper = str.to_upper(sql_text)
        let ignored32 = is_ignored(active_comment, RULE_B32)
            || is_ignored(line, RULE_B32)
            || (combined && is_ignored(next_line, RULE_B32))
        if is_by_id_without_tenant(sql_upper) && !ignored32 {
            push_finding(findings, path, line_no, RULE_B32, SEVERITY_BLOCKER,
                "b32: tenant-scoped id SQL without tenant predicate")
            blockers += 1
        }
        if has_tenant_fallback(low)
            && !is_ignored(active_comment, RULE_B33) && !is_ignored(line, RULE_B33) {
            push_finding(findings, path, line_no, RULE_B33, SEVERITY_ADVISORY,
                "b33: hardcoded default tenant fallback in tenant resolution")
            advisories += 1
        }
        if jwt_route_missing_permission(line, next_line)
            && !is_ignored(active_comment, RULE_B34) && !is_ignored(line, RULE_B34) {
            push_finding(findings, path, line_no, RULE_B34, SEVERITY_ADVISORY,
                "b34: jwt route without explicit permission")
            advisories += 1
        }
        if response_exposes_entity_field(low)
            && !is_ignored(active_comment, RULE_B35) && !is_ignored(line, RULE_B35) {
            push_finding(findings, path, line_no, RULE_B35, SEVERITY_ADVISORY,
                "b35: response JSON may expose a sensitive entity field")
            advisories += 1
        }
        li += 1
    }
    AuditReport {
        checked: lines.len(),
        findings: findings,
        blockers: blockers,
        advisories: advisories,
    }
}

/// Combines independent per-file reports into one aggregate report.
pub fn merge_reports(reports: Vec[AuditReport]) -> AuditReport {
    var findings = Vec[AuditFinding].new()
    var checked: i64 = 0
    var blockers: i64 = 0
    var advisories: i64 = 0
    var i: i64 = 0
    while i < reports.len() {
        let r = reports[i]
        checked += r.checked
        blockers += r.blockers
        advisories += r.advisories
        var j: i64 = 0
        while j < r.findings.len() {
            let f = r.findings[j]
            findings.push(AuditFinding {
                file: copy_str(f.file),
                line: f.line,
                rule: copy_str(f.rule),
                severity: copy_str(f.severity),
                message: copy_str(f.message),
            })
            j += 1
        }
        i += 1
    }
    AuditReport {
        checked: checked,
        findings: findings,
        blockers: blockers,
        advisories: advisories,
    }
}

/// Serializes `{"checked":N,"blockers":N,"advisories":N,"findings":[...]}`.
pub fn report_json(report: AuditReport) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("checked", report.checked)
    jb.kv_i64("blockers", report.blockers)
    jb.kv_i64("advisories", report.advisories)
    jb.key("findings")
    jb.begin_arr()
    var i: i64 = 0
    while i < report.findings.len() {
        let f = report.findings[i]
        jb.begin_obj()
        jb.kv_str("file", f.file)
        jb.kv_i64("line", f.line)
        jb.kv_str("rule", f.rule)
        jb.kv_str("severity", f.severity)
        jb.kv_str("message", f.message)
        jb.end_obj()
        i += 1
    }
    jb.end_arr()
    jb.end_obj()
    jb.finish()
}

/// Renders at most `max_findings` findings as lines, with `... and N more`
/// when the report contains additional findings.
pub fn report_text(report: AuditReport, max_findings: i64) -> str {
    var sb = StringBuilder.new()
    var shown: i64 = 0
    var i: i64 = 0
    while i < report.findings.len() && shown < max_findings {
        let f = report.findings[i]
        if shown > 0 { sb.push_str("\n") }
        sb.push_str("[")
        sb.push_str(f.severity)
        sb.push_str("] ")
        sb.push_str(f.rule)
        sb.push_str(" ")
        sb.push_str(f.file)
        sb.push_str(":")
        sb.push_i64(f.line)
        sb.push_str(" ")
        sb.push_str(f.message)
        shown += 1
        i += 1
    }
    let extra = report.findings.len() - shown
    if extra > 0 {
        if shown > 0 { sb.push_str("\n") }
        sb.push_str("... and ")
        sb.push_i64(extra)
        sb.push_str(" more")
    }
    sb.finish()
}
