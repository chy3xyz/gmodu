//! Machine-readable fail-closed property catalog and test generator (AI-First P2-2).
//!
//! Six canonical properties (PROP-01..PROP-06) describe the invariants that
//! historically failed under AI-assisted edits: tenant isolation, quota,
//! idempotency, payload bounds, authorization and control-character redaction.
//! `generate_for` matches source keywords but emits only generic assertions
//! against real pure functions in `core.error_codes`, `core.budget`,
//! `core.contract_annotations` and `cli.diagnostics`, never guessing private
//! signatures of the changed module. Every rendered suite compiles directly
//! with `grace test --checked-arith`, contains no `static mut`, no dynamic SQL
//! and no unredacted secrets.

use std.fs
use std.json.{JsonBuilder}
use std.str
use cli.diagnostics
use cli.diagnostics.{Diagnostic}

pub const MAX_FILES: i64 = 32
pub const MAX_CASES: i64 = 200
pub const MAX_SOURCE_LINES: i64 = 2000
pub const DEFAULT_APP: str = "default"

pub struct PropertyDoc {
    pub id: str,
    pub category: str,
    pub invariant: str,
    pub bad_example: str,
    pub good_example: str,
    pub rule: str,
}

pub struct PropertyCase {
    pub id: str,
    pub category: str,
    pub target: str,
    pub rule: str,
    pub body: str,
}

pub struct PropertySuite {
    pub files: i64,
    pub cases: Vec[PropertyCase],
    pub findings: Vec[Diagnostic],
}

fn is_alnum(c: i64) -> bool {
    (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
}

/// Bounds, strips control bytes and redacts `sk-` key literals before reporting.
fn redact(raw: str, cap: i64) -> str {
    let limit = if cap < 1 { 80 } else if cap > 400 { 400 } else { cap }
    let trimmed = str.trim(raw)
    let s = if str.len(trimmed) > limit { str.slice(trimmed, 0, limit) } else { trimmed }
    var sb = StringBuilder.new()
    var i = 0
    while i < str.len(s) {
        let c = str.byte_at(s, i)
        if c < 32 {
            sb.push_str("?")
            i += 1
        } else if c == 115 && i + 3 <= str.len(s)
            && str.byte_at(s, i + 1) == 107 && str.byte_at(s, i + 2) == 45 {
            var j = i + 3
            var alnum = 0
            while j < str.len(s) && is_alnum(str.byte_at(s, j)) {
                alnum += 1
                j += 1
            }
            if alnum >= 12 {
                sb.push_str("sk-<redacted>")
                i = j
            } else {
                sb.push_byte(c)
                i += 1
            }
        } else {
            sb.push_byte(c)
            i += 1
        }
    }
    sb.finish()
}

/// Keeps keyword scanning bounded to MAX_SOURCE_LINES lines.
fn bounded_lines(source: str) -> str {
    let lines = str.split(source, "\n")
    let n = if lines.len() > MAX_SOURCE_LINES { MAX_SOURCE_LINES } else { lines.len() }
    var sb = StringBuilder.new()
    var i = 0
    while i < n {
        if i > 0 { sb.push_str("\n") }
        sb.push_str(lines.get(i))
        i += 1
    }
    sb.finish()
}

fn mk_doc(take id: str, take category: str, take invariant: str,
    take bad_example: str, take good_example: str, take rule: str) -> PropertyDoc {
    PropertyDoc {
        id: id,
        category: category,
        invariant: invariant,
        bad_example: bad_example,
        good_example: good_example,
        rule: rule,
    }
}

/// Canonical six-class fail-closed property catalog, aligned with docs/AI_FIRST_P2.md 4.2.
pub fn all_properties() -> Vec[PropertyDoc] {
    var out = Vec[PropertyDoc].new()
    out.push(mk_doc("PROP-01", "tenant",
        "Illegal or empty tenant must fail closed; never fall back to a default tenant.",
        "id-only lookup without a tenant_id predicate or a default tenant fallback",
        "compare the authenticated tenant claim and return 403 tenant_mismatch on absence",
        "b32"))
    out.push(mk_doc("PROP-02", "quota",
        "Over-limit deduction must be rejected without mutating state.",
        "deduct units even when the requested amount exceeds the referenced budget bound",
        "validate against core.budget before mutating state and reject excess units",
        "resource_budget"))
    out.push(mk_doc("PROP-03", "idempotency",
        "Repeated event keys must not be counted twice.",
        "process the same event_key twice and increment the balance on each delivery",
        "declare @idempotent and deduplicate by event_key so delivery applies once",
        "contract_idempotent"))
    out.push(mk_doc("PROP-04", "payload",
        "Oversized payload must be rejected within core.budget limits.",
        "accept a WS_ENVELOPE payload of 8193 bytes",
        "reject payloads above core.budget max WS_ENVELOPE (8192 bytes)",
        "budget_ws_envelope"))
    out.push(mk_doc("PROP-05", "authorization",
        "Missing permission or module flag must return 403 without leaking the resource.",
        "serve a protected resource when permission or scope is missing",
        "require verified scope and return 403 scope_forbidden or 401 unauthenticated",
        "b34"))
    out.push(mk_doc("PROP-06", "control_chars",
        "Control characters and injection strings must be rejected or escaped and reports redacted.",
        "echo raw control bytes or secret material into a diagnostic report",
        "emit redacted diagnostics via cli.diagnostics.from_rule and keep secrets out of reports",
        "control_chars_redacted"))
    out
}

/// Redacted, machine-readable JSON catalog of all six properties.
pub fn catalog_json() -> str {
    let docs = all_properties()
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("count", docs.len())
    jb.key("properties")
    jb.begin_arr()
    var i = 0
    while i < docs.len() {
        let d = docs[i]
        jb.begin_obj()
        jb.kv_str("id", redact(d.id, 32))
        jb.kv_str("category", redact(d.category, 32))
        jb.kv_str("invariant", redact(d.invariant, 240))
        jb.kv_str("bad_example", redact(d.bad_example, 240))
        jb.kv_str("good_example", redact(d.good_example, 240))
        jb.kv_str("rule", redact(d.rule, 64))
        jb.end_obj()
        i += 1
    }
    jb.end_arr()
    jb.end_obj()
    jb.finish()
}

fn matches_keyword(category: str, lower_source: str) -> bool {
    if str.eq(category, "tenant") { return str.contains(lower_source, "tenant") }
    if str.eq(category, "quota") {
        return str.contains(lower_source, "limit") || str.contains(lower_source, "units")
    }
    if str.eq(category, "idempotency") { return str.contains(lower_source, "event_key") }
    if str.eq(category, "payload") {
        return str.contains(lower_source, "payload") || str.contains(lower_source, "envelope")
    }
    if str.eq(category, "authorization") {
        return str.contains(lower_source, "permission") || str.contains(lower_source, "scope")
    }
    if str.eq(category, "control_chars") {
        return str.contains(lower_source, "deny_topics") || str.contains(lower_source, "control")
    }
    false
}

/// Generic compilable assertions against real pure functions; no private
/// signatures of the changed module are ever assumed.
fn body_for(id: str) -> str {
    if str.eq(id, "PROP-01") {
        return "    assert error_codes.http_status(\"tenant_mismatch\") == 403\n" +
            "    assert error_codes.valid_code(\"tenant_mismatch\")\n" +
            "    assert budget.validate(\"MAX_TENANT_LEN\", 64)\n" +
            "    assert !budget.validate(\"MAX_TENANT_LEN\", 65)"
    }
    if str.eq(id, "PROP-02") {
        return "    assert !budget.validate(\"PAGE_LIMIT\", 201)\n" +
            "    assert budget.validate(\"PAGE_LIMIT\", 200)\n" +
            "    assert budget.validate(\"PAGE_LIMIT\", 0)\n" +
            "    assert !budget.validate(\"PAGE_LIMIT\", -1)"
    }
    if str.eq(id, "PROP-03") {
        return "    let p03 = contract_annotations.parse_annotation(\"@idempotent\")\n" +
            "    assert str.eq(p03.name, contract_annotations.ANN_IDEMPOTENT)\n" +
            "    assert contract_annotations.valid_annotation(p03)\n" +
            "    assert !contract_annotations.valid_annotation(contract_annotations.parse_annotation(\"@unknown\"))"
    }
    if str.eq(id, "PROP-04") {
        return "    assert !budget.validate(\"WS_ENVELOPE\", 8193)\n" +
            "    assert budget.validate(\"WS_ENVELOPE\", 8192)\n" +
            "    assert !budget.validate(\"PG_NOTIFY_PAYLOAD\", 8001)\n" +
            "    assert budget.validate(\"PG_NOTIFY_PAYLOAD\", 8000)"
    }
    if str.eq(id, "PROP-05") {
        return "    assert error_codes.http_status(\"scope_forbidden\") == 403\n" +
            "    assert error_codes.http_status(\"unauthenticated\") == 401\n" +
            "    assert error_codes.valid_code(\"scope_forbidden\")"
    }
    if str.eq(id, "PROP-06") {
        return "    assert error_codes.is_redacted(\"llm_guard_deny\")\n" +
            "    assert !error_codes.is_redacted(\"tenant_mismatch\")\n" +
            "    let p06 = diagnostics.from_rule(\"probe.grace\", 1, \"b32\", \"raw d00d\") // gmodu:harden-ignore // audit: ignore b32\n" +
            "    assert str.eq(p06.severity, diagnostics.SEVERITY_BLOCKER)\n" +
            "    assert str.contains(p06.fix_hint, \"tenant_id\")\n" +
            "    assert str.len(p06.message) > 0"
    }
    ""
}

/// Selects matching properties by source feature keywords and attaches a
/// generic fail-closed assertion body.
pub fn generate_for(path: str, source: str) -> Vec[PropertyCase] {
    var out = Vec[PropertyCase].new()
    let lower = str.to_lower(bounded_lines(source))
    let target = redact(path, 180)
    let docs = all_properties()
    var i = 0
    while i < docs.len() {
        let d = docs[i]
        if matches_keyword(d.category, lower) {
            let body = body_for(d.id)
            if str.len(body) > 0 {
                out.push(PropertyCase {
                    id: d.id,
                    category: d.category,
                    target: target,
                    rule: d.rule,
                    body: body,
                })
            }
        }
        i += 1
    }
    out
}

fn safe_join(root: str, path: str) -> str {
    if str.len(path) == 0 || str.contains(path, "..") { return "" }
    let clean = redact(path, 240)
    if str.starts_with(clean, "/") { return clean }
    let norm = if str.starts_with(clean, "./") {
        str.slice(clean, 2, str.len(clean))
    } else {
        clean
    }
    let base = redact(root, 200)
    if str.len(base) == 0 {
        var sb = StringBuilder.new()
        sb.push_str(norm)
        return sb.finish()
    }
    fs.path_join(base, norm)
}

/// Bounded suite construction for the changed `.grace` files.
pub fn build_suite(root: str, changed: StrVec) -> PropertySuite with fs.Read {
    var suite = PropertySuite {
        files: 0,
        cases: Vec[PropertyCase].new(),
        findings: Vec[Diagnostic].new(),
    }
    if changed.len() == 0 {
        suite.findings.push(diagnostics.from_rule(redact(root, 180), 1, "missing_changed_files",
            "changed file list is empty; fail closed without generated property cases"))
        return suite
    }
    let max_files = if changed.len() > MAX_FILES { MAX_FILES } else { changed.len() }
    var truncated_cases = false
    var i = 0
    while i < max_files {
        let path = redact(str.trim(changed.get(i)), 180)
        if str.ends_with(path, ".grace") {
            let full = safe_join(root, path)
            if str.len(full) == 0 {
                suite.findings.push(diagnostics.new(path, 0, "unsafe_changed_path",
                    diagnostics.SEVERITY_ADVISORY, "unsafe changed path skipped", "", ""))
            } else if !fs.exists(full) {
                suite.findings.push(diagnostics.new(path, 0, "missing_changed_file",
                    diagnostics.SEVERITY_ADVISORY, "changed .grace file not found; skipped", "", ""))
            } else {
                let source = bounded_lines(fs.read_text(full))
                let found = generate_for(path, source)
                var j = 0
                while j < found.len() && suite.cases.len() < MAX_CASES {
                    suite.cases.push(found[j])
                    j += 1
                }
                if j < found.len() { truncated_cases = true }
                suite.files += 1
            }
        }
        i += 1
    }
    if changed.len() > MAX_FILES {
        suite.findings.push(diagnostics.new(redact(root, 180), 0, "max_files_truncated",
            diagnostics.SEVERITY_ADVISORY, "changed file list exceeded MAX_FILES (32); truncated", "", ""))
    }
    if truncated_cases {
        suite.findings.push(diagnostics.new(redact(root, 180), 0, "max_cases_truncated",
            diagnostics.SEVERITY_ADVISORY, "generated cases exceeded MAX_CASES (200); truncated", "", ""))
    }
    suite
}

/// Renders a deduplicated, directly runnable `grace test --checked-arith` file.
pub fn render_suite(suite: PropertySuite) -> str {
    var sb = StringBuilder.new()
    sb.push_str("// Generated by cli.property_tests (AI-First P2-2). Do not edit by hand.\n")
    sb.push_str("// gmodu:harden-ignore // audit: ignore b32\n")
    sb.push_str("use std.str\n")
    sb.push_str("use src.core.budget\n")
    sb.push_str("use src.core.error_codes\n")
    sb.push_str("use src.core.contract_annotations\n")
    sb.push_str("use src.cli.diagnostics\n")
    sb.push_str("\n")
    var seen = StrVec.new()
    var i = 0
    while i < suite.cases.len() {
        let c = suite.cases[i]
        var dup = false
        var k = 0
        while k < seen.len() {
            if str.eq(seen.get(k), c.id) { dup = true }
            k += 1
        }
        if !dup {
            seen.push(c.id)
            let title = redact(c.id, 32) + " " + redact(c.category, 32) + " fail-closed"
            sb.push_str("// target: " + redact(c.target, 180) + " | rule: " + redact(c.rule, 48) + "\n")
            sb.push_str("test \"" + title + "\" {\n")
            sb.push_str(c.body)
            sb.push_str("\n}\n\n")
        }
        i += 1
    }
    if seen.len() == 0 {
        sb.push_str("test \"PROP-00 no_properties_generated\" {\n")
        sb.push_str("    assert false // fail-closed: no property cases generated\n")
        sb.push_str("}\n")
    }
    sb.finish()
}

fn app_from_suite(suite: PropertySuite) -> str {
    var base = ""
    if suite.cases.len() > 0 {
        let t = suite.cases[0].target
        var start = 0
        var i = 0
        while i < str.len(t) {
            if str.byte_at(t, i) == 47 { start = i + 1 }
            i += 1
        }
        let file = str.slice(t, start, str.len(t))
        if str.ends_with(file, ".grace") && str.len(file) >= 6 {
            base = str.slice(file, 0, str.len(file) - 6)
        } else {
            base = file
        }
    }
    var sb = StringBuilder.new()
    var i = 0
    while i < str.len(base) && i < 48 {
        let c = str.byte_at(base, i)
        let ok = (c >= 48 && c <= 57) || (c >= 65 && c <= 90)
            || (c >= 97 && c <= 122) || c == 95
        if ok { sb.push_byte(c) }
        i += 1
    }
    let clean = sb.finish()
    if str.len(clean) == 0 { return DEFAULT_APP }
    clean
}

/// Writes `<out_dir>/<app_or_default>_property_tests.grace` with path sanitization.
pub fn write_suite(suite: PropertySuite, out_dir: str) -> str with fs.Read + fs.Write {
    let dir = redact(str.trim(out_dir), 200)
    if str.len(dir) == 0 || str.contains(dir, "..") {
        return "error|unsafe_out_dir|" + dir
    }
    if !fs.exists(dir) {
        if !fs.mkdir_all(dir) { return "error|mkdir_failed|" + dir }
    }
    let full = fs.path_join(dir, app_from_suite(suite) + "_property_tests.grace")
    if !fs.write_text(full, render_suite(suite)) {
        return "error|write_failed|" + redact(full, 220)
    }
    redact(full, 220)
}

/// Bounded, desensitized JSON report for a generated suite.
pub fn report_json(suite: PropertySuite) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("files", suite.files)
    jb.kv_i64("cases", suite.cases.len())
    jb.kv_i64("findings", suite.findings.len())
    jb.key("cases_detail")
    jb.begin_arr()
    var i = 0
    while i < suite.cases.len() {
        let c = suite.cases[i]
        jb.begin_obj()
        jb.kv_str("id", redact(c.id, 32))
        jb.kv_str("category", redact(c.category, 32))
        jb.kv_str("target", redact(c.target, 180))
        jb.kv_str("rule", redact(c.rule, 64))
        jb.end_obj()
        i += 1
    }
    jb.end_arr()
    jb.key("diagnostics")
    jb.push_raw(diagnostics.report_json(suite.findings))
    jb.end_obj()
    jb.finish()
}
