//! Single source of truth for gmodu resource budgets (AI-First P1-1).
//!
//! Values are aligned one-for-one with the existing上限 fact table in
//! `docs/AI_FIRST_P1.md` §2 plus the bounded-scanner caps fixed by §3 and §4.1.
//! Pure value catalog only: `core.*` imports `std.*` exclusively, no static
//! mutable state, no I/O, no time or path dependency. All JSON reports are
//! curated and redacted so untrusted rule fields can never leak into output.

use std.str
use std.json.{JsonBuilder}

pub struct BudgetRule {
    pub name: str,
    pub max_value: i64,
    pub unit: str,
    pub source: str,
    pub rationale: str,
}

fn mk(take name: str, max_value: i64, take unit: str, take source: str,
    take rationale: str) -> BudgetRule {
    BudgetRule {
        name: name,
        max_value: max_value,
        unit: unit,
        source: source,
        rationale: rationale,
    }
}

/// Deterministic catalog of every budget, aligned with the §2 fact table.
pub fn all_budgets() -> Vec[BudgetRule] {
    var out = Vec[BudgetRule].new()
    out.push(mk("STATIC_SLOTS", 27, "slots", "runtime.guardrails",
        "Controlled single-worker static mutable slot capacity."))
    out.push(mk("MAX_SAFE_WORKERS", 1, "workers", "runtime.guardrails",
        "Only one worker may run so static mutable state stays race-free."))
    out.push(mk("PAGE_LIMIT", 200, "rows", "data.sqlx",
        "Upper bound on SQL page size before query execution."))
    out.push(mk("LIMIT_MAX", 200, "rows", "data.pg_life_executor",
        "Upper bound on lifecycle row limit."))
    out.push(mk("WS_ENVELOPE", 8192, "bytes", "api.ws_protocol",
        "Maximum WebSocket protocol envelope size."))
    out.push(mk("HANDSHAKE_BYTES", 8192, "bytes", "api.ws",
        "Maximum buffered bytes during a WebSocket handshake."))
    out.push(mk("PG_NOTIFY_PAYLOAD", 8000, "bytes", "data.pg_events",
        "PostgreSQL NOTIFY payload cap, below the 8000-byte wire limit."))
    out.push(mk("BINARY_FRAME", 8000, "bytes", "api.ws_binary",
        "Maximum binary frame payload length."))
    out.push(mk("MAX_PAYLOAD", 8000, "bytes", "runtime.fanout_driver",
        "Fanout payload cap aligned with data.pg_events.publish."))
    out.push(mk("HTTP_MAX_BODY", 1048576, "bytes", "api.router.g_max_body",
        "Maximum buffered HTTP request body."))
    out.push(mk("HTTP_RESPONSE_BYTES", 65536, "bytes", "ai.adapter_executor",
        "Maximum adapter HTTP response bytes retained."))
    out.push(mk("DEFAULT_MAX_CONNS", 8, "connections", "data.pg_store",
        "Default PostgreSQL pool connection cap."))
    out.push(mk("DEFAULT_MAX_SESSIONS", 256, "sessions", "api.ws_hub",
        "Default WebSocket hub session cap."))
    out.push(mk("MAX_CHANGED", 32, "files", "cli.verify_cmd",
        "Maximum changed files accepted per targeted verification."))
    out.push(mk("MAX_DIAGNOSTICS", 200, "findings", "cli.verify_cmd",
        "Maximum diagnostics retained per report."))
    out.push(mk("MAX_LINES_PER_FILE", 2000, "lines", "cli.verify_cmd",
        "Maximum source lines read per scanned file."))
    out.push(mk("MAX_TEXT_LINES", 40, "lines", "cli.diagnostics",
        "Maximum human-readable diagnostic lines rendered."))
    out.push(mk("MAX_MESSAGE_LEN", 240, "chars", "cli.diagnostics",
        "Maximum redacted diagnostic message length."))
    out.push(mk("MAX_RATE_BPS", 10000, "bps", "core.life_primitives",
        "Maximum rate limit in basis points."))
    out.push(mk("MAX_TENANT_LEN", 64, "chars", "core.life_primitives",
        "Maximum tenant identifier length."))
    out.push(mk("MAX_IDENT_LEN", 64, "chars", "data.sqlx",
        "Maximum SQL identifier length."))
    out.push(mk("MAX_SCAN_FILES", 1000, "files", "docs/AI_FIRST_P1.md:3",
        "Maximum source files visited by a bounded directory scan."))
    out.push(mk("MAX_GROWTH_FINDINGS", 5, "findings", "docs/AI_FIRST_P1.md:4.1",
        "Maximum unbounded-growth advisories reported per file."))
    out
}

/// Looks up a canonical budget upper bound; returns -1 for unknown names.
pub fn get(name: str) -> i64 {
    let items = all_budgets()
    var i: i64 = 0
    while i < items.len() {
        if str.eq(items[i].name, name) { return items[i].max_value }
        i += 1
    }
    -1
}

/// Fail-closed bound validation: unknown name, negative value or over-limit
/// value all return false.
pub fn validate(name: str, value: i64) -> bool {
    if value < 0 { return false }
    let max = get(name)
    if max < 0 { return false }
    value <= max
}

fn miss() -> BudgetRule {
    mk("", -1, "", "", "")
}

fn canonical(name: str) -> BudgetRule {
    let items = all_budgets()
    var i: i64 = 0
    while i < items.len() {
        if str.eq(items[i].name, name) { return items[i] }
        i += 1
    }
    miss()
}

/// Deterministic, redacted JSON catalog of the complete budget table.
pub fn catalog_json() -> str {
    let items = all_budgets()
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("count", items.len())
    jb.key("budgets")
    jb.begin_arr()
    var i: i64 = 0
    while i < items.len() {
        let r = items[i]
        jb.begin_obj()
        jb.kv_str("name", r.name)
        jb.kv_i64("max_value", r.max_value)
        jb.kv_str("unit", r.unit)
        jb.kv_str("source", r.source)
        jb.kv_str("rationale", r.rationale)
        jb.end_obj()
        i += 1
    }
    jb.end_arr()
    jb.end_obj()
    jb.finish()
}

/// Redacted JSON for one rule; untrusted input is canonicalized by name so
/// caller-supplied text never leaks into reports.
pub fn report_json(rule: BudgetRule) -> str {
    let r = canonical(rule.name)
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("name", r.name)
    jb.kv_i64("max_value", r.max_value)
    jb.kv_str("unit", r.unit)
    jb.kv_str("source", r.source)
    jb.kv_str("rationale", r.rationale)
    jb.end_obj()
    jb.finish()
}

/// Checks duplicate names, non-positive bounds, and empty metadata.
/// Returns zero findings for the shipped catalog.
pub fn validate_catalog() -> StrVec {
    var findings = StrVec.new()
    let items = all_budgets()
    var i: i64 = 0
    while i < items.len() {
        let r = items[i]
        if str.len(str.trim(r.name)) == 0 {
            findings.push("empty_name")
        }
        if r.max_value <= 0 {
            findings.push("non_positive_value:" + r.name)
        }
        if str.len(str.trim(r.unit)) == 0 {
            findings.push("empty_unit:" + r.name)
        }
        if str.len(str.trim(r.source)) == 0 {
            findings.push("empty_source:" + r.name)
        }
        if str.len(str.trim(r.rationale)) == 0 {
            findings.push("empty_rationale:" + r.name)
        }
        var j: i64 = 0
        while j < i {
            if str.eq(items[j].name, r.name) {
                findings.push("duplicate_name:" + r.name)
            }
            j += 1
        }
        i += 1
    }
    findings
}
