//! Shared, redacted execution envelope for the dual-stack thin executor
//! (Unified Data P2, §4.1).
//!
//! Both `data.sqlite_executor` and `data.pg_executor` consume a
//! `data.query_ir.QueryPlan` and return this same `ExecResult`. The envelope
//! carries counts and finding codes only: `report_json` never emits tenant
//! values, bound values, `ids` content, SQL text or free-form detail.
//!
//! Pure value layer: no I/O, no `static mut`, bounded loops. Imports are
//! restricted to `std.*` and `core.error_codes`.

use std.str
use std.json.{JsonBuilder, validate as json_valid}
use core.error_codes

pub const ERR_INVALID_PLAN: str = "exec_invalid_plan"
pub const ERR_DIALECT_MISMATCH: str = "exec_dialect_mismatch"
pub const ERR_BIND_MISMATCH: str = "exec_bind_mismatch"
pub const ERR_INVALID_TENANT: str = "invalid_tenant"
pub const ERR_INVALID_IDENT: str = "invalid_identifier"
pub const ERR_ROW_LIMIT: str = "row_limit_exceeded"
pub const ERR_SQL_CHECK: str = "sql_check_failed"
pub const ERR_EXEC_ERROR: str = "sql_error"

const FATAL_PREFIX: str = "fatal|"
const MAX_FINDINGS_SCAN: i64 = 256

/// One executor outcome. `ids` owns result row identifiers in memory;
/// `findings` carries `fatal|<code>|<detail>` diagnostic rules. Only the
/// curated summary produced by `report_json` is safe to serialize.
pub struct ExecResult {
    pub ok: bool,
    pub dialect: str,
    pub rows: i64,
    pub affected: i64,
    pub count: i64,
    pub ids: StrVec,
    pub code: str,
    pub findings: StrVec,
}

/// Successful execution envelope; takes ownership of `ids`.
pub fn ok_result(dialect: str, rows: i64, affected: i64, count: i64,
    take ids: StrVec) -> ExecResult {
    ExecResult {
        ok: true,
        dialect: str.concat(dialect, ""),
        rows: rows,
        affected: affected,
        count: count,
        ids: ids,
        code: "",
        findings: StrVec.new(),
    }
}

/// Fail-closed envelope with exactly one `fatal|<code>|<detail>` finding.
// @fail_closed
pub fn fail_result(dialect: str, code: str, detail: str) -> ExecResult {
    var findings = StrVec.new()
    findings.push(str.concat(str.concat(FATAL_PREFIX, code), str.concat("|", detail)))
    ExecResult {
        ok: false,
        dialect: str.concat(dialect, ""),
        rows: 0,
        affected: 0,
        count: 0,
        ids: StrVec.new(),
        code: str.concat(code, ""),
        findings: findings,
    }
}

/// First `fatal|` rule code (second `|`-delimited field), or `""`.
pub fn finding_code(res: ExecResult) -> str {
    let n = res.findings.len()
    let cap = if n < MAX_FINDINGS_SCAN { n } else { MAX_FINDINGS_SCAN }
    var i: i64 = 0
    while i < cap {
        let f = res.findings.get(i)
        if str.starts_with(f, FATAL_PREFIX) {
            let sep = str.find_from(f, "|", 6)
            if sep > 6 { return str.slice(f, 6, sep) }
        }
        i += 1
    }
    ""
}

/// HTTP status from the shared registry; unknown codes fail closed to 500.
pub fn http_status(code: str) -> i64 {
    error_codes.http_status(code)
}

/// Redaction policy from the shared registry; unknown codes fail closed to true.
pub fn is_redacted(code: str) -> bool {
    error_codes.is_redacted(code)
}

/// Redacted JSON summary: counts and curated fields only. No tenant value,
/// bound value, `ids` content, SQL text or finding detail is ever emitted.
// @redact
pub fn report_json(take res: ExecResult) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", res.ok)
    jb.kv_str("dialect", res.dialect)
    jb.kv_i64("rows", res.rows)
    jb.kv_i64("affected", res.affected)
    jb.kv_i64("count", res.count)
    jb.kv_str("code", res.code)
    jb.kv_i64("http_status", http_status(res.code))
    jb.kv_bool("redacted", is_redacted(res.code))
    jb.kv_i64("findings", res.findings.len())
    jb.kv_i64("id_count", res.ids.len())
    jb.end_obj()
    let out = jb.finish()
    if json_valid(out) { out } else { "{}" }
}
