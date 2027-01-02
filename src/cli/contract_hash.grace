//! Deterministic contract version locking for AI-facing context (P1-3).
//!
//! `compute(root, grace_version, expected)` derives a pure, content-driven
//! digest from `cli.ai_bundle.scan_all(root)` counts, `core.error_codes.all_errors()`
//! and `<root>/package.grace` version, plus an externally supplied Grace toolchain
//! version. No time, hostname, absolute path or random value enters the digest,
//! so an AI generation step can reject stale API contracts before emitting code.
//! All outputs are bounded, stable and desensitized.

use std.fs
use std.json
use std.json.{JsonBuilder, JsonDoc}
use std.str
use cli.ai_bundle
use cli.diagnostics
use cli.diagnostics.{Diagnostic}
use core.error_codes

pub const VERSION: str = "v1"
pub const UNKNOWN_VERSION: str = "unknown"
pub const RULE_MISMATCH: str = "contract_digest_mismatch"
pub const MISMATCH_HINT: str = "Run gmodu ai-bundle to refresh the AI contract or align the Grace toolchain version, then update the expected digest."

const MAX_PACKAGE_LINES: i64 = 2000
const MAX_VERSION_LEN: i64 = 48
const MAX_FRAGMENT_LEN: i64 = 128
const MAX_FINDINGS: i64 = 40

/// Deterministic contract identity for one repository / toolchain pair.
pub struct ContractDigest {
    pub version: str,
    pub grace_version: str,
    pub package_version: str,
    pub modules: i64,
    pub public_functions: i64,
    pub public_types: i64,
    pub app_routes: i64,
    pub error_codes: i64,
    pub digest: str,
    pub expected: str,
    pub compatible: bool,
    pub findings: Vec[Diagnostic],
}

/// Keeps only safe version token characters; empty or unsafe values become "unknown".
fn normalize_version(raw: str) -> str {
    var sb = StringBuilder.new()
    let s = str.trim(raw)
    var i = 0
    var written: i64 = 0
    while i < str.len(s) && written < MAX_VERSION_LEN {
        let c = str.byte_at(s, i)
        let ok = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
            || c == 46 || c == 95 || c == 45
        if ok {
            sb.push_byte(c)
            written += 1
        }
        i += 1
    }
    let out = str.trim(sb.finish())
    if str.len(out) == 0 { UNKNOWN_VERSION } else { out }
}

/// Bounded, path-free and token-safe rendering for untrusted text fragments.
fn safe_fragment(raw: str, cap: i64) -> str {
    var s = str.trim(raw)
    s = str.replace_all(s, "sk-", "sk-<redacted>")
    s = str.replace_all(s, "\n", " ")
    s = str.replace_all(s, "\r", " ")
    s = str.replace_all(s, "/", "_")
    s = str.replace_all(s, "\\", "_")
    let limit = if cap < 1 { MAX_FRAGMENT_LEN } else if cap > MAX_FRAGMENT_LEN { MAX_FRAGMENT_LEN } else { cap }
    if str.len(s) > limit { s = str.slice(s, 0, limit) }
    str.trim(s)
}

/// Extracts `version: "..."` from `<root>/package.grace`, or "unknown".
pub fn parse_package_version(text: str) -> str {
    let lines = str.lines(text)
    var i = 0
    while i < lines.len() && i < MAX_PACKAGE_LINES {
        let line = str.trim(lines.get(i))
        if !str.starts_with(line, "//") && str.starts_with(line, "version") {
            let colon = str.find(line, ":")
            if colon > 0 {
                let rest = str.trim(str.slice(line, colon + 1, str.len(line)))
                let open = str.find(rest, "\"")
                if open >= 0 {
                    let tail = str.slice(rest, open + 1, str.len(rest))
                    let close = str.find(tail, "\"")
                    if close > 0 {
                        return normalize_version(str.slice(tail, 0, close))
                    }
                }
            }
        }
        i += 1
    }
    UNKNOWN_VERSION
}

/// Reads `<root>/package.grace` when present; missing files fall back to "unknown".
fn read_package_version(root: str) -> str with fs.Read {
    let path = fs.path_join(root, "package.grace")
    if !fs.exists(path) { return UNKNOWN_VERSION }
    parse_package_version(fs.read_text(path))
}

/// Sums the length of a named array across all six module contract JSON objects.
fn count_contract_items(contracts: StrVec, key: str) -> i64 {
    var total: i64 = 0
    var i = 0
    while i < contracts.len() {
        let raw = contracts.get(i)
        if json.validate(raw) {
            let doc = json.parse(raw)
            if doc.path_kind(key) == 5 { total += doc.path_len(key) }
        }
        i += 1
    }
    total
}

/// Pure deterministic digest: counts and normalized versions only.
fn build_digest(modules: i64, functions: i64, types: i64, routes: i64,
    errors: i64, package_version: str, grace_version: str) -> str {
    var sb = StringBuilder.new()
    sb.push_str(VERSION)
    sb.push_str(":")
    sb.push_i64(modules)
    sb.push_str(":")
    sb.push_i64(functions)
    sb.push_str(":")
    sb.push_i64(types)
    sb.push_str(":")
    sb.push_i64(routes)
    sb.push_str(":")
    sb.push_i64(errors)
    sb.push_str(":")
    sb.push_str(normalize_version(package_version))
    sb.push_str(":")
    sb.push_str(normalize_version(grace_version))
    sb.finish()
}

/// Computes the contract digest and checks it against `expected` (empty = no pin).
pub fn compute(root: str, grace_version: str, expected: str) -> ContractDigest with fs.Read {
    let bundle = ai_bundle.scan_all(root)
    let errors = error_codes.all_errors()
    let gv = normalize_version(grace_version)
    let pv = read_package_version(root)
    let want = safe_fragment(expected, MAX_FRAGMENT_LEN)

    let modules = bundle.modules.len()
    let functions = count_contract_items(bundle.contracts, "public_functions")
    let types = count_contract_items(bundle.contracts, "public_types")
    let routes = bundle.app_routes.len()
    let error_count = errors.len()
    let digest = build_digest(modules, functions, types, routes, error_count, pv, gv)

    var findings = Vec[Diagnostic].new()
    let compatible = if str.len(want) == 0 { true } else { str.eq(digest, want) }
    if !compatible {
        var diag = diagnostics.from_rule("", 0, RULE_MISMATCH,
            "contract digest mismatch: expected=" + want + " actual=" + digest)
        diag.fix_hint = MISMATCH_HINT
        findings.push(diag)
    }

    ContractDigest {
        version: VERSION,
        grace_version: gv,
        package_version: pv,
        modules: modules,
        public_functions: functions,
        public_types: types,
        app_routes: routes,
        error_codes: error_count,
        digest: digest,
        expected: want,
        compatible: compatible,
        findings: findings,
    }
}

/// Complete stable JSON rendering of a `ContractDigest`.
pub fn to_json(d: ContractDigest) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("version", d.version)
    jb.kv_str("grace_version", d.grace_version)
    jb.kv_str("package_version", d.package_version)
    jb.kv_i64("modules", d.modules)
    jb.kv_i64("public_functions", d.public_functions)
    jb.kv_i64("public_types", d.public_types)
    jb.kv_i64("app_routes", d.app_routes)
    jb.kv_i64("error_codes", d.error_codes)
    jb.kv_str("digest", d.digest)
    jb.kv_str("expected", d.expected)
    jb.kv_bool("compatible", d.compatible)
    jb.key("findings")
    jb.push_raw(diagnostics.to_json_array(d.findings))
    jb.end_obj()
    jb.finish()
}

/// Bounded, stable, desensitized human-readable summary.
pub fn report_text(d: ContractDigest) -> str {
    var sb = StringBuilder.new()
    sb.push_str("contract_hash: version=" + d.version)
    sb.push_str(" compatible=" + if d.compatible { "true" } else { "false" })
    sb.push_str(" grace_version=" + d.grace_version)
    sb.push_str(" package_version=" + d.package_version)
    sb.push_str(" modules=" + str.from_i64(d.modules))
    sb.push_str(" public_functions=" + str.from_i64(d.public_functions))
    sb.push_str(" public_types=" + str.from_i64(d.public_types))
    sb.push_str(" app_routes=" + str.from_i64(d.app_routes))
    sb.push_str(" error_codes=" + str.from_i64(d.error_codes))
    sb.push_str(" digest=" + d.digest)
    sb.push_str(" expected=" + if str.len(d.expected) == 0 { "-" } else { d.expected })
    let diags = diagnostics.report_text(d.findings, MAX_FINDINGS)
    if str.len(diags) > 0 {
        sb.push_str("\n")
        sb.push_str(diags)
    }
    sb.finish()
}

/// Curated stable JSON report with explicit redaction marker.
pub fn report_json(d: ContractDigest) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("version", d.version)
    jb.kv_str("grace_version", d.grace_version)
    jb.kv_str("package_version", d.package_version)
    jb.kv_i64("modules", d.modules)
    jb.kv_i64("public_functions", d.public_functions)
    jb.kv_i64("public_types", d.public_types)
    jb.kv_i64("app_routes", d.app_routes)
    jb.kv_i64("error_codes", d.error_codes)
    jb.kv_str("digest", d.digest)
    jb.kv_str("expected", d.expected)
    jb.kv_bool("compatible", d.compatible)
    jb.key("findings")
    jb.push_raw(diagnostics.to_json_array(d.findings))
    jb.kv_bool("redacted", true)
    jb.kv_str("status", if d.compatible { "ok" } else { "mismatch" })
    jb.end_obj()
    jb.finish()
}
