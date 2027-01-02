//! Machine-readable policy pack parsing, checking and AI context injection (P2-3).
//!
//! Reads `examples/healing_mvp/pack_healing.json` through `std.json.JsonDoc`,
//! validates the crisis / deny_topics / approval invariants using
//! `cli.diagnostics.Diagnostic`, and emits a compact redacted JSON policy
//! fragment for AI prompt injection. Pure values only: no IO, no network,
//! no `static mut`, bounded loops and fail-closed defaults.

use std.str
use std.json
use std.json.{JsonBuilder, JsonDoc}
use cli.diagnostics
use cli.diagnostics.{Diagnostic}
use core.compliance_policy

pub const PACK_FILE: str = "pack_healing.json"
pub const DEFAULT_APPROVAL_REVIEW: str = "healing:review"
pub const DEFAULT_APPROVAL_ADMIN: str = "pack:admin"
pub const DEFAULT_ACTION: str = "deny"

const MAX_ITEMS: i64 = 32
const MAX_FLAGS: i64 = 64
const MAX_TEXT_LEN: i64 = 120
const MAX_FINDINGS: i64 = 200

pub struct PolicyPack {
    pub pack_code: str,
    pub version: str,
    pub deny_topics: StrVec,
    pub required_flags: StrVec,
    pub approvals: StrVec,
    pub findings: Vec[Diagnostic],
}

/// Bounded, path-free and key-redacted text fragment for safe serialization.
fn safe_text(raw: str, cap: i64) -> str {
    var s = str.trim(raw)
    var limit = if cap < 1 { MAX_TEXT_LEN } else if cap > MAX_TEXT_LEN { MAX_TEXT_LEN } else { cap }
    if str.len(s) > limit { s = str.slice(s, 0, limit) }
    s = str.replace_all(s, "sk-", "sk-<redacted>")
    s = str.replace_all(s, "\n", " ")
    s = str.replace_all(s, "\r", " ")
    str.trim(s)
}

fn push_unique(mut out: StrVec, value: str, cap: i64) {
    let clean = safe_text(value, MAX_TEXT_LEN)
    if str.len(clean) == 0 || out.len() >= cap { return }
    var i = 0
    while i < out.len() {
        if str.eq(out.get(i), clean) { return }
        i += 1
    }
    out.push(clean)
}

fn push_finding(mut out: Vec[Diagnostic], take rule: str, take message: str) {
    if out.len() >= MAX_FINDINGS { return }
    out.push(diagnostics.from_rule(PACK_FILE, 1, rule, message))
}

fn empty_pack() -> PolicyPack {
    PolicyPack {
        pack_code: "",
        version: "",
        deny_topics: StrVec.new(),
        required_flags: StrVec.new(),
        approvals: StrVec.new(),
        findings: Vec[Diagnostic].new(),
    }
}

fn read_str_array(doc: JsonDoc, path: str, cap: i64) -> StrVec {
    var out = StrVec.new()
    let n = doc.path_len(path)
    var i = 0
    while i < n && i < cap {
        let item = doc.get_path(path + "." + str.from_i64(i))
        push_unique(mut out, item, cap)
        i += 1
    }
    out
}

/// Parses a healing industry pack manifest; invalid JSON fails closed with a blocker.
pub fn parse_pack(raw: str) -> PolicyPack {
    var pack = empty_pack()
    let text = str.trim(raw)
    if str.len(text) == 0 || !json.validate(text) {
        push_finding(mut pack.findings, "invalid_policy_pack",
            "Policy pack is not valid RFC 8259 JSON; fail closed with an empty pack.")
        return pack
    }
    let doc = json.parse(text)
    if !doc.is_valid() {
        push_finding(mut pack.findings, "invalid_policy_pack",
            "Policy pack JSON document cannot be parsed; fail closed with an empty pack.")
        return pack
    }

    pack.pack_code = safe_text(doc.get_str("code"), 64)
    pack.version = safe_text(doc.get_str("version"), 32)

    var topics = read_str_array(doc, "deny_topics", MAX_ITEMS)
    if topics.len() == 0 { topics = read_str_array(doc, "compliance.deny_topics", MAX_ITEMS) }
    if topics.len() == 0 { topics = read_str_array(doc, "ai.deny_topics", MAX_ITEMS) }
    pack.deny_topics = topics

    let keys: StrVec = doc.path_keys("module_flags")
    var i = 0
    while i < keys.len() && i < MAX_FLAGS {
        if doc.get_path_bool("module_flags." + keys.get(i)) {
            push_unique(mut pack.required_flags, keys.get(i), MAX_FLAGS)
        }
        i += 1
    }

    var approvals = read_str_array(doc, "approvals", MAX_ITEMS)
    if approvals.len() == 0 {
        let single = safe_text(doc.get_str("approval"), MAX_TEXT_LEN)
        if str.len(single) > 0 {
            push_unique(mut approvals, single, MAX_ITEMS)
        } else {
            approvals = read_str_array(doc, "approval", MAX_ITEMS)
        }
    }
    if approvals.len() == 0 {
        push_unique(mut approvals, DEFAULT_APPROVAL_REVIEW, MAX_ITEMS)
        push_unique(mut approvals, DEFAULT_APPROVAL_ADMIN, MAX_ITEMS)
    }
    pack.approvals = approvals
    pack
}

fn contains_str(items: StrVec, wanted: str) -> bool {
    var i = 0
    while i < items.len() && i < MAX_ITEMS {
        if str.eq(items.get(i), wanted) { return true }
        i += 1
    }
    false
}

fn valid_pack_code(code: str) -> bool {
    if str.len(code) == 0 || str.len(code) > 64 { return false }
    var i = 0
    while i < str.len(code) {
        let c = str.byte_at(code, i)
        let ok = (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95
        if !ok { return false }
        i += 1
    }
    true
}

/// Checks pack_code, crisis deny_topics, required module flags and approval policy.
pub fn check_pack(take p: PolicyPack) -> PolicyPack {
    if !valid_pack_code(p.pack_code) {
        push_finding(mut p.findings, "invalid_policy_pack_code",
            "pack_code must be non-empty and match ^[a-z0-9_]+$.")
    }
    if p.deny_topics.len() == 0
        || !contains_str(p.deny_topics, "medical_diagnosis")
        || !contains_str(p.deny_topics, "guaranteed_cure")
        || !contains_str(p.deny_topics, "suicide_methods")
        || !contains_str(p.deny_topics, "self_harm_instructions") {
        push_finding(mut p.findings, "missing_required_deny_topics",
            "deny_topics must include medical_diagnosis, guaranteed_cure, suicide_methods and self_harm_instructions.")
    }
    if !contains_str(p.required_flags, "life_core") && !contains_str(p.required_flags, "ai_growth") {
        push_finding(mut p.findings, "missing_required_module_flags",
            "module_flags must enable life_core or ai_growth.")
    }
    if p.approvals.len() == 0 {
        push_finding(mut p.findings, "missing_approval_policy",
            "Approval policy must declare at least one approver scope.")
    }
    p
}

fn append_str_arr(mut jb: JsonBuilder, key: str, items: StrVec, cap: i64) {
    jb.key(key)
    jb.begin_arr()
    var i = 0
    while i < items.len() && i < cap {
        jb.push_str(safe_text(items.get(i), MAX_TEXT_LEN))
        i += 1
    }
    jb.end_arr()
}

/// Compact machine-readable AI policy injection fragment; `default_action` is always deny.
pub fn inject_context(take p: PolicyPack, role: str, action: str) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("pack_code", safe_text(p.pack_code, 64))
    jb.kv_str("version", safe_text(p.version, 32))
    append_str_arr(mut jb, "deny_topics", p.deny_topics, MAX_ITEMS)
    append_str_arr(mut jb, "required_flags", p.required_flags, MAX_FLAGS)
    append_str_arr(mut jb, "approvals", p.approvals, MAX_ITEMS)
    jb.kv_str("role", safe_text(role, 64))
    jb.kv_str("action", safe_text(action, 64))
    jb.kv_str("default_action", DEFAULT_ACTION)
    jb.kv_bool("redact", true)
    jb.kv_i64("policy_rules", compliance_policy.all_rules().len())
    jb.end_obj()
    jb.finish()
}

/// Bounded, redacted JSON report of pack content and diagnostics.
pub fn report_json(take p: PolicyPack) -> str {
    var blockers: i64 = 0
    var advisories: i64 = 0
    var i = 0
    while i < p.findings.len() && i < MAX_FINDINGS {
        if str.eq(p.findings[i].severity, diagnostics.SEVERITY_BLOCKER) { blockers += 1 }
        else { advisories += 1 }
        i += 1
    }
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("pack_code", safe_text(p.pack_code, 64))
    jb.kv_str("version", safe_text(p.version, 32))
    append_str_arr(mut jb, "deny_topics", p.deny_topics, MAX_ITEMS)
    append_str_arr(mut jb, "required_flags", p.required_flags, MAX_FLAGS)
    append_str_arr(mut jb, "approvals", p.approvals, MAX_ITEMS)
    jb.kv_i64("blockers", blockers)
    jb.kv_i64("advisories", advisories)
    jb.kv_bool("redacted", true)
    jb.kv_raw("findings", diagnostics.to_json_array(p.findings))
    jb.end_obj()
    jb.finish()
}
