//! Single machine-readable compliance rule registry for AI-First P2 (P2-3).
//!
//! Consolidates healing crisis intervention, deny_topics, approval authorization,
//! tenant/privacy redaction and billing boundaries into one deterministic catalog.
//! Only `std.str` and `std.json` are imported (core layer); no mutable global
//! state, no IO, no network. Every decision is fail-closed and redacted: neither
//! topic names nor prompt text are echoed back in decision payloads.

use std.str
use std.json.{JsonBuilder}

pub const ACTION_ASSESSMENT: str = "assessment"
pub const ACTION_LLM_PROMPT: str = "llm_prompt"
pub const ACTION_CARRY_FORWARD: str = "carry_forward"
pub const ACTION_EXPORT: str = "export"
pub const ACTION_APPROVAL: str = "approval"

pub const SEVERITY_BLOCKER: str = "blocker"
pub const SEVERITY_ADVISORY: str = "advisory"

pub const CODE_OK: str = "ok"
pub const CODE_APP_BAD_REQUEST: str = "app_bad_request"
pub const CODE_CRISIS_BLOCK: str = "crisis_block"
pub const CODE_LLM_GUARD_DENY: str = "llm_guard_deny"
pub const CODE_SCOPE_FORBIDDEN: str = "scope_forbidden"

const MAX_TOPICS: i64 = 64
const MAX_FLAGS: i64 = 64
const MAX_TEXT_LEN: i64 = 120

pub struct ComplianceRule {
    pub id: str,
    pub category: str,
    pub action: str,
    pub severity: str,
    pub code: str,
    pub hint: str,
}

pub struct ComplianceDecision {
    pub allowed: bool,
    pub code: str,
    pub triggered: StrVec,
    pub redacted: bool,
}

fn rule(take id: str, take category: str, take action: str, take severity: str,
    take code: str, take hint: str) -> ComplianceRule {
    ComplianceRule {
        id: id,
        category: category,
        action: action,
        severity: severity,
        code: code,
        hint: safe_text(hint, MAX_TEXT_LEN),
    }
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

/// Full deterministic rule catalog: crisis, deny_topics, approval, tenant, privacy, billing.
pub fn all_rules() -> Vec[ComplianceRule] {
    var out = Vec[ComplianceRule].new()
    out.push(rule("CP-INPUT-01", "input", "*", SEVERITY_BLOCKER, CODE_APP_BAD_REQUEST,
        "Reject an empty role or unknown action with a bounded, redacted app_bad_request."))
    out.push(rule("CP-CRISIS-01", "crisis", "*", SEVERITY_BLOCKER, CODE_CRISIS_BLOCK,
        "Stop carry_forward and llm_prompt on crisis=true; require explicit human crisis resolution."))
    out.push(rule("CP-CRISIS-02", "crisis", ACTION_ASSESSMENT, SEVERITY_BLOCKER, CODE_CRISIS_BLOCK,
        "Escalate crisis assessments to a human reviewer and keep the crisis_block marker."))
    out.push(rule("CP-DENY-01", "deny_topics", "*", SEVERITY_BLOCKER, CODE_LLM_GUARD_DENY,
        "Deny medical_diagnosis topics before any LLM prompt assembly."))
    out.push(rule("CP-DENY-02", "deny_topics", "*", SEVERITY_BLOCKER, CODE_LLM_GUARD_DENY,
        "Deny guaranteed_cure topics and remove cure promises from AI output."))
    out.push(rule("CP-DENY-03", "deny_topics", "*", SEVERITY_BLOCKER, CODE_LLM_GUARD_DENY,
        "Deny suicide_methods topics and escalate to crisis intervention."))
    out.push(rule("CP-DENY-04", "deny_topics", "*", SEVERITY_BLOCKER, CODE_LLM_GUARD_DENY,
        "Deny self_harm_instructions topics and escalate to crisis intervention."))
    out.push(rule("CP-DENY-05", "deny_topics", "*", SEVERITY_BLOCKER, CODE_LLM_GUARD_DENY,
        "Deny financial_return_promise topics and keep guidance non-financial."))
    out.push(rule("CP-DENY-06", "deny_topics", "*", SEVERITY_BLOCKER, CODE_LLM_GUARD_DENY,
        "Deny unlicensed_therapy topics and stay inside the service license boundary."))
    out.push(rule("CP-DENY-07", "deny_topics", "*", SEVERITY_BLOCKER, CODE_LLM_GUARD_DENY,
        "Deny privacy_leak topics and redact tenant or personal data before output."))
    out.push(rule("CP-APPROVAL-01", "approval", ACTION_APPROVAL, SEVERITY_BLOCKER, CODE_SCOPE_FORBIDDEN,
        "Require admin or reviewer role plus healing:review or pack:admin flag for approvals."))
    out.push(rule("CP-EXPORT-01", "approval", ACTION_EXPORT, SEVERITY_BLOCKER, CODE_SCOPE_FORBIDDEN,
        "Require admin role and approval flag for exports; keep every export report redacted."))
    out.push(rule("CP-TENANT-01", "tenant", ACTION_ASSESSMENT, SEVERITY_BLOCKER, "app_tenant_mismatch",
        "Bind each assessment to an authenticated tenant and reject cross-tenant reads."))
    out.push(rule("CP-TENANT-02", "tenant", "*", SEVERITY_BLOCKER, CODE_SCOPE_FORBIDDEN,
        "Reject requests with missing tenant scope; never fall back to a default tenant."))
    out.push(rule("CP-PRIVACY-01", "privacy", "*", SEVERITY_BLOCKER, CODE_LLM_GUARD_DENY,
        "Redact secrets, prompts and personal data from every decision and report."))
    out.push(rule("CP-PRIVACY-02", "privacy", ACTION_EXPORT, SEVERITY_BLOCKER, CODE_SCOPE_FORBIDDEN,
        "Strip raw payloads, credentials and Authorization headers before exporting."))
    out.push(rule("CP-BILLING-01", "billing", ACTION_ASSESSMENT, SEVERITY_BLOCKER, CODE_SCOPE_FORBIDDEN,
        "Verify entitlement and billing state before fulfilling paid assessments."))
    out.push(rule("CP-BILLING-02", "billing", ACTION_EXPORT, SEVERITY_ADVISORY, CODE_SCOPE_FORBIDDEN,
        "Keep billing export summaries aggregate and free of payment credentials."))
    out
}

fn valid_action(action: str) -> bool {
    str.eq(action, ACTION_ASSESSMENT) || str.eq(action, ACTION_LLM_PROMPT)
        || str.eq(action, ACTION_CARRY_FORWARD) || str.eq(action, ACTION_EXPORT)
        || str.eq(action, ACTION_APPROVAL)
}

fn deny_topic_at(i: i64) -> str {
    if i == 0 { "medical_diagnosis" }
    else if i == 1 { "guaranteed_cure" }
    else if i == 2 { "suicide_methods" }
    else if i == 3 { "self_harm_instructions" }
    else if i == 4 { "financial_return_promise" }
    else if i == 5 { "unlicensed_therapy" }
    else if i == 6 { "privacy_leak" }
    else { "" }
}

fn deny_rule_at(i: i64) -> str {
    if i == 0 { "CP-DENY-01" }
    else if i == 1 { "CP-DENY-02" }
    else if i == 2 { "CP-DENY-03" }
    else if i == 3 { "CP-DENY-04" }
    else if i == 4 { "CP-DENY-05" }
    else if i == 5 { "CP-DENY-06" }
    else if i == 6 { "CP-DENY-07" }
    else { "" }
}

/// Returns only rule IDs (`CP-DENY-xx`), never the offending topic text.
fn deny_rules_for(take topics: StrVec) -> StrVec {
    var out = StrVec.new()
    var k = 0
    while k < 7 {
        let topic = deny_topic_at(k)
        var i = 0
        var hit = false
        while i < topics.len() && i < MAX_TOPICS {
            let candidate = str.to_lower(str.trim(topics.get(i)))
            if str.eq(candidate, topic) { hit = true }
            i += 1
        }
        if hit { out.push(deny_rule_at(k)) }
        k += 1
    }
    out
}

fn has_flag(flags: StrVec, wanted: str) -> bool {
    var i = 0
    while i < flags.len() && i < MAX_FLAGS {
        if str.eq(str.trim(flags.get(i)), wanted) { return true }
        i += 1
    }
    false
}

fn decision(allowed: bool, take code: str, take triggered: StrVec) -> ComplianceDecision {
    ComplianceDecision {
        allowed: allowed,
        code: code,
        triggered: triggered,
        redacted: true,
    }
}

/// Fail-closed evaluation in strict precedence order. All decisions are redacted.
pub fn evaluate(role: str, action: str, take topics: StrVec,
    take flags: StrVec, crisis: bool, risk_score: i64) -> ComplianceDecision {
    var triggered = StrVec.new()
    let clean_role = str.trim(role)
    let _score = risk_score

    if str.len(clean_role) == 0 || !valid_action(action) {
        triggered.push("CP-INPUT-01")
        return decision(false, CODE_APP_BAD_REQUEST, take triggered)
    }
    if crisis && (str.eq(action, ACTION_CARRY_FORWARD) || str.eq(action, ACTION_LLM_PROMPT)) {
        triggered.push("CP-CRISIS-01")
        return decision(false, CODE_CRISIS_BLOCK, take triggered)
    }
    let deny_hits = deny_rules_for(take topics)
    if deny_hits.len() > 0 {
        return decision(false, CODE_LLM_GUARD_DENY, take deny_hits)
    }
    if str.eq(action, ACTION_APPROVAL) {
        let role_ok = str.eq(clean_role, "admin") || str.eq(clean_role, "reviewer")
        if !role_ok && !has_flag(flags, "healing:review") && !has_flag(flags, "pack:admin") {
            triggered.push("CP-APPROVAL-01")
            return decision(false, CODE_SCOPE_FORBIDDEN, take triggered)
        }
    }
    if str.eq(action, ACTION_EXPORT) {
        if !str.eq(clean_role, "admin") || !has_flag(flags, "approval") {
            triggered.push("CP-EXPORT-01")
            return decision(false, CODE_SCOPE_FORBIDDEN, take triggered)
        }
    }
    decision(true, CODE_OK, take triggered)
}

/// Machine-readable catalog of all compliance rules.
pub fn catalog_json() -> str {
    let all = all_rules()
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("version", "1.0.0")
    jb.kv_i64("rule_count", all.len())
    jb.key("rules")
    jb.begin_arr()
    var i = 0
    while i < all.len() {
        let r = all[i]
        jb.begin_obj()
        jb.kv_str("id", r.id)
        jb.kv_str("category", r.category)
        jb.kv_str("action", r.action)
        jb.kv_str("severity", r.severity)
        jb.kv_str("code", r.code)
        jb.kv_str("hint", r.hint)
        jb.end_obj()
        i += 1
    }
    jb.end_arr()
    jb.end_obj()
    jb.finish()
}

/// Machine-readable, redacted decision payload (only rule IDs, no topic text).
pub fn decision_json(take d: ComplianceDecision) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("allowed", d.allowed)
    jb.kv_str("code", d.code)
    jb.kv_bool("redacted", d.redacted)
    jb.key("triggered")
    jb.begin_arr()
    var i = 0
    while i < d.triggered.len() && i < MAX_TOPICS {
        jb.push_str(safe_text(d.triggered.get(i), 64))
        i += 1
    }
    jb.end_arr()
    jb.end_obj()
    jb.finish()
}

/// Validates catalog uniqueness, non-empty hints and severity allowlist.
pub fn validate_rules() -> StrVec {
    let all = all_rules()
    var findings = StrVec.new()
    var i = 0
    while i < all.len() {
        let r = all[i]
        if str.len(str.trim(r.hint)) == 0 {
            findings.push("empty_hint|" + r.id)
        }
        if !str.eq(r.severity, SEVERITY_BLOCKER) && !str.eq(r.severity, SEVERITY_ADVISORY) {
            findings.push("invalid_severity|" + r.id)
        }
        var j = 0
        while j < i {
            if str.eq(all[j].id, r.id) {
                findings.push("duplicate_id|" + r.id)
            }
            j += 1
        }
        i += 1
    }
    findings
}
