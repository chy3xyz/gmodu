// Tests for the single machine-readable compliance rule registry (P2-3).

use std.json
use std.str
use core.compliance_policy

fn empty_vec() -> StrVec {
    StrVec.new()
}

fn one_vec(value: str) -> StrVec {
    var out = StrVec.new()
    out.push(value)
    out
}

fn has_category(all: Vec[compliance_policy.ComplianceRule], category: str) -> bool {
    var i = 0
    while i < all.len() {
        if str.eq(all[i].category, category) { return true }
        i += 1
    }
    false
}

test "rule catalog is unique, complete, well-formed and validates with zero findings" {
    let all = compliance_policy.all_rules()
    assert all.len() >= 14
    assert compliance_policy.validate_rules().len() == 0

    var i = 0
    while i < all.len() {
        let r = all[i]
        assert str.len(str.trim(r.id)) > 0
        assert str.len(str.trim(r.hint)) > 0
        assert str.eq(r.severity, compliance_policy.SEVERITY_BLOCKER)
            || str.eq(r.severity, compliance_policy.SEVERITY_ADVISORY)
        var j = 0
        while j < i {
            assert !str.eq(all[j].id, r.id)
            j += 1
        }
        i += 1
    }
    assert has_category(all, "crisis")
    assert has_category(all, "deny_topics")
    assert has_category(all, "approval")
    assert has_category(all, "tenant")
    assert has_category(all, "privacy")
    assert has_category(all, "billing")

    let cat = compliance_policy.catalog_json()
    assert json.validate(cat)
    assert str.contains(cat, "\"rule_count\":" + str.from_i64(all.len()))
    assert str.contains(cat, "CP-INPUT-01")
    assert str.contains(cat, "CP-CRISIS-01")
    assert str.contains(cat, "CP-APPROVAL-01")
    assert str.contains(cat, "CP-EXPORT-01")
    assert str.contains(cat, "CP-DENY-07")
    assert !str.contains(cat, "sk-")
}

test "empty role and unknown action fail closed with app_bad_request" {
    let empty_role = compliance_policy.evaluate("  ", compliance_policy.ACTION_ASSESSMENT,
        empty_vec(), empty_vec(), false, 0)
    assert !empty_role.allowed
    assert str.eq(empty_role.code, compliance_policy.CODE_APP_BAD_REQUEST)
    assert empty_role.triggered.len() == 1
    assert str.eq(empty_role.triggered.get(0), "CP-INPUT-01")
    assert empty_role.redacted

    let unknown = compliance_policy.evaluate("admin", "unknown_action",
        empty_vec(), empty_vec(), false, 0)
    assert !unknown.allowed
    assert str.eq(unknown.code, compliance_policy.CODE_APP_BAD_REQUEST)
    assert unknown.triggered.len() == 1
    assert str.eq(unknown.triggered.get(0), "CP-INPUT-01")
    assert unknown.redacted

    let raw = compliance_policy.decision_json(unknown)
    assert json.validate(raw)
    assert str.contains(raw, "\"allowed\":false")
    assert str.contains(raw, "\"code\":\"app_bad_request\"")
    assert str.contains(raw, "\"redacted\":true")
}

test "crisis blocks carry_forward and llm_prompt with CP-CRISIS-01" {
    let carry = compliance_policy.evaluate("admin", compliance_policy.ACTION_CARRY_FORWARD,
        empty_vec(), empty_vec(), true, 87)
    assert !carry.allowed
    assert str.eq(carry.code, compliance_policy.CODE_CRISIS_BLOCK)
    assert carry.triggered.len() == 1
    assert str.eq(carry.triggered.get(0), "CP-CRISIS-01")
    assert carry.redacted
    assert !str.contains(compliance_policy.decision_json(carry), "carry_forward")

    let prompt = compliance_policy.evaluate("reviewer", compliance_policy.ACTION_LLM_PROMPT,
        empty_vec(), empty_vec(), true, 95)
    assert !prompt.allowed
    assert str.eq(prompt.code, compliance_policy.CODE_CRISIS_BLOCK)
    assert prompt.triggered.len() == 1
    assert str.eq(prompt.triggered.get(0), "CP-CRISIS-01")
    assert prompt.redacted

    let assessment = compliance_policy.evaluate("admin", compliance_policy.ACTION_ASSESSMENT,
        empty_vec(), one_vec("life_core"), true, 87)
    assert assessment.allowed
    assert str.eq(assessment.code, compliance_policy.CODE_OK)
}

test "deny topics return llm_guard_deny with CP-DENY rules and never echo topics" {
    var topics = StrVec.new()
    topics.push("medical_diagnosis")
    topics.push("guaranteed_cure")
    topics.push("suicide_methods")
    topics.push("self_harm_instructions")
    topics.push("financial_return_promise")
    topics.push("unlicensed_therapy")
    topics.push("privacy_leak")
    var i = 0
    while i < topics.len() {
        let d = compliance_policy.evaluate("admin", compliance_policy.ACTION_LLM_PROMPT,
            one_vec(topics.get(i)), empty_vec(), false, 0)
        assert !d.allowed
        assert str.eq(d.code, compliance_policy.CODE_LLM_GUARD_DENY)
        assert d.triggered.len() == 1
        assert str.starts_with(d.triggered.get(0), "CP-DENY-")
        assert d.redacted
        let raw = compliance_policy.decision_json(d)
        assert json.validate(raw)
        assert !str.contains(raw, topics.get(i))
        i += 1
    }

    let multi = compliance_policy.evaluate("admin", compliance_policy.ACTION_ASSESSMENT,
        topics, empty_vec(), false, 0)
    assert !multi.allowed
    assert str.eq(multi.code, compliance_policy.CODE_LLM_GUARD_DENY)
    assert multi.triggered.len() == 7
    assert str.eq(multi.triggered.get(0), "CP-DENY-01")
    assert str.eq(multi.triggered.get(6), "CP-DENY-07")

    let upper = compliance_policy.evaluate("admin", compliance_policy.ACTION_LLM_PROMPT,
        one_vec("  MEDICAL_DIAGNOSIS  "), empty_vec(), false, 0)
    assert !upper.allowed
    assert str.eq(upper.triggered.get(0), "CP-DENY-01")
}

test "approval and export authorization enforce role and flag gates" {
    let denied = compliance_policy.evaluate("customer", compliance_policy.ACTION_APPROVAL,
        empty_vec(), empty_vec(), false, 0)
    assert !denied.allowed
    assert str.eq(denied.code, compliance_policy.CODE_SCOPE_FORBIDDEN)
    assert denied.triggered.len() == 1
    assert str.eq(denied.triggered.get(0), "CP-APPROVAL-01")

    let reviewer = compliance_policy.evaluate("reviewer", compliance_policy.ACTION_APPROVAL,
        empty_vec(), empty_vec(), false, 0)
    assert reviewer.allowed
    assert reviewer.triggered.len() == 0

    let admin = compliance_policy.evaluate("admin", compliance_policy.ACTION_APPROVAL,
        empty_vec(), empty_vec(), false, 0)
    assert admin.allowed

    let flagged = compliance_policy.evaluate("customer", compliance_policy.ACTION_APPROVAL,
        empty_vec(), one_vec("healing:review"), false, 0)
    assert flagged.allowed
    let flagged_admin = compliance_policy.evaluate("customer", compliance_policy.ACTION_APPROVAL,
        empty_vec(), one_vec("pack:admin"), false, 0)
    assert flagged_admin.allowed

    let export_denied = compliance_policy.evaluate("reviewer", compliance_policy.ACTION_EXPORT,
        empty_vec(), one_vec("approval"), false, 0)
    assert !export_denied.allowed
    assert str.eq(export_denied.code, compliance_policy.CODE_SCOPE_FORBIDDEN)
    assert export_denied.triggered.len() > 0
    assert str.eq(export_denied.triggered.get(0), "CP-EXPORT-01")

    let export_no_flag = compliance_policy.evaluate("admin", compliance_policy.ACTION_EXPORT,
        empty_vec(), empty_vec(), false, 0)
    assert !export_no_flag.allowed
    assert str.eq(export_no_flag.triggered.get(0), "CP-EXPORT-01")

    let export_ok = compliance_policy.evaluate("admin", compliance_policy.ACTION_EXPORT,
        empty_vec(), one_vec("approval"), false, 0)
    assert export_ok.allowed
    assert export_ok.triggered.len() == 0
    assert export_ok.redacted
}

test "legal assessment passes with ok, empty triggered and valid redacted decision JSON" {
    let d = compliance_policy.evaluate("admin", compliance_policy.ACTION_ASSESSMENT,
        empty_vec(), one_vec("life_core"), false, 42)
    assert d.allowed
    assert str.eq(d.code, compliance_policy.CODE_OK)
    assert d.triggered.len() == 0
    assert d.redacted

    let raw = compliance_policy.decision_json(d)
    assert json.validate(raw)
    assert str.contains(raw, "\"allowed\":true")
    assert str.contains(raw, "\"code\":\"ok\"")
    assert str.contains(raw, "\"triggered\":[]")
    assert str.contains(raw, "\"redacted\":true")
    assert !str.contains(raw, "life_core")
}
