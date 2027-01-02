// Tests for policy pack parsing, checking, redaction and AI context injection (P2-3).

use std.fs
use std.json
use std.str
use cli.diagnostics
use cli.policy_pack
use core.compliance_policy

fn manifest_text() -> str with fs.Read {
    let abs = "/Users/nx3/ws_outrepo/gmodu/examples/healing_mvp/pack_healing.json"
    let raw = fs.read_text(abs)
    if str.len(raw) > 0 { return raw }
    fs.read_text("examples/healing_mvp/pack_healing.json")
}

fn blocker_count(p: policy_pack.PolicyPack) -> i64 {
    var n: i64 = 0
    var i = 0
    while i < p.findings.len() {
        if str.eq(p.findings[i].severity, diagnostics.SEVERITY_BLOCKER) { n += 1 }
        i += 1
    }
    n
}

fn has_rule(p: policy_pack.PolicyPack, rule: str) -> bool {
    var i = 0
    while i < p.findings.len() {
        if str.eq(p.findings[i].rule, rule) { return true }
        i += 1
    }
    false
}

test "real healing manifest parses with zero blockers and complete policy fields" {
    let raw = manifest_text()
    assert str.len(raw) > 0
    let p = policy_pack.check_pack(policy_pack.parse_pack(raw))
    assert str.eq(p.pack_code, "healing")
    assert str.eq(p.version, "1.0.0")
    assert p.deny_topics.len() == 7
    assert p.required_flags.len() > 0
    assert p.approvals.len() == 2
    assert str.eq(p.approvals.get(0), "healing:review")
    assert str.eq(p.approvals.get(1), "pack:admin")
    assert p.findings.len() == 0
    assert blocker_count(p) == 0

    let rep = policy_pack.report_json(p)
    assert json.validate(rep)
    assert str.contains(rep, "\"blockers\":0")
    assert str.contains(rep, "\"pack_code\":\"healing\"")
    assert str.contains(rep, "\"redacted\":true")
}

test "real manifest deny topics drive crisis and deny decisions" {
    let p = policy_pack.check_pack(policy_pack.parse_pack(manifest_text()))
    assert blocker_count(p) == 0

    let crisis = compliance_policy.evaluate("admin", compliance_policy.ACTION_CARRY_FORWARD,
        p.deny_topics.clone(), p.required_flags.clone(), true, 91)
    assert !crisis.allowed
    assert str.eq(crisis.code, compliance_policy.CODE_CRISIS_BLOCK)
    assert crisis.triggered.len() == 1
    assert str.eq(crisis.triggered.get(0), "CP-CRISIS-01")

    var topics = StrVec.new()
    topics.push(p.deny_topics.get(0))
    let denied = compliance_policy.evaluate("admin", compliance_policy.ACTION_LLM_PROMPT,
        topics, p.required_flags.clone(), false, 12)
    assert !denied.allowed
    assert str.eq(denied.code, compliance_policy.CODE_LLM_GUARD_DENY)
    assert str.eq(denied.triggered.get(0), "CP-DENY-01")

    let allowed = compliance_policy.evaluate("admin", compliance_policy.ACTION_ASSESSMENT,
        StrVec.new(), p.required_flags.clone(), false, 20)
    assert allowed.allowed
    assert str.eq(allowed.code, compliance_policy.CODE_OK)
}

test "invalid JSON fails closed with invalid_policy_pack blocker and redacted report" {
    let bad = policy_pack.parse_pack("{ not valid json")
    assert str.eq(bad.pack_code, "")
    assert str.eq(bad.version, "")
    assert bad.deny_topics.len() == 0
    assert bad.required_flags.len() == 0
    assert bad.approvals.len() == 0
    assert bad.findings.len() == 1
    assert str.eq(bad.findings[0].rule, "invalid_policy_pack")
    assert str.eq(bad.findings[0].severity, diagnostics.SEVERITY_BLOCKER)
    assert blocker_count(bad) == 1

    let checked = policy_pack.check_pack(bad)
    assert blocker_count(checked) >= 2
    assert has_rule(checked, "invalid_policy_pack_code")
    assert has_rule(checked, "missing_required_deny_topics")
    assert has_rule(checked, "missing_required_module_flags")
    let rep = policy_pack.report_json(checked)
    assert json.validate(rep)
    assert str.contains(rep, "invalid_policy_pack")

    let empty = policy_pack.parse_pack("   ")
    assert str.eq(empty.pack_code, "")
    assert str.eq(empty.findings[0].rule, "invalid_policy_pack")
}

test "check_pack reports every schema violation and accepts approval field" {
    let bad = "{\"code\":\"Bad-Code!\",\"version\":\"1\",\"deny_topics\":[\"medical_diagnosis\"],\"module_flags\":{\"content\":true},\"approvals\":[]}"
    let checked = policy_pack.check_pack(policy_pack.parse_pack(bad))
    assert has_rule(checked, "invalid_policy_pack_code")
    assert has_rule(checked, "missing_required_deny_topics")
    assert has_rule(checked, "missing_required_module_flags")
    assert !has_rule(checked, "missing_approval_policy")
    assert blocker_count(checked) == 3

    let good = "{\"code\":\"healing_test\",\"version\":\"1.0.0\",\"deny_topics\":[\"medical_diagnosis\",\"guaranteed_cure\",\"suicide_methods\",\"self_harm_instructions\"],\"module_flags\":{\"ai_growth\":true,\"insurance_core\":false},\"approval\":\"healing:review\"}"
    var empty_approvals = policy_pack.parse_pack(good)
    empty_approvals.approvals = StrVec.new()
    let no_approval = policy_pack.check_pack(empty_approvals)
    assert has_rule(no_approval, "missing_approval_policy")

    let ok_pack = policy_pack.check_pack(policy_pack.parse_pack(good))
    assert blocker_count(ok_pack) == 0
    assert ok_pack.approvals.len() == 1
    assert str.eq(ok_pack.approvals.get(0), "healing:review")
    assert ok_pack.required_flags.len() == 1
    assert str.eq(ok_pack.required_flags.get(0), "ai_growth")
}

test "inject_context emits compact valid JSON with default_action deny and redaction" {
    let p = policy_pack.check_pack(policy_pack.parse_pack(manifest_text()))
    let ctx = policy_pack.inject_context(p, "reviewer", compliance_policy.ACTION_APPROVAL)
    assert json.validate(ctx)
    assert str.contains(ctx, "\"pack_code\":\"healing\"")
    assert str.contains(ctx, "\"version\":\"1.0.0\"")
    assert str.contains(ctx, "\"default_action\":\"deny\"")
    assert str.contains(ctx, "\"redact\":true")
    assert str.contains(ctx, "\"role\":\"reviewer\"")
    assert str.contains(ctx, "\"action\":\"approval\"")
    assert str.contains(ctx, "\"policy_rules\":" + str.from_i64(compliance_policy.all_rules().len()))
    assert str.contains(ctx, "\"deny_topics\":[\"medical_diagnosis\"")
    assert str.contains(ctx, "\"required_flags\":[")
    assert str.contains(ctx, "\"approvals\":[\"healing:review\",\"pack:admin\"]")
    assert !str.contains(ctx, " ")

    let secret = "sk-abcdefghijklmnop" // gmodu:harden-ignore: redaction fixture
    let crafted = "{\"code\":\"healing\",\"version\":\"1.0.0\",\"deny_topics\":[\"medical_diagnosis\"],\"module_flags\":{\"life_core\":true},\"approvals\":[\"healing:review\"]}"
    let pack = policy_pack.parse_pack(crafted)
    let injected = policy_pack.inject_context(pack, secret, compliance_policy.ACTION_LLM_PROMPT)
    assert json.validate(injected)
    assert !str.contains(injected, secret) // gmodu:harden-ignore: redaction fixture
    assert str.contains(injected, "sk-<redacted>")
    assert str.contains(injected, "\"default_action\":\"deny\"")

    let report = policy_pack.report_json(policy_pack.parse_pack(crafted))
    assert json.validate(report)
    assert !str.contains(report, secret) // gmodu:harden-ignore: redaction fixture
    assert str.contains(report, "\"redacted\":true")
}
