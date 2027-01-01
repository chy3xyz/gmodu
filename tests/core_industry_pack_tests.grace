// Industry Pack Manifest parsing, fail-closed precheck and install plan.

use std.str
use std.json.{JsonDoc, validate as json_valid}
use core.industry_pack

fn sample_json() -> str {
    r#"{
  "code": "healing",
  "version": "1.0.0",
  "name": { "zh": "个人成长与心灵疗愈", "en": "Healing & Personal Growth" },
  "module_flags": {
    "life_core": true,
    "entitlement": true,
    "insurance_core": false
  },
  "vocab": {
    "zh": { "contract": "疗愈合约", "advisor": "疗愈师" },
    "en": { "contract": "Healing Contract", "advisor": "Healing Practitioner" }
  },
  "deny_topics": ["medical_diagnosis", "guaranteed_cure"],
  "required_tables": ["life_contract", "healing_assessment", "healing_crisis_guard"],
  "compliance": { "credential_gate": true }
}"#
}

fn all_tables() -> StrVec {
    var t = StrVec.new()
    t.push("life_contract")
    t.push("healing_assessment")
    t.push("healing_crisis_guard")
    t.push("life_entitlement")
    t
}

fn all_flags() -> StrVec {
    var f = StrVec.new()
    f.push("life_core")
    f.push("entitlement")
    f.push("crm")
    f
}

fn no_flags() -> StrVec {
    var f = StrVec.new()
    f.push("crm")
    f
}

test "valid_pack_code enforces lowercase start, charset and length bounds" {
    assert industry_pack.valid_pack_code("healing")
    assert industry_pack.valid_pack_code("a0")
    assert industry_pack.valid_pack_code("pack_2027_v1")
    assert industry_pack.valid_pack_code("a234567890123456789012345678901")
    assert industry_pack.valid_pack_code("a2345678901234567890123456789012") // 32 bytes

    assert !industry_pack.valid_pack_code("")
    assert !industry_pack.valid_pack_code("a")
    assert !industry_pack.valid_pack_code("Healing")
    assert !industry_pack.valid_pack_code("0healing")
    assert !industry_pack.valid_pack_code("_healing")
    assert !industry_pack.valid_pack_code("healing-pack")
    assert !industry_pack.valid_pack_code("healing.pack")
    assert !industry_pack.valid_pack_code("a23456789012345678901234567890123") // 33 bytes
}

test "parse_manifest extracts complete manifest and ignores disabled flags" {
    let m = industry_pack.parse_manifest(sample_json())
    assert str.eq(m.code, "healing")
    assert str.eq(m.version, "1.0.0")
    assert str.eq(m.name, "个人成长与心灵疗愈")
    assert json_valid(m.raw_json)
    assert m.module_flags.len() == 2
    assert str.eq(m.module_flags.get(0), "life_core")
    assert str.eq(m.module_flags.get(1), "entitlement")
    assert m.vocab_keys.len() == 2
    assert str.contains(m.vocab_keys.join(","), "contract")
    assert str.contains(m.vocab_keys.join(","), "advisor")
    assert m.deny_topics.len() == 2
    assert str.eq(m.deny_topics.get(0), "medical_diagnosis")
    assert m.required_tables.len() == 3
    assert str.eq(m.required_tables.get(2), "healing_crisis_guard")
}

test "parse_manifest fails closed on invalid JSON and non-object root" {
    let bad = industry_pack.parse_manifest(r#"{"code": "healing", "#)
    assert str.eq(bad.code, "")
    assert bad.module_flags.len() == 0
    let report = industry_pack.precheck(bad, all_tables(), all_flags())
    assert !report.ok
    assert str.contains(report.findings.join("\n"), "fatal|pack_invalid_code|")

    let arr = industry_pack.parse_manifest(r#"["healing", "1.0.0"]"#)
    assert str.eq(arr.code, "")
    let arr_report = industry_pack.precheck(arr, all_tables(), all_flags())
    assert !arr_report.ok
}

test "parse_manifest rejects missing required fields and bad pack codes" {
    let no_code = industry_pack.parse_manifest(r#"{"version":"1.0.0","module_flags":{"a":true}}"#)
    assert str.eq(no_code.code, "")
    let no_version = industry_pack.parse_manifest(r#"{"code":"healing","module_flags":{"a":true}}"#)
    assert str.eq(no_version.code, "")
    let no_flags = industry_pack.parse_manifest(r#"{"code":"healing","version":"1.0.0"}"#)
    assert str.eq(no_flags.code, "")
    let bad_code = industry_pack.parse_manifest(r#"{"code":"1Healing","version":"1.0.0","module_flags":{}}"#)
    assert str.eq(bad_code.code, "")

    let denied = industry_pack.precheck(no_flags, all_tables(), all_flags())
    assert !denied.ok
    assert industry_pack.install_plan(industry_pack.parse_manifest(sample_json()), denied) == ""
}

test "precheck passes when tables, flags and guardrails are all satisfied" {
    let report = industry_pack.precheck(industry_pack.parse_manifest(sample_json()), all_tables(), all_flags())
    assert report.ok
    assert report.missing_tables.len() == 0
    assert report.missing_flags.len() == 0
    assert report.findings.len() == 0
}

test "precheck reports missing tables and missing flags as fatal findings" {
    let report = industry_pack.precheck(industry_pack.parse_manifest(sample_json()), all_tables(), no_flags())
    assert !report.ok
    assert report.missing_tables.len() == 0
    assert report.missing_flags.len() == 2
    assert str.eq(report.missing_flags.get(0), "life_core")
    assert str.eq(report.missing_flags.get(1), "entitlement")
    let text = report.findings.join("\n")
    assert str.contains(text, "fatal|pack_missing_flag|life_core")
    assert str.contains(text, "fatal|pack_missing_flag|entitlement")

    var partial = StrVec.new()
    partial.push("life_contract")
    let report2 = industry_pack.precheck(industry_pack.parse_manifest(sample_json()), partial, all_flags())
    assert !report2.ok
    assert report2.missing_tables.len() == 2
    assert str.eq(report2.missing_tables.get(0), "healing_assessment")
    assert str.contains(report2.findings.join("\n"), "fatal|pack_missing_table|healing_crisis_guard")
}

test "precheck rejects missing vocab or deny_topics guardrails" {
    let no_guard = industry_pack.parse_manifest(r#"{
        "code": "healing",
        "version": "1.0.0",
        "module_flags": {"life_core": true},
        "required_tables": ["life_contract"],
        "vocab": {},
        "deny_topics": []
    }"#)
    assert str.eq(no_guard.code, "healing")
    let report = industry_pack.precheck(no_guard, all_tables(), all_flags())
    assert !report.ok
    let text = report.findings.join("\n")
    assert str.contains(text, "fatal|pack_empty_vocab|")
    assert str.contains(text, "fatal|pack_empty_deny_topics|")
}

test "install_plan is fail-closed and emits stable JSON when precheck passes" {
    let denied = industry_pack.precheck(industry_pack.parse_manifest(sample_json()), all_tables(), no_flags())
    assert str.eq(industry_pack.install_plan(industry_pack.parse_manifest(sample_json()), denied), "")

    let passed = industry_pack.precheck(industry_pack.parse_manifest(sample_json()), all_tables(), all_flags())
    let plan = industry_pack.install_plan(industry_pack.parse_manifest(sample_json()), passed)
    assert json_valid(plan)
    assert str.eq(
        plan,
        r#"{"code":"healing","version":"1.0.0","status":"ready","flags":["life_core","entitlement"],"tables":["life_contract","healing_assessment","healing_crisis_guard"],"flags_count":2,"tables_count":3}"#,
    )
    let doc = JsonDoc.parse(plan)
    assert str.eq(doc.get_str("code"), "healing")
    assert doc.get_i64("flags_count") == 2
    assert doc.get_i64("tables_count") == 3
}

test "report_json emits valid JSON with ok, missing lists and fatal findings" {
    var partial = StrVec.new()
    partial.push("life_contract")
    let report = industry_pack.precheck(industry_pack.parse_manifest(sample_json()), partial, no_flags())
    let j = industry_pack.report_json(report)
    assert json_valid(j)
    let doc = JsonDoc.parse(j)
    assert !doc.get_bool("ok")
    assert doc.path_len("missing_tables") == 2
    assert doc.path_len("missing_flags") == 2
    assert doc.path_len("findings") == 4
    assert str.contains(j, "fatal|pack_missing_table|healing_assessment")

    let ok_report = industry_pack.precheck(industry_pack.parse_manifest(sample_json()), all_tables(), all_flags())
    let ok_json = industry_pack.report_json(ok_report)
    assert json_valid(ok_json)
    assert str.eq(ok_json, r#"{"ok":true,"missing_tables":[],"missing_flags":[],"findings":[]}"#)
}

test "parse_manifest supports flat vocab and array-style module flags" {
    let flat = industry_pack.parse_manifest(r#"{
        "code": "healing_v2",
        "version": "2.0.0",
        "name": "Healing",
        "module_flags": ["life_core", "entitlement"],
        "vocab_keys": ["contract", "advisor"],
        "deny_topics": ["medical_diagnosis"],
        "required_tables": ["life_contract"]
    }"#)
    assert str.eq(flat.code, "healing_v2")
    assert str.eq(flat.name, "Healing")
    assert flat.module_flags.len() == 2
    assert flat.vocab_keys.len() == 2
    let report = industry_pack.precheck(flat, all_tables(), all_flags())
    assert report.ok
}
