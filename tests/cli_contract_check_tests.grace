// Tests for the uniform checker over declarative contract annotations.

use std.fs
use std.json
use std.str
use cli.contract_check
use cli.diagnostics

fn valid_source() -> str {
    r#"// @tenant_required
// @allowlist_ident
// @bounded(limit=200)
// @redact
// @fail_closed
// @idempotent
pub fn handle(tenant: str, ident: str, payload: str) -> str {
    if tenant == "" { return ERR_TENANT_MISSING }
    if !valid_ident(ident) { return ERR_INVALID_ID }
    if str.len(payload) > 8000 { return ERR_PAYLOAD_TOO_LARGE }
    let event_key = tenant + ":" + ident
    let dedup = seen(event_key)
    if dedup { return ERR_DUPLICATE }
    return report_json(event_key)
}
"#
}

fn missing_source() -> str {
    r#"// @tenant_required
pub fn f1() -> i64 {
    let x = 1
    x
}

// @allowlist_ident
pub fn f2() -> i64 {
    let x = 2
    x
}

// @bounded(payload=8000)
pub fn f3() -> i64 {
    let x = 3
    x
}

// @redact
pub fn f4() -> i64 {
    let x = 4
    x
}

// @fail_closed
pub fn f5() -> i64 {
    let x = 5
    x
}

// @idempotent
pub fn f6() -> i64 {
    let x = 6
    x
}
"#
}

fn fixture_root() -> str with fs.Read + fs.Write {
    let root = fs.make_temp_dir("gmodu_ca_")
    assert root != ""
    assert fs.mkdir_all(fs.path_join(root, "src/core"))
    assert fs.mkdir_all(fs.path_join(root, "src/data"))
    assert fs.write_text(fs.path_join(root, "src/core/ok.grace"), valid_source())
    assert fs.write_text(fs.path_join(root, "src/data/bad.grace"), missing_source())
    root
}

test "fully annotated function with all invariants yields zero findings" {
    let rep = contract_check.scan_source("src/core/ok.grace", valid_source())
    assert rep.files == 1
    assert rep.annotated == 1
    assert rep.findings.len() == 0
    assert str.contains(contract_check.report_text(rep), "findings=0")
    assert json.validate(contract_check.report_json(rep))
}

test "missing invariants produce precise blocker diagnostics" {
    let rep = contract_check.scan_source("src/data/bad.grace", missing_source())
    assert rep.files == 1
    assert rep.annotated == 6
    assert rep.findings.len() == 6
    var expected = StrVec.new()
    expected.push(contract_check.RULE_TENANT_MISSING)
    expected.push(contract_check.RULE_ALLOWLIST_MISSING)
    expected.push(contract_check.RULE_BOUND_MISSING)
    expected.push(contract_check.RULE_REDACT_MISSING)
    expected.push(contract_check.RULE_FAIL_CLOSED_MISSING)
    expected.push(contract_check.RULE_IDEMPOTENT_MISSING)
    var i = 0
    while i < expected.len() {
        let d = rep.findings[i]
        assert str.eq(d.rule, expected.get(i))
        assert str.eq(d.severity, diagnostics.SEVERITY_BLOCKER)
        assert str.eq(d.file, "src/data/bad.grace")
        assert d.line > 0
        assert str.len(d.fix_hint) > 0
        assert str.len(d.good_example) > 0
        assert str.len(d.message) > 0
        i += 1
    }
    assert rep.findings[0].line == 1
    assert rep.findings[1].line == 7
    assert rep.findings[2].line == 13
}

test "invalid bounded annotation fails closed and unannotated sources stay clean" {
    let bad_bound = "// @bounded(limit=999)\npub fn f() -> i64 {\n    let x = 1\n    x\n}\n"
    let rep = contract_check.scan_source("src/data/x.grace", bad_bound)
    assert rep.findings.len() == 1
    assert str.eq(rep.findings[0].rule, contract_check.RULE_BOUND_MISSING)
    assert rep.findings[0].line == 1

    let plain = "use std.str\nlet marker = \"@tenant_required\"\npub fn f() -> i64 { 42 }\n"
    let clean = contract_check.scan_source("src/core/plain.grace", plain)
    assert clean.files == 1
    assert clean.annotated == 0
    assert clean.findings.len() == 0
}

test "check_module and check_all aggregate findings with valid redacted reports" {
    let root = fixture_root()
    defer { assert fs.remove_all(root) }
    let ok = contract_check.check_module(root, "core")
    assert ok.files == 1
    assert ok.annotated == 1
    assert ok.findings.len() == 0

    let all = contract_check.check_all(root)
    assert all.files == 2
    assert all.annotated == 7
    assert all.findings.len() == 6
    let raw = contract_check.report_json(all)
    assert json.validate(raw)
    assert str.contains(raw, "\"files\":2")
    assert str.contains(raw, "\"annotated\":7")
    assert str.contains(raw, "\"ann_tenant_missing\"")
    assert str.contains(raw, "\"fix_hint\"")
    assert str.contains(raw, "\"good_example\"")
    assert !str.contains(raw, "sk-abcdefghijklmnop") // gmodu:harden-ignore: redaction fixture

    let text = contract_check.report_text(all)
    assert str.contains(text, "contract_check: files=2")
    assert str.contains(text, "ann_tenant_missing|")
    assert str.len(text) < 4000
    let mut_text = text + "\n" + contract_check.report_text(ok)
    assert str.len(mut_text) < 5000
}
