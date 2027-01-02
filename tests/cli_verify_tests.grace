// Tests for targeted verification: pure planning, static gates, redaction and bounded reports.

use std.fs
use std.json
use std.str
use cli.diagnostics
use cli.verify_cmd

fn secret_text() -> str {
    "sk-" + "live0123456789abcdef"
}

fn bad_source() -> str {
    "use data.migrate\n" +
    "use core.problem\n" +
    "fn query(user: str) -> str {\n" +
    "    let sql = \"SELECT * FROM orders WHERE id = \" + user\n" + // gmodu:harden-ignore: fixture
    "    let key = \"sk-" + "live0123456789abcdef\"\n" +
    "    let bad = \"SELECT * FROM orders WHERE tenant_id = $1 AND id = ?\"\n" + // gmodu:harden-ignore: fixture
    "    return sql\n" +
    "}\n"
}

fn fixture_root() -> str with fs.Read + fs.Write {
    let root = fs.make_temp_dir("gmodu_verify_")
    assert root != ""
    assert fs.mkdir_all(fs.path_join(root, "src/core"))
    assert fs.write_text(fs.path_join(root, "src/core/bad.grace"), bad_source())
    root
}

fn has_rule(diags: Vec[diagnostics.Diagnostic], rule: str) -> bool {
    var i = 0
    while i < diags.len() {
        if str.eq(diags[i].rule, rule) { return true }
        i += 1
    }
    false
}

fn find_rule(diags: Vec[diagnostics.Diagnostic], rule: str) -> diagnostics.Diagnostic {
    var i = 0
    while i < diags.len() {
        if str.eq(diags[i].rule, rule) { return diags[i] }
        i += 1
    }
    diagnostics.from_rule("", 0, "missing_rule", "rule not found")
}

test "plan_for is deterministic, bounded and fail-closed on empty changed" {
    var empty = StrVec.new()
    let p_empty = verify_cmd.plan_for(".", empty)
    assert str.eq(p_empty.join(","), "missing_changed_files")

    var changed = StrVec.new()
    changed.push("src/core/order.grace")
    changed.push("src/data/orders.grace")
    changed.push("tests/core_order_tests.grace")
    let p1 = verify_cmd.plan_for(".", changed)
    let p2 = verify_cmd.plan_for("/another/root", changed)
    assert str.eq(p1.join(","), p2.join(","))
    assert str.contains(p1.join(","), "layer_import")
    assert str.contains(p1.join(","), "dynamic_sql")
    assert str.contains(p1.join(","), "hardcoded_secret")
    assert str.contains(p1.join(","), "sql_placeholder_gap")
    assert str.contains(p1.join(","), "grace_check")
    assert str.contains(p1.join(","), "grace_test")
    assert p1.len() <= 8

    var many = StrVec.new()
    var i = 0
    while i < 128 {
        many.push("src/cli/mod_" + str.from_i64(i) + ".grace")
        i += 1
    }
    assert verify_cmd.plan_for(".", many).len() <= 8
}

test "empty changed fails closed with missing_changed_files blocker" {
    var empty = StrVec.new()
    let rep = verify_cmd.verify_changed(".", empty, "")
    assert !rep.ok
    assert rep.files.len() == 0
    assert rep.diagnostics.len() == 1
    let d = rep.diagnostics[0]
    assert str.eq(d.rule, "missing_changed_files")
    assert str.eq(d.severity, diagnostics.SEVERITY_BLOCKER)
    assert str.len(d.fix_hint) > 0
    assert str.contains(verify_cmd.report_json(rep), "missing_changed_files")
}

test "scan_source emits rule, line and fix_hint for every static gate" {
    let diags = verify_cmd.scan_source("src/core/bad.grace", bad_source())
    assert diags.len() >= 4
    assert has_rule(diags, "layer_import")
    assert has_rule(diags, "dynamic_sql")
    assert has_rule(diags, "hardcoded_secret")
    assert has_rule(diags, "sql_placeholder_gap")

    let layer = find_rule(diags, "layer_import")
    assert layer.line == 1
    assert str.eq(layer.severity, diagnostics.SEVERITY_BLOCKER)
    assert str.contains(layer.fix_hint, "layer")

    let dyn_sql = find_rule(diags, "dynamic_sql")
    assert dyn_sql.line == 4
    assert str.contains(dyn_sql.fix_hint, "sql_quote")

    let secret = find_rule(diags, "hardcoded_secret")
    assert secret.line == 5
    assert str.contains(secret.fix_hint, "keyring")

    let placeholders = find_rule(diags, "sql_placeholder_gap")
    assert placeholders.line == 6
    assert str.contains(placeholders.fix_hint, "placeholder")
    assert str.contains(placeholders.message, "sql_mixed_placeholders")
}

test "harden-ignore exemption and safe dynamic SQL produce no false positives" {
    let safe = "let sql = \"SELECT * FROM orders WHERE id = \" + sql_quote(user)\n" +
        "let ignored = \"SELECT * FROM orders WHERE id = \" + user // gmodu:harden-ignore\n" +
        "let ignored_key = \"sk-live0123456789abcdef\" // gmodu:harden-ignore\n" +
        "// comment with sk-live0123456789abcdef\n" // gmodu:harden-ignore: fixture
    let diags = verify_cmd.scan_source("src/cli/fixture.grace", safe)
    assert diags.len() == 0
}

test "verify_changed static fixture is redacted and produces valid JSON" {
    let root = fixture_root()
    defer { assert fs.remove_all(root) }
    var changed = StrVec.new()
    changed.push("src/core/bad.grace")
    let rep = verify_cmd.verify_changed(root, changed, "")
    assert !rep.ok
    assert rep.files.len() == 1
    assert has_rule(rep.diagnostics, "layer_import")
    assert has_rule(rep.diagnostics, "dynamic_sql")
    assert has_rule(rep.diagnostics, "hardcoded_secret")
    assert has_rule(rep.diagnostics, "sql_placeholder_gap")

    let raw = verify_cmd.report_json(rep)
    assert json.validate(raw)
    assert str.contains(raw, "\"ok\":false")
    assert str.contains(raw, "\"fix_hint\"")
    assert str.contains(raw, "\"file\":\"src/core/bad.grace\"")
    let raw_secret = secret_text()
    assert !str.contains(raw, raw_secret)
    assert !str.contains(raw, "live0123456789abcdef")
    let text = verify_cmd.report_text(rep)
    assert !str.contains(text, raw_secret)
    assert !str.contains(text, "live0123456789abcdef")
}

test "report rendering redacts upstream diagnostic messages" {
    let raw_secret = secret_text()
    var diags = Vec[diagnostics.Diagnostic].new()
    diags.push(diagnostics.new(
        "src/core/a.grace", 7, "hardcoded_secret", diagnostics.SEVERITY_BLOCKER,
        "leaked " + raw_secret + " in log", "", ""))
    let rep = verify_cmd.VerifyReport {
        ok: false,
        files: StrVec.new(),
        gates: verify_cmd.plan_for(".", StrVec.new()),
        diagnostics: diags,
    }
    let raw = verify_cmd.report_json(rep)
    assert json.validate(raw)
    assert !str.contains(raw, raw_secret)
    assert !str.contains(raw, "live0123456789abcdef")
    assert str.contains(raw, "sk-<redacted>")
    assert !str.contains(verify_cmd.report_text(rep), raw_secret)
}

test "report_json is valid JSON and report_text stays bounded" {
    var many = Vec[diagnostics.Diagnostic].new()
    var i = 0
    while i < 50 {
        many.push(diagnostics.from_rule(
            "src/core/a.grace", i, "b32", "missing tenant predicate"))
        i += 1
    }
    let rep = verify_cmd.VerifyReport {
        ok: false,
        files: StrVec.new(),
        gates: verify_cmd.plan_for(".", StrVec.new()),
        diagnostics: many,
    }
    let raw = verify_cmd.report_json(rep)
    assert json.validate(raw)
    assert str.contains(raw, "\"diagnostics\":[")
    assert str.contains(raw, "\"rule\":\"b32\"")
    let text = verify_cmd.report_text(rep)
    var lines = str.lines(text)
    assert lines.len() <= 42
    assert str.contains(text, "... truncated")
}
