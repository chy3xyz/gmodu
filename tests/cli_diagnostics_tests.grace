// Tests for uniform machine-readable diagnostics and redacted rendering.

use std.json
use std.str
use cli.diagnostics

test "hint_for_rule resolves catalog entries and fails closed on unknown rules" {
    let hint = diagnostics.hint_for_rule("b32")
    assert str.contains(hint, "tenant_id")
    assert str.len(diagnostics.example_for_rule("b32")) > 0
    assert str.eq(diagnostics.hint_for_rule("never_defined_rule"), diagnostics.DEFAULT_HINT)
    assert str.eq(diagnostics.example_for_rule("never_defined_rule"), diagnostics.DEFAULT_GOOD_EXAMPLE)
}

test "new normalizes severity, line bounds and rule-derived fix hints" {
    let d = diagnostics.new("src/data/x.grace", 12, "b32", "", "missing tenant", "", "")
    assert str.eq(d.severity, diagnostics.SEVERITY_BLOCKER)
    assert str.eq(d.rule, "b32")
    assert d.line == 12
    assert str.contains(d.fix_hint, "tenant_id")
    assert str.contains(d.good_example, "tenant_id")

    let a = diagnostics.from_rule("src/api/y.grace", -4, "unknown_rule", "bad")
    assert a.line == 0
    assert str.eq(a.severity, diagnostics.SEVERITY_BLOCKER)
    assert str.eq(a.fix_hint, diagnostics.DEFAULT_HINT)

    let adv = diagnostics.new("src/z.grace", 3, "b33", diagnostics.SEVERITY_ADVISORY, "advisory", "h", "g")
    assert str.eq(adv.severity, diagnostics.SEVERITY_ADVISORY)
}

test "parse_compiler_stderr extracts rule, file, line and redacts secrets" {
    let stderr = "error[b32]: src/data/orders.grace:42:9: missing tenant predicate\n" +
        "warning[unsafe_slot]: src/api/router.grace:7:1: unregistered static mut\n" +
        "error[dynamic_sql]: leak sk-abcdefghijklmnop in query\n" // gmodu:harden-ignore: redaction fixture
    let diags = diagnostics.parse_compiler_stderr(stderr)
    assert diags.len() == 3
    assert str.eq(diags[0].rule, "b32")
    assert str.eq(diags[0].file, "src/data/orders.grace")
    assert diags[0].line == 42
    assert str.eq(diags[0].severity, diagnostics.SEVERITY_BLOCKER)
    assert str.eq(diags[1].rule, "unsafe_slot")
    assert diags[1].line == 7
    assert str.eq(diags[1].severity, diagnostics.SEVERITY_ADVISORY)
    assert !str.contains(diags[2].message, "sk-abcdefghijklmnop") // gmodu:harden-ignore: redaction fixture
    assert str.contains(diags[2].message, "sk-<redacted>")
}

test "json and text renderers stay bounded and machine readable" {
    let d = diagnostics.from_rule("src/core/a.grace", 9, "b32", "missing tenant")
    var one = Vec[diagnostics.Diagnostic].new()
    one.push(d)
    let raw = diagnostics.to_json_array(one)
    assert json.validate(raw)
    assert str.contains(raw, "\"fix_hint\"")
    assert str.contains(raw, "\"good_example\"")
    assert str.contains(raw, "\"line\":9")

    var many = Vec[diagnostics.Diagnostic].new()
    var i = 0
    while i < 10 {
        many.push(diagnostics.from_rule("src/core/a.grace", i, "b32", "missing tenant"))
        i += 1
    }
    let text = diagnostics.report_text(many, 2)
    assert str.contains(text, "b32|src/core/a.grace:0|")
    assert str.contains(text, "... truncated (8 more diagnostics)")
    assert str.len(diagnostics.report_json(many)) > 0
}
