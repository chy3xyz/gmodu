// Tests for the six-class fail-closed property catalog and suite generator (P2-2).

use std.fs
use std.json
use std.str
use cli.diagnostics
use cli.property_tests

fn all_keyword_source() -> str {
    "tenant_id limit units event_key payload envelope permission scope deny_topics control\n"
}

fn count_marker(text: str, marker: str) -> i64 {
    let parts = str.split(text, marker)
    let n = parts.len() - 1
    if n < 0 { 0 } else if n > 100 { 100 } else { n }
}

fn make_fixture_root() -> str with fs.Read + fs.Write {
    let root = fs.make_temp_dir("gmodu_prop_")
    assert root != ""
    assert fs.mkdir_all(fs.path_join(root, "src/data"))
    assert fs.write_text(fs.path_join(root, "src/data/orders.grace"),
        "// tenant limit units event_key payload envelope permission scope deny_topics control\n" +
        "pub fn tenant_limit(tenant: str, units: i64, event_key: str) -> bool {\n" +
        "    let payload = \"\"\n" +
        "    true\n" +
        "}\n")
    root
}

test "catalog covers exactly six canonical fail-closed properties" {
    let docs = property_tests.all_properties()
    assert docs.len() == 6
    assert str.eq(docs[0].id, "PROP-01")
    assert str.eq(docs[0].category, "tenant")
    assert str.eq(docs[1].id, "PROP-02")
    assert str.eq(docs[1].category, "quota")
    assert str.eq(docs[2].id, "PROP-03")
    assert str.eq(docs[2].category, "idempotency")
    assert str.eq(docs[3].id, "PROP-04")
    assert str.eq(docs[3].category, "payload")
    assert str.eq(docs[4].id, "PROP-05")
    assert str.eq(docs[4].category, "authorization")
    assert str.eq(docs[5].id, "PROP-06")
    assert str.eq(docs[5].category, "control_chars")

    var i = 0
    while i < docs.len() {
        assert str.len(docs[i].invariant) > 10
        assert str.len(docs[i].bad_example) > 10
        assert str.len(docs[i].good_example) > 10
        assert str.len(docs[i].rule) > 0
        assert !str.contains(docs[i].bad_example, "sk-")
        assert !str.contains(docs[i].good_example, "sk-")
        i += 1
    }
}

test "catalog_json is valid JSON and redacted" {
    let raw = property_tests.catalog_json()
    assert json.validate(raw)
    assert str.contains(raw, "\"count\":6")
    assert str.contains(raw, "\"id\":\"PROP-01\"")
    assert str.contains(raw, "\"category\":\"control_chars\"")
    assert str.contains(raw, "\"rule\":\"b32\"")
    assert !str.contains(raw, "sk-")
}

test "generate_for matches all six keyword families with generic assertions" {
    let cases = property_tests.generate_for("src/data/orders.grace", all_keyword_source())
    assert cases.len() == 6
    assert str.eq(cases[0].id, "PROP-01")
    assert str.eq(cases[0].category, "tenant")
    assert str.eq(cases[0].target, "src/data/orders.grace")
    assert str.eq(cases[0].rule, "b32")
    assert str.contains(cases[0].body, "error_codes.http_status(\"tenant_mismatch\")")
    assert str.eq(cases[1].id, "PROP-02")
    assert str.contains(cases[1].body, "budget.validate(\"PAGE_LIMIT\", 201)")
    assert str.eq(cases[2].id, "PROP-03")
    assert str.contains(cases[2].body, "contract_annotations.parse_annotation")
    assert str.eq(cases[3].id, "PROP-04")
    assert str.contains(cases[3].body, "budget.validate(\"WS_ENVELOPE\", 8193)")
    assert str.eq(cases[4].id, "PROP-05")
    assert str.contains(cases[4].body, "error_codes.http_status(\"scope_forbidden\")")
    assert str.eq(cases[5].id, "PROP-06")
    assert str.contains(cases[5].body, "error_codes.is_redacted(\"llm_guard_deny\")")
    assert str.contains(cases[5].body, "diagnostics.from_rule")
}

test "generate_for is keyword-driven and redacts target paths" {
    let tenant_only = property_tests.generate_for("src/data/a.grace", "tenant_id check")
    assert tenant_only.len() == 1
    assert str.eq(tenant_only[0].id, "PROP-01")

    let quota_only = property_tests.generate_for("src/data/a.grace", "max units per call")
    assert quota_only.len() == 1
    assert str.eq(quota_only[0].id, "PROP-02")

    let idem_only = property_tests.generate_for("src/data/a.grace", "dedup by event_key")
    assert idem_only.len() == 1
    assert str.eq(idem_only[0].id, "PROP-03")

    let payload_only = property_tests.generate_for("src/api/a.grace", "ws envelope")
    assert payload_only.len() == 1
    assert str.eq(payload_only[0].id, "PROP-04")

    let auth_only = property_tests.generate_for("src/api/a.grace", "check permission")
    assert auth_only.len() == 1
    assert str.eq(auth_only[0].id, "PROP-05")

    let ctrl_only = property_tests.generate_for("src/ai/a.grace", "deny_topics filter")
    assert ctrl_only.len() == 1
    assert str.eq(ctrl_only[0].id, "PROP-06")

    let none = property_tests.generate_for("src/x.grace", "pub fn ping() -> bool { true }")
    assert none.len() == 0

    let secret_like = property_tests.generate_for("src/x.grace sk-abcdefghijklmnop", "tenant") // gmodu:harden-ignore: redaction fixture
    assert secret_like.len() == 1
    assert str.contains(secret_like[0].target, "sk-<redacted>") // gmodu:harden-ignore: redaction fixture
    assert !str.contains(secret_like[0].target, "sk-abcdefghijklmnop") // gmodu:harden-ignore: redaction fixture
}

test "build_suite fails closed on empty changed list" {
    let suite = property_tests.build_suite("src", StrVec.new())
    assert suite.files == 0
    assert suite.cases.len() == 0
    assert suite.findings.len() == 1
    assert str.eq(suite.findings[0].rule, "missing_changed_files")
    assert str.eq(suite.findings[0].severity, diagnostics.SEVERITY_BLOCKER)
    let raw = property_tests.report_json(suite)
    assert json.validate(raw)
    assert str.contains(raw, "\"missing_changed_files\"")
}

test "build_suite reads existing grace files and skips missing ones" {
    let root = make_fixture_root()
    defer { assert fs.remove_all(root) }

    var changed = StrVec.new()
    changed.push("src/data/orders.grace")
    changed.push("src/data/missing.grace")
    changed.push("README.md")
    changed.push("src/data/../escape.grace")
    let suite = property_tests.build_suite(root, changed)
    assert suite.files == 1
    assert suite.cases.len() == 6
    assert suite.findings.len() == 2
    assert str.eq(suite.findings[0].rule, "missing_changed_file")
    assert str.eq(suite.findings[0].severity, diagnostics.SEVERITY_ADVISORY)
    assert str.eq(suite.findings[1].rule, "unsafe_changed_path")
}

test "render_suite produces compilable imports and deduplicates properties" {
    let root = make_fixture_root()
    defer { assert fs.remove_all(root) }

    var changed = StrVec.new()
    changed.push("src/data/orders.grace")
    let suite = property_tests.build_suite(root, changed)
    let src = property_tests.render_suite(suite)
    assert str.contains(src, "use std.str\n")
    assert str.contains(src, "use src.core.budget\n")
    assert str.contains(src, "use src.core.error_codes\n")
    assert str.contains(src, "use src.core.contract_annotations\n")
    assert str.contains(src, "use src.cli.diagnostics\n")
    assert count_marker(src, "test \"") == 6
    assert str.contains(src, "test \"PROP-01 tenant fail-closed\" {")
    assert str.contains(src, "test \"PROP-06 control_chars fail-closed\" {")
    assert !str.contains(src, "static mut")
    assert !str.contains(src, "sk-")

    // Duplicated property IDs must not produce duplicated test functions.
    var dup = Vec[property_tests.PropertyCase].new()
    dup.push(suite.cases[0])
    dup.push(suite.cases[0])
    dup.push(suite.cases[1])
    let dup_suite = property_tests.PropertySuite { files: 1, cases: dup, findings: Vec[diagnostics.Diagnostic].new() }
    let dup_src = property_tests.render_suite(dup_suite)
    assert count_marker(dup_src, "test \"") == 2
    assert count_marker(dup_src, "PROP-01") == 1

    let empty_suite = property_tests.PropertySuite { files: 0, cases: Vec[property_tests.PropertyCase].new(), findings: Vec[diagnostics.Diagnostic].new() }
    assert str.contains(property_tests.render_suite(empty_suite), "assert false")
}

test "write_suite writes sanitized path and rejects unsafe out_dir" {
    let root = make_fixture_root()
    defer { assert fs.remove_all(root) }
    let out = fs.make_temp_dir("gmodu_prop_out_")
    defer { assert fs.remove_all(out) }

    var changed = StrVec.new()
    changed.push("src/data/orders.grace")
    let suite = property_tests.build_suite(root, changed)
    let path = property_tests.write_suite(suite, out)
    assert !str.starts_with(path, "error|")
    assert str.eq(path, fs.path_join(out, "orders_property_tests.grace"))
    assert fs.exists(path)
    let written = fs.read_text(path)
    assert str.contains(written, "test \"PROP-01 tenant fail-closed\" {")
    assert count_marker(written, "test \"") == 6

    let bad = property_tests.write_suite(suite, "../unsafe")
    assert str.starts_with(bad, "error|")

    let empty_suite = property_tests.PropertySuite { files: 0, cases: Vec[property_tests.PropertyCase].new(), findings: Vec[diagnostics.Diagnostic].new() }
    let default_path = property_tests.write_suite(empty_suite, out)
    assert str.eq(default_path, fs.path_join(out, "default_property_tests.grace"))
    assert fs.exists(default_path)
}

test "report_json is valid, bounded and redacted" {
    let root = make_fixture_root()
    defer { assert fs.remove_all(root) }
    var changed = StrVec.new()
    changed.push("src/data/orders.grace")
    let suite = property_tests.build_suite(root, changed)
    let raw = property_tests.report_json(suite)
    assert json.validate(raw)
    assert str.contains(raw, "\"files\":1")
    assert str.contains(raw, "\"cases\":6")
    assert str.contains(raw, "\"id\":\"PROP-01\"")
    assert str.contains(raw, "\"target\":\"src/data/orders.grace\"")
    assert !str.contains(raw, "sk-")
    assert str.len(raw) < 4000
}
