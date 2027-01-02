// Tests for the static resource-budget gate (cli.budget_check).

use std.fs
use std.json
use std.str
use cli.budget_check
use cli.diagnostics

fn count_rule(findings: Vec[diagnostics.Diagnostic], rule: str) -> i64 {
    var n: i64 = 0
    var i = 0
    while i < findings.len() {
        if str.eq(findings[i].rule, rule) { n += 1 }
        i += 1
    }
    n
}

fn blockers(findings: Vec[diagnostics.Diagnostic]) -> i64 {
    var n: i64 = 0
    var i = 0
    while i < findings.len() {
        if str.eq(findings[i].severity, diagnostics.SEVERITY_BLOCKER) { n += 1 }
        i += 1
    }
    n
}

test "scan_source hits all four rules with normalized diagnostics" {
    let src = "pub fn spin() {\n" +
        "    while true {\n" +
        "        x += 1\n" +
        "    }\n" +
        "}\n" +
        "pub fn grow() {\n" +
        "    var xs = Vec[i64].new()\n" +
        "    var i = 0\n" +
        "    while i < 10 { xs.push(i) }\n" +
        "}\n" +
        "pub fn dial(conn: net.TcpStream) -> bool with net.Tcp {\n" +
        "    return conn.write_all(Bytes.from_str(\"hi\"))\n" +
        "}\n" +
        "pub const PAGE_LIMIT: i64 = 500\n" +
        "let limit = 1000\n"
    let rep = budget_check.scan_source("src/core/fixture.grace", src)
    assert rep.files == 1
    assert count_rule(rep.findings, budget_check.RULE_UNBOUNDED_LOOP) == 1
    assert count_rule(rep.findings, budget_check.RULE_UNBOUNDED_GROWTH) == 1
    assert count_rule(rep.findings, budget_check.RULE_MISSING_TIMEOUT) == 1
    assert count_rule(rep.findings, budget_check.RULE_LIMIT_EXCEEDED) == 2
    var i = 0
    while i < rep.findings.len() {
        let d = rep.findings[i]
        assert str.eq(d.file, "src/core/fixture.grace")
        assert d.line > 0
        assert str.len(d.fix_hint) > 0
        assert str.len(d.good_example) > 0
        assert str.eq(d.severity, diagnostics.SEVERITY_BLOCKER)
            || str.eq(d.severity, diagnostics.SEVERITY_ADVISORY)
        i += 1
    }
    assert blockers(rep.findings) == 3
}

test "bounded loops, comments and gmodu:budget-ignore are not flagged" {
    let src = "// while true {\n" +
        "pub fn bounded() {\n" +
        "    var i = 0\n" +
        "    while true {\n" +
        "        i += 1\n" +
        "        if i > 8 { break }\n" +
        "    }\n" +
        "    while true { // gmodu:budget-ignore: proven finite\n" +
        "        i += 1\n" +
        "    }\n" +
        "}\n" +
        "pub const PAGE_LIMIT: i64 = 200\n" +
        "pub const MAX_LIMIT: i64 = 200\n" +
        "let limit = 200\n"
    let rep = budget_check.scan_source("src/core/safe.grace", src)
    assert rep.findings.len() == 0
    let adapter = budget_check.scan_source("src/ai/external_adapter.grace",
        "const MAX_IDENT_LEN: i64 = 128\n")
    assert adapter.findings.len() == 0
}

test "unbounded growth advisories are bounded to five per file" {
    var sb = StringBuilder.new()
    sb.push_str("pub fn many() {\n")
    var i = 0
    while i < 12 {
        sb.push_str("    while cond { xs.push(i) }\n")
        i += 1
    }
    sb.push_str("}\n")
    let rep = budget_check.scan_source("src/core/many.grace", sb.finish())
    assert count_rule(rep.findings, budget_check.RULE_UNBOUNDED_GROWTH) == 5
    assert blockers(rep.findings) == 0
}

test "TCP timeout guard suppresses missing_timeout advisory" {
    let safe = "pub fn dial(conn: net.TcpStream, timeout_ms: i64) -> bool with net.Tcp {\n" +
        "    let _ = timeout_ms\n" +
        "    return conn.write_all(Bytes.from_str(\"hi\"))\n" +
        "}\n"
    assert budget_check.scan_source("src/data/ok.grace", safe).findings.len() == 0
}

test "check_all scans fixtures and the current repository with zero blockers" {
    let root = fs.make_temp_dir("gmodu_budget_")
    assert root != ""
    assert fs.mkdir_all(fs.path_join(root, "src/core"))
    assert fs.write_text(fs.path_join(root, "src/core/bad.grace"),
        "while true {\n" +
        "    let secret_marker = \"sk-abcdefghijklmnop\"\n" + // gmodu:budget-ignore gmodu:harden-ignore: redaction fixture
        "}\n" +
        "pub const WS_ENVELOPE: i64 = 65536\n")
    defer { assert fs.remove_all(root) }

    let found = budget_check.check_all(root)
    assert found.files == 1
    assert count_rule(found.findings, budget_check.RULE_UNBOUNDED_LOOP) == 1
    assert count_rule(found.findings, budget_check.RULE_LIMIT_EXCEEDED) == 1
    let raw = budget_check.report_json(found)
    assert json.validate(raw)
    assert str.contains(raw, "\"blockers\":2")
    assert str.contains(raw, "\"fix_hint\"")
    assert str.contains(raw, "\"good_example\"")
    assert !str.contains(raw, "sk-abcdefghijklmnop") // gmodu:budget-ignore gmodu:harden-ignore: redaction fixture

    let repo = budget_check.check_all(".")
    assert repo.files >= 88
    let bad = blockers(repo.findings)
    assert bad == 0
    let repo_json = budget_check.report_json(repo)
    assert json.validate(repo_json)
    assert str.contains(repo_json, "\"blockers\":0")
    let text = budget_check.report_text(repo, 3)
    assert str.starts_with(text, "budget: files=")
}

test "report_text honors max_lines and redacts key material" {
    let rep = budget_check.scan_source("src/core/x.grace",
        "while true {\n" +
        "    let _ = \"sk-abcdefghijklmnop\"\n" + // gmodu:budget-ignore gmodu:harden-ignore: redaction fixture
        "}\n")
    let text = budget_check.report_text(rep, 0)
    assert str.starts_with(text, "budget: files=1 blockers=1 findings=1")
    assert !str.contains(text, "sk-abcdefghijklmnop") // gmodu:budget-ignore gmodu:harden-ignore: redaction fixture
}
