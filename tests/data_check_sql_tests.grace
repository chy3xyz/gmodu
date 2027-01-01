// Offline SQL placeholder balance and source-level injection-risk checks.

use std.str
use std.json.{JsonDoc, validate as json_valid}
use data.check_sql

test "positional ? placeholders balance when consistently used" {
    assert str.eq(check_sql.check_placeholder_balance("SELECT * FROM orders WHERE id = ?"), "")
    assert str.eq(check_sql.check_placeholder_balance("SELECT * FROM orders WHERE a = ? AND b = ?"), "")
    assert str.eq(check_sql.check_placeholder_balance("UPDATE orders SET title = ? WHERE id = ?"), "")
    assert str.eq(check_sql.check_placeholder_balance("DELETE FROM orders WHERE id = ?"), "")
    assert str.eq(check_sql.check_placeholder_balance("SELECT 1"), "")
    // ? inside a SQL string literal or -- comment is not a placeholder.
    assert str.eq(check_sql.check_placeholder_balance("SELECT * FROM t WHERE s = '?' AND id = $$1"), "")
    assert str.eq(check_sql.check_placeholder_balance("SELECT ? -- ? comment"), "")
}

test "numbered $$1..$$n placeholders are accepted when contiguous" {
    assert str.eq(check_sql.check_placeholder_balance("SELECT * FROM t WHERE a = $$1 AND b = $$2"), "")
    assert str.eq(check_sql.check_placeholder_balance("INSERT INTO t(a,b,c) VALUES($$1,$$2,$$3)"), "")
    assert str.eq(check_sql.check_placeholder_balance("UPDATE t SET a = $$1, b = $$2 WHERE id = $$3"), "")
    assert str.eq(check_sql.check_placeholder_balance("SELECT * FROM t WHERE a = $$2 AND b = $$1"), "")
}

test "gaps, zero index, duplicates and mixed placeholders are rejected" {
    assert str.eq(check_sql.check_placeholder_balance("SELECT * FROM t WHERE a = $$1 AND b = $$3"), check_sql.CODE_PARAM_GAP)
    assert str.eq(check_sql.check_placeholder_balance("SELECT * FROM t WHERE a = $$0"), check_sql.CODE_PARAM_ZERO)
    assert str.eq(check_sql.check_placeholder_balance("SELECT * FROM t WHERE a = $$1 AND b = $$1"), check_sql.CODE_PARAM_GAP)
    assert str.eq(check_sql.check_placeholder_balance("SELECT * FROM t WHERE a = ? AND b = $$2"), check_sql.CODE_MIXED)
}

test "check_source scans SQL literals and reports line-numbered issues" {
    var sb = StringBuilder.new()
    sb.push_str("fn demo() {\n")
    sb.push_str("    let a = \"SELECT * FROM t WHERE a = ? AND b = ?\"\n")
    sb.push_str("    let b = sql\"UPDATE t SET a = $$1, b = $$3\"\n")
    sb.push_str("    let c = \"not sql but has ?\"\n")
    sb.push_str("}\n")
    let rep = check_sql.check_source("src/data/demo.grace", sb.finish())
    assert rep.checked == 2
    assert rep.issues.len() == 1
    assert str.eq(rep.issues[0].file, "src/data/demo.grace")
    assert rep.issues[0].line == 3
    assert str.eq(rep.issues[0].code, check_sql.CODE_PARAM_GAP)
    let j = check_sql.report_json(rep)
    assert json_valid(j)
    assert str.contains(j, "\"checked\":2")
    assert str.contains(j, "\"line\":3")
    assert str.contains(j, "sql_param_gap")
}

test "check_source flags single-quoted $$var interpolation as injection risk" {
    var sb = StringBuilder.new()
    sb.push_str("let safe = \"SELECT * FROM t WHERE a = ?\"\n")
    sb.push_str("let bad = 'SELECT * FROM t WHERE name = $$user'\n")
    sb.push_str("let fine = 'SELECT * FROM t WHERE name = literal'\n")
    let rep = check_sql.check_source("src/data/risk.grace", sb.finish())
    assert rep.checked == 1
    assert rep.issues.len() == 1
    assert str.eq(rep.issues[0].code, check_sql.CODE_INJECTION)
    assert rep.issues[0].line == 2
    let j = check_sql.report_json(rep)
    assert json_valid(j)
    assert str.contains(j, "sql_injection_risk")
    assert str.contains(j, "src/data/risk.grace")
}

test "report_json emits clean reports with empty issue array" {
    let rep = check_sql.check_source("clean.grace", "let q = \"DELETE FROM t WHERE id = ?\"\n")
    assert rep.checked == 1
    assert rep.issues.len() == 0
    let j = check_sql.report_json(rep)
    assert json_valid(j)
    assert str.contains(j, "\"checked\":1")
    assert str.contains(j, "\"issues\":[]")
}
