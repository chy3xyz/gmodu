// Multi-tenant / route-permission / response-exposure advisory rules and CI JSON report.

use std.str
use std.json.{JsonDoc, validate as json_valid}
use cli.audit_rules
use cli.ci_report

test "is_ignored recognizes blanket, rule-specific, prefixed and tenant-global markers" {
    assert audit_rules.is_ignored("// audit: ignore", audit_rules.RULE_B32)
    assert audit_rules.is_ignored("// audit: ignore", audit_rules.RULE_B35)
    assert audit_rules.is_ignored("// AUDIT: IGNORE B32", audit_rules.RULE_B32)
    assert audit_rules.is_ignored("// audit: ignore 32", audit_rules.RULE_B32)
    assert audit_rules.is_ignored("// audit: ignore b32, b34 // reason", audit_rules.RULE_B32)
    assert audit_rules.is_ignored("// audit: ignore b32, b34 // reason", audit_rules.RULE_B34)
    assert !audit_rules.is_ignored("// audit: ignore b32, b34 // reason", audit_rules.RULE_B33)
    assert audit_rules.is_ignored("// tenant: global", audit_rules.RULE_B32)
    assert audit_rules.is_ignored("// TENANT: GLOBAL // legacy table", audit_rules.RULE_B32)
    assert !audit_rules.is_ignored("// tenant: global", audit_rules.RULE_B33)
    assert !audit_rules.is_ignored("// ordinary comment", audit_rules.RULE_B32)
    assert audit_rules.is_ignored("let q = \"SELECT 1\" // audit: ignore b32", audit_rules.RULE_B32)
}

test "b32 blocks id-only SQL and honors ignore and tenant-global exemptions" {
    var sb = StringBuilder.new()
    sb.push_str("let a = \"SELECT * FROM orders WHERE id = $$1\"\n")
    sb.push_str("// audit: ignore b32\n")
    sb.push_str("let b = \"UPDATE orders SET title = ? WHERE id = ?\"\n")
    sb.push_str("// TENANT: GLOBAL\n")
    sb.push_str("let c = \"DELETE FROM orders WHERE id = ?\"\n")
    sb.push_str("let d = \"SELECT * FROM orders WHERE tenant_id = $$1 AND id = $$2\"\n")
    sb.push_str("let e = \"SELECT * FROM orders WHERE status = ?\"\n")
    sb.push_str("let f = \"DELETE FROM orders \"\n")
    sb.push_str("+ \"WHERE id = ?\"\n")
    sb.push_str("let g = \"SELECT * FROM users WHERE id = ?\" // audit: ignore 32\n")
    let rep = audit_rules.scan_source("src/data/repo.grace", sb.finish())
    assert rep.checked == 10
    assert rep.blockers == 2
    assert rep.advisories == 0
    assert rep.findings.len() == 2
    assert str.eq(rep.findings[0].file, "src/data/repo.grace")
    assert rep.findings[0].line == 1
    assert str.eq(rep.findings[0].rule, audit_rules.RULE_B32)
    assert str.eq(rep.findings[0].severity, audit_rules.SEVERITY_BLOCKER)
    assert rep.findings[1].line == 8
}

test "b33 reports hardcoded default tenant fallback as advisory" {
    var sb = StringBuilder.new()
    sb.push_str("let tid = getTenantId(ctx) ?? 1\n")
    sb.push_str("let tid2 = ctx.tenant_id catch 1\n")
    sb.push_str("let tid3 = getTenantId(ctx) orelse 1\n")
    sb.push_str("fn getTenantId(ctx) -> i64 { return 1 }\n")
    sb.push_str("// audit: ignore b33\n")
    sb.push_str("let tid4 = getTenantId(ctx) ?? 1\n")
    sb.push_str("let tid5 = getTenantId(ctx) ?? 1 // audit: ignore\n")
    let rep = audit_rules.scan_source("src/api/tenant.grace", sb.finish())
    assert rep.checked == 7
    assert rep.blockers == 0
    assert rep.advisories == 4
    assert rep.findings.len() == 4
    assert rep.findings[0].line == 1
    assert rep.findings[3].line == 4
    var i: i64 = 0
    while i < rep.findings.len() {
        assert str.eq(rep.findings[i].rule, audit_rules.RULE_B33)
        assert str.eq(rep.findings[i].severity, audit_rules.SEVERITY_ADVISORY)
        i += 1
    }
}

test "b34 reports jwt routes without permission and accepts explicit empty permission" {
    var sb = StringBuilder.new()
    sb.push_str("RouteSpec.new(\"GET\", \"/api/orders\", h, RouteMeta.new()) // AUTH_JWT\n")
    sb.push_str("RouteSpec.new(\"GET\", \"/api/orders\", h, RouteMeta.new().with_permission(\"order:read\")) // AUTH_JWT\n")
    sb.push_str("RouteSpec.new(\"GET\", \"/api/orders\", h, RouteMeta.new()).permission = \"\" // AUTH_JWT\n")
    sb.push_str("RouteSpec.new(\"GET\", \"/api/health\", h, RouteMeta.new().public())\n")
    sb.push_str("// audit: ignore b34\n")
    sb.push_str("RouteSpec.new(\"POST\", \"/api/orders\", h, RouteMeta.new()) // AUTH_JWT\n")
    sb.push_str("RouteSpec.new(\"POST\", \"/api/orders\", h, RouteMeta.new()) // auth = \"jwt\"\n")
    sb.push_str("let r = RouteSpec.new(\"POST\", \"/api/orders\", h, RouteMeta.new()) // AUTH_JWT\n")
    sb.push_str(".permission = \"\"\n")
    let rep = audit_rules.scan_source("src/api/orders.grace", sb.finish())
    assert rep.checked == 9
    assert rep.blockers == 0
    assert rep.advisories == 2
    assert rep.findings[0].line == 1
    assert rep.findings[1].line == 7
    assert str.eq(rep.findings[0].rule, audit_rules.RULE_B34)
    assert str.eq(rep.findings[0].severity, audit_rules.SEVERITY_ADVISORY)
}

test "b35 reports sensitive entity fields in Response.json" {
    var sb = StringBuilder.new()
    sb.push_str("Response.json({\"password_hash\": u.hash, \"email\": u.email})\n")
    sb.push_str("Response.json({\"private_key\": k})\n")
    sb.push_str("Response.json({\"api_token\": t})\n")
    sb.push_str("Response.json({\"client_secret\": s})\n")
    sb.push_str("Response.json({\"id\": u.id, \"name\": u.name})\n")
    sb.push_str("// audit: ignore B35\n")
    sb.push_str("Response.json({\"token\": t})\n")
    let rep = audit_rules.scan_source("src/api/handler.grace", sb.finish())
    assert rep.checked == 7
    assert rep.blockers == 0
    assert rep.advisories == 4
    assert rep.findings[0].line == 1
    assert rep.findings[3].line == 4
    assert str.eq(rep.findings[0].rule, audit_rules.RULE_B35)
    assert str.eq(rep.findings[0].severity, audit_rules.SEVERITY_ADVISORY)
}

test "merge_reports aggregates counts and preserves findings" {
    let r1 = audit_rules.scan_source("a.grace", "let q = \"SELECT * FROM orders WHERE id = ?\"\nlet x = 1\n")
    let r2 = audit_rules.scan_source("b.grace", "Response.json({\"secret\": s})\n")
    var reports = Vec[audit_rules.AuditReport].new()
    reports.push(r1)
    reports.push(r2)
    let merged = audit_rules.merge_reports(reports)
    assert merged.checked == 3
    assert merged.blockers == 1
    assert merged.advisories == 1
    assert merged.findings.len() == 2
    assert str.eq(merged.findings[0].file, "a.grace")
    assert str.eq(merged.findings[1].file, "b.grace")
    assert str.eq(merged.findings[1].rule, audit_rules.RULE_B35)
}

test "report_json emits compact JSON and report_text bounds finding output" {
    var sb = StringBuilder.new()
    sb.push_str("let q = \"DELETE FROM orders WHERE id = ?\"\n")
    sb.push_str("let tid = getTenantId(ctx) ?? 1\n")
    sb.push_str("Response.json({\"token\": t})\n")
    let rep = audit_rules.scan_source("demo.grace", sb.finish())
    let j = audit_rules.report_json(rep)
    assert json_valid(j)
    let doc = JsonDoc.parse(j)
    assert doc.get_i64("checked") == 3
    assert doc.get_i64("blockers") == 1
    assert doc.get_i64("advisories") == 2
    assert str.contains(j, "\"rule\":\"b32\"")
    assert str.contains(j, "\"severity\":\"blocker\"")
    assert str.contains(j, "\"file\":\"demo.grace\"")

    let dense = audit_rules.report_text(rep, 2)
    assert str.contains(dense, "[blocker] b32 demo.grace:1")
    assert str.contains(dense, "[advisory] b33 demo.grace:2")
    assert !str.contains(dense, "demo.grace:3")
    assert str.ends_with(dense, "... and 1 more")
    assert str.eq(audit_rules.report_text(rep, 0), "... and 3 more")
    assert !str.contains(audit_rules.report_text(rep, 10), "... and")
}

test "ci_report add/finalize/to_json/limited_log/exit_code" {
    var rep = ci_report.new()
    rep.add("doctor", true, "0 findings")
    rep.add("harden", false, "dynamic_sql")
    rep.add("audit", false, "b32 blocker")
    let final_rep = rep.finalize()
    assert !final_rep.ok
    assert final_rep.gates.len() == 3
    assert final_rep.errors.len() == 2
    assert str.eq(final_rep.errors.get(0), "harden: dynamic_sql")
    assert str.eq(final_rep.errors.get(1), "audit: b32 blocker")

    let j = ci_report.to_json(final_rep)
    assert json_valid(j)
    let doc = JsonDoc.parse(j)
    assert !doc.get_bool("ok")
    assert str.contains(j, "\"name\":\"harden\"")
    assert str.contains(j, "\"detail\":\"dynamic_sql\"")

    assert ci_report.exit_code(final_rep) == 1
    assert str.eq(ci_report.limited_log(final_rep, 1), "harden: dynamic_sql\n... truncated (1 more lines)")
    assert str.eq(ci_report.limited_log(final_rep, 2), "harden: dynamic_sql\naudit: b32 blocker")

    var clean = ci_report.new()
    clean.add("doctor", true, "clean")
    let clean_final = clean.finalize()
    assert clean_final.ok
    assert ci_report.exit_code(clean_final) == 0
    assert str.eq(ci_report.limited_log(clean_final, 10), "ci: all gates passed")
    assert str.contains(ci_report.to_json(clean_final), "\"errors\":[]")
    assert str.contains(ci_report.to_json(clean_final), "\"ok\":true")
}

test "limited_log bounds CI stdout to 40 lines" {
    var rep = ci_report.new()
    var i: i64 = 0
    while i < 50 {
        rep.add("gate" + str.from_i64(i), false, "failed")
        i += 1
    }
    let final_rep = rep.finalize()
    assert final_rep.errors.len() == 50
    let log = ci_report.limited_log(final_rep, 39)
    assert str.lines(log).len() == 40
    assert str.contains(log, "... truncated (11 more lines)")
}
