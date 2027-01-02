//! AI-First P2-1 tests: DDL/manifest planning, 32-route rendering,
//! fail-closed diagnostics, generated-file writes and redacted JSON reports.

use std.fs
use std.json
use std.str
use cli.scaffold_spec

fn fixture(path: str) -> str with fs.Read {
    let raw = fs.read_text(path)
    if str.len(raw) > 0 { return raw }
    fs.read_text("/Users/nx3/ws_outrepo/gmodu/" + path)
}

fn sample_sql() -> str {
    r#"CREATE TABLE IF NOT EXISTS demo_tenant (id BIGINT, tenant_id BIGINT NOT NULL, code TEXT);
CREATE TABLE demo_order (id BIGINT, tenant_id BIGINT NOT NULL, amount BIGINT);
CREATE TABLE demo_audit (id BIGINT, event TEXT);"#
}

fn sample_manifest() -> str {
    r#"{"code":"healing","module_flags":{"life_core":true,"billing":true,"insurance_core":false},"deny_topics":["medical_diagnosis","privacy_leak"]}"#
}

fn count_routes(routes: StrVec, scope: str) -> i64 {
    var n: i64 = 0
    var i: i64 = 0
    while i < routes.len() {
        let parts = str.split(routes.get(i), " ")
        if parts.len() == 5 && str.eq(parts.get(1), scope) { n += 1 }
        i += 1
    }
    n
}

fn blocker_count(plan: scaffold_spec.SpecPlan) -> i64 {
    var n: i64 = 0
    var i: i64 = 0
    while i < plan.findings.len() {
        if str.eq(plan.findings[i].severity, "blocker") { n += 1 }
        i += 1
    }
    n
}

fn has_rule(plan: scaffold_spec.SpecPlan, rule: str) -> bool {
    var i: i64 = 0
    while i < plan.findings.len() {
        if str.eq(plan.findings[i].rule, rule) { return true }
        i += 1
    }
    false
}

test "plan_from_spec extracts tables, tenant tables, flags and 32 routes" {
    let plan = scaffold_spec.plan_from_spec(sample_sql(), sample_manifest(), "demo_app")
    assert str.eq(plan.app_name, "demo_app")
    assert str.eq(plan.pack_code, "healing")
    assert plan.tables.len() == 3
    assert plan.tenant_tables.len() == 2
    assert str.eq(plan.tables.get(0), "demo_tenant")
    assert str.eq(plan.tables.get(1), "demo_order")
    assert plan.flags.len() == 2
    assert str.eq(plan.flags.get(0), "life_core")
    assert str.eq(plan.flags.get(1), "billing")
    assert plan.deny_topics.len() == 2
    assert plan.routes.len() == 32
    assert count_routes(plan.routes, "admin-api") == 19
    assert count_routes(plan.routes, "app-api") == 10
    assert count_routes(plan.routes, "public") == 3
    assert blocker_count(plan) == 1
    assert has_rule(plan, "tenant_missing")
}

test "real healing_mvp fixtures yield 20 tables, 32 routes, 7 deny topics and 11 flags" {
    let sql = fixture("examples/healing_mvp/schema.sql")
    let manifest = fixture("examples/healing_mvp/pack_healing.json")
    let plan = scaffold_spec.plan_from_spec(sql, manifest, "healing_mvp")
    assert str.eq(plan.pack_code, "healing")
    assert plan.tables.len() == 20
    assert plan.tenant_tables.len() == 20
    assert plan.routes.len() == 32
    assert plan.flags.len() == 11
    assert str_vec_has(plan.flags, "life_core")
    assert str_vec_has(plan.flags, "content")
    assert !str_vec_has(plan.flags, "insurance_core")
    assert plan.deny_topics.len() == 7
    assert str_vec_has(plan.deny_topics, "medical_diagnosis")
    assert str_vec_has(plan.deny_topics, "privacy_leak")
    assert blocker_count(plan) == 0
    assert str.eq(plan.tables.get(0), "system_tenant")
    assert str.eq(plan.tables.get(19), "gmodu_outbox")
}

fn str_vec_has(list: StrVec, needle: str) -> bool {
    var i: i64 = 0
    while i < list.len() {
        if str.eq(list.get(i), needle) { return true }
        i += 1
    }
    false
}

test "public routes are exactly the three /p/:slug entries" {
    let plan = scaffold_spec.plan_from_spec("", "", "probe")
    assert plan.routes.len() == 32
    assert str.contains(plan.routes.get(19), "GET public /p/:slug - true")
    assert str.contains(plan.routes.get(20), "POST public /p/:slug/assessment - true")
    assert str.contains(plan.routes.get(21), "POST public /p/:slug/utm - true")
    var i: i64 = 0
    var pub_count: i64 = 0
    while i < plan.routes.len() {
        if str.ends_with(plan.routes.get(i), " true") { pub_count += 1 }
        i += 1
    }
    assert pub_count == 3
}

test "invalid manifest and empty manifest are fail-closed with default pack code" {
    let bad = scaffold_spec.plan_from_spec(sample_sql(), "{not valid json", "probe")
    assert str.eq(bad.pack_code, "default")
    assert bad.flags.len() == 4
    assert bad.routes.len() == 32
    assert has_rule(bad, "manifest_invalid")
    assert blocker_count(bad) == 2

    let bad_code = scaffold_spec.plan_from_spec(sample_sql(),
        r#"{"code":"BAD CODE!","module_flags":{"life_core":true}}"#, "probe")
    assert str.eq(bad_code.pack_code, "default")
    assert has_rule(bad_code, "manifest_code_invalid")

    let empty = scaffold_spec.plan_from_spec(sample_sql(), "", "probe")
    assert str.eq(empty.pack_code, "default")
    assert empty.flags.len() == 4
    assert empty.routes.len() == 32
    assert blocker_count(empty) == 1
}

test "missing tenant_id emits a blocker and never fabricates a tenant table" {
    let sql = "CREATE TABLE public_metrics (id BIGINT, day DATE);"
    let plan = scaffold_spec.plan_from_spec(sql, sample_manifest(), "probe")
    assert plan.tables.len() == 1
    assert plan.tenant_tables.len() == 0
    assert has_rule(plan, "tenant_missing")
    assert blocker_count(plan) == 1
    assert str.eq(plan.findings[0].severity, "blocker")
    assert str.contains(scaffold_spec.report_json(plan), "\"rule\":\"tenant_missing\"")
    assert !str.contains(scaffold_spec.report_json(plan), "CREATE TABLE")
}

test "render_scope_table emits all 32 add calls and app_scope helpers" {
    let plan = scaffold_spec.plan_from_spec("", "", "probe")
    let code = scaffold_spec.render_scope_table(plan)
    assert str.contains(code, "use api.app_scope")
    assert str.contains(code, "fn scope_route(")
    assert str.contains(code, "fn add(")
    assert str.contains(code, "pub fn build_scope_table() -> ScopeTable")
    assert str.contains(code, "app_scope.SCOPE_ADMIN")
    assert str.contains(code, "app_scope.SCOPE_APP")
    assert str.contains(code, "app_scope.SCOPE_PUBLIC")
    assert str.contains(code, r#"tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/life/contracts", "life:contract:read", false)"#)
    assert str.contains(code, r#"tbl = add(tbl, app_scope.SCOPE_PUBLIC, "GET", "/p/:slug", "", true)"#)
    var count: i64 = 0
    var pos: i64 = 0
    while pos < str.len(code) {
        let next = str.find(str.slice(code, pos, str.len(code)), "tbl = add(")
        if next < 0 { break }
        count += 1
        pos = pos + next + 1
    }
    assert count == 32
}

test "render_module carries declarative annotations and no unsafe constructs" {
    let plan = scaffold_spec.plan_from_spec(sample_sql(), sample_manifest(), "probe")
    let code = scaffold_spec.render_module(plan)
    assert str.contains(code, "use std.str")
    assert str.contains(code, "use std.json")
    assert str.contains(code, "// @tenant_required")
    assert str.contains(code, "// @bounded(limit=200)")
    assert str.contains(code, "// @redact")
    assert str.contains(code, "// @fail_closed")
    assert str.contains(code, "pub fn check_context(")
    assert str.contains(code, "pub fn report_json(")
    assert !str.contains(code, "static mut")
    assert !str.contains(code, "COALESCE(tenant_id")
    assert !str.contains(code, "while true")
    assert !str.contains(code, "$1")
    assert !str.contains(code, "SELECT ")
}

test "render_test_stub asserts tenant fail-closed, annotations and error registry" {
    let plan = scaffold_spec.plan_from_spec(sample_sql(), sample_manifest(), "probe")
    let code = scaffold_spec.render_test_stub(plan)
    assert str.contains(code, "use core.error_codes")
    assert str.contains(code, "use core.contract_annotations")
    assert str.contains(code, "use std.json")
    assert str.contains(code, "tenant_missing")
    assert str.contains(code, "parse_annotation")
    assert str.contains(code, "validate_catalog")
    assert str.contains(code, "build_scope_table()")
    assert str.contains(code, "gmodu:harden-ignore")
    assert str.contains(code, "audit: ignore b32")
    assert !str.contains(code, "static mut")
}

test "report_json is valid, redacted and carries curated counts" {
    let plan = scaffold_spec.plan_from_spec(
        fixture("examples/healing_mvp/schema.sql"),
        fixture("examples/healing_mvp/pack_healing.json"), "healing_mvp")
    let raw = scaffold_spec.report_json(plan)
    assert json.validate(raw)
    assert str.contains(raw, "\"ok\":true")
    assert str.contains(raw, "\"tables\":20")
    assert str.contains(raw, "\"tenant_tables\":20")
    assert str.contains(raw, "\"routes\":32")
    assert str.contains(raw, "\"admin_routes\":19")
    assert str.contains(raw, "\"app_routes\":10")
    assert str.contains(raw, "\"public_routes\":3")
    assert str.contains(raw, "\"deny_topics\":[\"medical_diagnosis\"")
    assert !str.contains(raw, "sk-")
    assert !str.contains(raw, "Authorization")
    assert !str.contains(raw, "CREATE TABLE")
}

test "write_plan writes three files and rejects blocked plans without half-write" {
    let root = fs.make_temp_dir("gmodu_scaffold_spec_")
    assert str.len(root) > 0
    let plan = scaffold_spec.plan_from_spec(
        fixture("examples/healing_mvp/schema.sql"),
        fixture("examples/healing_mvp/pack_healing.json"), "healing_mvp")
    let summary = scaffold_spec.write_plan(plan, root)
    assert json.validate(summary)
    assert str.contains(summary, "\"ok\":true")
    let scope_path = fs.path_join(fs.path_join(root, "src"), "cli/healing_mvp_scope.grace")
    let module_path = fs.path_join(fs.path_join(root, "src"), "cli/healing_mvp_module.grace")
    let test_path = fs.path_join(root, "tests/healing_mvp_spec_tests.grace")
    assert fs.exists(scope_path)
    assert fs.exists(module_path)
    assert fs.exists(test_path)
    assert str.eq(fs.read_text(scope_path), scaffold_spec.render_scope_table(plan))
    assert str.eq(fs.read_text(module_path), scaffold_spec.render_module(plan))
    assert str.eq(fs.read_text(test_path), scaffold_spec.render_test_stub(plan))

    let bad = scaffold_spec.plan_from_spec("CREATE TABLE no_tenant (id BIGINT);", "", "bad_app")
    let blocked = scaffold_spec.write_plan(bad, root)
    assert str.starts_with(blocked, "error|")
    assert !fs.exists(fs.path_join(fs.path_join(root, "src"), "cli/bad_app_scope.grace"))
    assert fs.remove_all(root)
    assert !fs.exists(root)
}
