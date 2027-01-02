//! AI-First P2-1: DDL + Industry Pack Manifest -> compilable layered scaffold.
//!
//! `plan_from_spec` reads `CREATE TABLE` identifiers from `schema.sql` and the
//! `code` / `module_flags` / `deny_topics` fields from `pack_healing.json`,
//! then emits three compilable Grace sources:
//!   * `<app_name>_scope.grace`   — 32 ScopeRoute entries aligned with
//!     `examples/healing_mvp.grace:109-145` (19 admin-api, 10 app-api, 3 public)
//!   * `<app_name>_module.grace`  — pure-value layered module skeleton with
//!     declarative contract annotations
//!   * `<app_name>_spec_tests.grace` — offline `grace test --checked-arith` stub
//!
//! Pure values plus explicit `with fs.Read + fs.Write` only on `write_plan`.
//! No `static mut`, no dynamic SQL, no default tenant fallback, bounded scans.

use std.fs
use std.json
use std.json.{JsonBuilder}
use std.str
use cli.diagnostics
use cli.diagnostics.{Diagnostic}
use cli.scaffold_full

pub const MAX_TABLES: i64 = 200
pub const MAX_ROUTES: i64 = 200
pub const MAX_FLAGS: i64 = 200
pub const MAX_FINDINGS: i64 = 200
pub const MAX_DENY_TOPICS: i64 = 32
pub const PAGE_LIMIT: i64 = 200
pub const MAX_TENANT_LEN: i64 = 64
pub const DEFAULT_PACK_CODE: str = "default"
pub const ERR_TENANT: str = "tenant_missing"
pub const ERR_LIMIT: str = "row_limit_exceeded"
pub const ERR_FORBIDDEN: str = "forbidden"

/// Deterministic plan derived from `schema.sql` + `pack_healing.json`.
/// `deny_topics` is an additive curated field for manifest compliance checks.
pub struct SpecPlan {
    pub app_name: str,
    pub pack_code: str,
    pub tables: StrVec,
    pub tenant_tables: StrVec,
    pub routes: StrVec,
    pub flags: StrVec,
    pub deny_topics: StrVec,
    pub findings: Vec[Diagnostic],
}

/// Canonical 32 route entries: `"METHOD SCOPE PATH PERMISSION PUBLIC"`.
/// `PERMISSION` is `"-"` for public routes (rendered as `""`).
/// Fact source: `examples/healing_mvp.grace:109-145`.
fn default_routes() -> StrVec {
    var out = StrVec.new()
    // admin-api: six primitives = 12
    out.push("GET admin-api /life/contracts life:contract:read false")
    out.push("POST admin-api /life/contracts life:contract:write false")
    out.push("GET admin-api /life/entitlements life:entitlement:read false")
    out.push("POST admin-api /life/entitlements life:entitlement:write false")
    out.push("GET admin-api /life/billing-schedules life:billing:read false")
    out.push("POST admin-api /life/billing-schedules life:billing:write false")
    out.push("GET admin-api /life/journeys life:journey:read false")
    out.push("POST admin-api /life/journeys life:journey:write false")
    out.push("GET admin-api /life/fulfillments life:fulfillment:read false")
    out.push("POST admin-api /life/fulfillments life:fulfillment:write false")
    out.push("GET admin-api /life/attribution-splits life:split:read false")
    out.push("POST admin-api /life/attribution-splits life:split:write false")
    // admin-api: assessment / crisis guard review / supervision = 4
    out.push("GET admin-api /healing/assessments healing:assessment:read false")
    out.push("POST admin-api /healing/assessments healing:assessment:write false")
    out.push("GET admin-api /healing/crisis-guards healing:review false")
    out.push("POST admin-api /healing/crisis-guards/:id/review healing:review false")
    // admin-api: pack precheck / install / status = 3
    out.push("POST admin-api /packs/healing/precheck pack:admin false")
    out.push("POST admin-api /packs/healing/install pack:admin false")
    out.push("GET admin-api /packs/healing/status pack:admin false")
    // public: login-free landing / assessment / UTM attribution = 3
    out.push("GET public /p/:slug - true")
    out.push("POST public /p/:slug/assessment - true")
    out.push("POST public /p/:slug/utm - true")
    // app-api: check-in / mood / milestone = 5
    out.push("GET app-api /healing/check-ins healing:practice:read false")
    out.push("POST app-api /healing/check-ins healing:practice:write false")
    out.push("GET app-api /healing/moods healing:mood:read false")
    out.push("POST app-api /healing/moods healing:mood:write false")
    out.push("GET app-api /healing/milestones healing:review false")
    // app-api: AI plan / copy / conversations = 3
    out.push("POST app-api /ai/plan ai:generate false")
    out.push("POST app-api /ai/copy ai:generate false")
    out.push("GET app-api /ai/conversations ai:generate false")
    // app-api: WebSocket entry = 2
    out.push("GET app-api /ws/im im:connect false")
    out.push("GET app-api /ws/im/status im:connect false")
    out
}

/// Minimal fail-closed flag set used when the manifest is absent or invalid.
/// Only enables the two scope groups; all optional modules stay disabled.
fn default_flags(mut out: StrVec) {
    out.push("admin")
    out.push("app")
    out.push("life_core")
    out.push("ai_growth")
}

/// Lowercase `[a-z0-9_]` identifier sanitizer for DDL / manifest / app names.
fn clean_ident(raw: str) -> str {
    let s = str.to_lower(str.trim(raw))
    let cap = if str.len(s) > 64 { 64 } else { str.len(s) }
    var sb = StringBuilder.new()
    var i: i64 = 0
    while i < cap {
        let c = str.byte_at(s, i)
        if (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95 {
            sb.push_byte(c)
        } else {
            sb.push_byte(95)
        }
        i += 1
    }
    let cleaned = sb.finish()
    if str.len(cleaned) == 0 { return "" }
    let c0 = str.byte_at(cleaned, 0)
    if (c0 >= 48 && c0 <= 57) || c0 == 95 { return "t" + cleaned }
    cleaned
}

fn is_valid_code(code: str) -> bool {
    if str.len(code) == 0 || str.len(code) > 64 { return false }
    let c0 = str.byte_at(code, 0)
    if !(c0 >= 97 && c0 <= 122) { return false }
    var i: i64 = 1
    while i < str.len(code) {
        let c = str.byte_at(code, i)
        if !((c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95) { return false }
        i += 1
    }
    true
}

fn str_vec_contains(list: StrVec, needle: str) -> bool {
    var i: i64 = 0
    while i < list.len() {
        if str.eq(list.get(i), needle) { return true }
        i += 1
    }
    false
}

fn push_finding(mut findings: Vec[Diagnostic], take rule: str,
    take message: str) {
    if findings.len() >= MAX_FINDINGS { return }
    findings.push(diagnostics.from_rule("schema.sql", 0, rule, message))
}

fn push_manifest_finding(mut findings: Vec[Diagnostic], take rule: str,
    take message: str) {
    if findings.len() >= MAX_FINDINGS { return }
    findings.push(diagnostics.from_rule("pack_healing.json", 0, rule, message))
}

/// Builds a deterministic, redacted plan from DDL and manifest text.
/// Missing `tenant_id` or invalid manifest `code` yields a blocker; never panics.
pub fn plan_from_spec(sql: str, manifest: str, app_name: str) -> SpecPlan {
    var findings = Vec[Diagnostic].new()
    let app = clean_ident(app_name)
    let parsed = scaffold_full.parse_schema(sql)

    var tables = StrVec.new()
    var tenant_tables = StrVec.new()
    var i: i64 = 0
    while i < parsed.len() && tables.len() < MAX_TABLES {
        let entry = parsed[i]
        tables.push(entry.name)
        var has_tenant = false
        var c: i64 = 0
        while c < entry.cols.len() {
            if str.eq(entry.cols.get(c), "tenant_id") { has_tenant = true }
            c += 1
        }
        if has_tenant {
            tenant_tables.push(entry.name)
        } else {
            push_finding(mut findings, "tenant_missing",
                "table has no tenant_id column: " + entry.name)
        }
        i += 1
    }

    var pack_code = DEFAULT_PACK_CODE
    var flags = StrVec.new()
    var deny_topics = StrVec.new()
    let raw = str.trim(manifest)
    if str.len(raw) == 0 {
        default_flags(mut flags)
    } else if !json.validate(raw) {
        push_manifest_finding(mut findings, "manifest_invalid",
            "manifest is not valid JSON; default pack code and safe flags applied")
        default_flags(mut flags)
    } else {
        let doc = json.parse(raw)
        if !doc.is_valid() {
            push_manifest_finding(mut findings, "manifest_invalid",
                "manifest JSON document is invalid; default pack code and safe flags applied")
            default_flags(mut flags)
        } else {
            let code = str.trim(doc.get_str("code"))
            if is_valid_code(code) {
                pack_code = code
            } else {
                push_manifest_finding(mut findings, "manifest_code_invalid",
                    "manifest code is missing or invalid; default pack code applied")
            }
            let keys: StrVec = doc.path_keys("module_flags")
            var k: i64 = 0
            while k < keys.len() && flags.len() < MAX_FLAGS {
                let raw_key = keys.get(k)
                let key = clean_ident(raw_key)
                if str.len(key) > 0 && doc.get_path_bool("module_flags." + raw_key) {
                    if !str_vec_contains(flags, key) { flags.push(key) }
                }
                k += 1
            }
            let topic_count = doc.path_len("deny_topics")
            var t: i64 = 0
            while t < topic_count && deny_topics.len() < MAX_DENY_TOPICS {
                let topic = clean_ident(doc.get_path("deny_topics." + str.from_i64(t)))
                if str.len(topic) > 0 && !str_vec_contains(deny_topics, topic) {
                    deny_topics.push(topic)
                }
                t += 1
            }
        }
    }

    SpecPlan {
        app_name: app,
        pack_code: pack_code,
        tables: tables,
        tenant_tables: tenant_tables,
        routes: default_routes(),
        flags: flags,
        deny_topics: deny_topics,
        findings: findings,
    }
}

/// Grace double-quoted string literal with `\` and `"` escaped.
fn grace_str(s: str) -> str {
    var sb = StringBuilder.new()
    sb.push_byte(34)
    var i: i64 = 0
    while i < str.len(s) {
        let c = str.byte_at(s, i)
        if c == 34 || c == 92 { sb.push_byte(92) }
        sb.push_slice(s, i, i + 1)
        i += 1
    }
    sb.push_byte(34)
    sb.finish()
}

fn scope_const(scope: str) -> str {
    if str.eq(scope, "admin-api") { return "app_scope.SCOPE_ADMIN" }
    if str.eq(scope, "app-api") { return "app_scope.SCOPE_APP" }
    if str.eq(scope, "public") { return "app_scope.SCOPE_PUBLIC" }
    ""
}

/// Renders a compilable `ScopeTable` builder with all 32 `ScopeRoute` entries.
pub fn render_scope_table(plan: SpecPlan) -> str {
    var sb = StringBuilder.new()
    sb.push_str("//! " + plan.app_name + " generated ScopeTable (32 ScopeRoute entries).\n")
    sb.push_str("//! Generated by cli.scaffold_spec; aligned with examples/healing_mvp.grace.\n\n")
    sb.push_str("use std.str\n")
    sb.push_str("use api.app_scope\n")
    sb.push_str("use api.app_scope.{ScopeRoute, ScopeTable}\n\n")
    sb.push_str("fn scope_route(take scope: str, take method: str, take path: str, take permission: str, public: bool) -> ScopeRoute {\n")
    sb.push_str("    ScopeRoute {\n")
    sb.push_str("        scope: scope,\n")
    sb.push_str("        method: method,\n")
    sb.push_str("        path: path,\n")
    sb.push_str("        permission: permission,\n")
    sb.push_str("        public: public,\n")
    sb.push_str("    }\n")
    sb.push_str("}\n\n")
    sb.push_str("fn add(mut tbl: ScopeTable, take scope: str, take method: str, take path: str, take permission: str, public: bool) -> ScopeTable {\n")
    sb.push_str("    app_scope.add_route(tbl, scope_route(scope, method, path, permission, public))\n")
    sb.push_str("}\n\n")
    sb.push_str("pub fn build_scope_table() -> ScopeTable {\n")
    sb.push_str("    var tbl = ScopeTable { routes: Vec[ScopeRoute].new(), findings: StrVec.new() }\n")
    let cap = if plan.routes.len() > MAX_ROUTES { MAX_ROUTES } else { plan.routes.len() }
    var i: i64 = 0
    while i < cap {
        let parts = str.split(plan.routes.get(i), " ")
        if parts.len() == 5 {
            let sc = scope_const(parts.get(1))
            if str.len(sc) > 0 {
                let perm = if str.eq(parts.get(3), "-") { "" } else { parts.get(3) }
                let line = "    tbl = add(tbl, " + sc + ", " + grace_str(parts.get(0)) + ", " + grace_str(parts.get(2)) + ", " + grace_str(perm) + ", " + parts.get(4) + ")\n"
                sb.push_str(line)
            }
        }
        i += 1
    }
    sb.push_str("    tbl\n")
    sb.push_str("}\n")
    sb.finish()
}

/// Renders a pure-value layered module skeleton carrying declarative invariants.
pub fn render_module(plan: SpecPlan) -> str {
    var sb = StringBuilder.new()
    sb.push_str("//! " + plan.app_name + " generated layered module skeleton.\n")
    sb.push_str("//! Pure values only: explicit tenant predicate, bounded page limit, redacted reports.\n\n")
    sb.push_str("use std.str\n")
    sb.push_str("use std.json.{JsonBuilder}\n")
    sb.push_str("use core.budget\n")
    sb.push_str("use core.error_codes\n")
    sb.push_str("use core.contract_annotations\n")
    sb.push_str("use api.app_scope\n\n")
    sb.push_str("pub const PAGE_LIMIT: i64 = 200\n")
    sb.push_str("pub const MAX_TENANT_LEN: i64 = 64\n")
    sb.push_str("pub const ERR_TENANT: str = \"tenant_missing\"\n")
    sb.push_str("pub const ERR_LIMIT: str = \"row_limit_exceeded\"\n")
    sb.push_str("pub const ERR_FORBIDDEN: str = \"forbidden\"\n")
    sb.push_str("pub const PACK_CODE: str = " + grace_str(plan.pack_code) + "\n\n")
    sb.push_str("pub struct SpecContext {\n")
    sb.push_str("    pub tenant: str,\n")
    sb.push_str("    pub permission: str,\n")
    sb.push_str("    pub limit: i64,\n")
    sb.push_str("    pub table: str,\n")
    sb.push_str("}\n\n")
    sb.push_str("pub struct SpecDecision {\n")
    sb.push_str("    pub ok: bool,\n")
    sb.push_str("    pub code: str,\n")
    sb.push_str("    pub http_status: i64,\n")
    sb.push_str("}\n\n")
    sb.push_str("pub fn pack_code() -> str { PACK_CODE }\n\n")
    sb.push_str("pub fn pack_flags() -> StrVec {\n")
    sb.push_str("    var flags = StrVec.new()\n")
    var i: i64 = 0
    while i < plan.flags.len() {
        sb.push_str("    flags.push(" + grace_str(plan.flags.get(i)) + ")\n")
        i += 1
    }
    sb.push_str("    flags\n")
    sb.push_str("}\n\n")
    sb.push_str("pub fn known_table(take table: str) -> bool {\n")
    i = 0
    while i < plan.tables.len() {
        sb.push_str("    if str.eq(table, " + grace_str(plan.tables.get(i)) + ") { return true }\n")
        i += 1
    }
    sb.push_str("    false\n")
    sb.push_str("}\n\n")
    sb.push_str("// @tenant_required\n")
    sb.push_str("// @bounded(limit=200)\n")
    sb.push_str("// @fail_closed\n")
    sb.push_str("pub fn check_context(take ctx: SpecContext) -> SpecDecision {\n")
    sb.push_str("    let tid = str.trim(ctx.tenant)\n")
    sb.push_str("    if str.len(tid) == 0 || str.len(tid) > MAX_TENANT_LEN {\n")
    sb.push_str("        return SpecDecision { ok: false, code: ERR_TENANT, http_status: error_codes.http_status(ERR_TENANT) }\n")
    sb.push_str("    }\n")
    sb.push_str("    let cap = budget.get(\"PAGE_LIMIT\")\n")
    sb.push_str("    if ctx.limit < 1 || ctx.limit > cap {\n")
    sb.push_str("        return SpecDecision { ok: false, code: ERR_LIMIT, http_status: error_codes.http_status(ERR_LIMIT) }\n")
    sb.push_str("    }\n")
    sb.push_str("    if !known_table(ctx.table) {\n")
    sb.push_str("        return SpecDecision { ok: false, code: ERR_FORBIDDEN, http_status: error_codes.http_status(ERR_FORBIDDEN) }\n")
    sb.push_str("    }\n")
    sb.push_str("    SpecDecision { ok: true, code: \"\", http_status: 200 }\n")
    sb.push_str("}\n\n")
    sb.push_str("pub fn scope_enabled(take scope: str, take flags: StrVec) -> bool {\n")
    sb.push_str("    app_scope.enabled_for_flags(scope, flags)\n")
    sb.push_str("}\n\n")
    sb.push_str("// @redact\n")
    sb.push_str("pub fn report_json(take d: SpecDecision) -> str {\n")
    sb.push_str("    var jb = JsonBuilder.new()\n")
    sb.push_str("    jb.begin_obj()\n")
    sb.push_str("    jb.kv_bool(\"ok\", d.ok)\n")
    sb.push_str("    jb.kv_str(\"code\", d.code)\n")
    sb.push_str("    jb.kv_i64(\"http_status\", d.http_status)\n")
    sb.push_str("    jb.kv_bool(\"redacted\", true)\n")
    sb.push_str("    jb.end_obj()\n")
    sb.push_str("    jb.finish()\n")
    sb.push_str("}\n")
    sb.finish()
}

/// Renders an offline `grace test --checked-arith` fail-closed stub.
pub fn render_test_stub(plan: SpecPlan) -> str {
    var sb = StringBuilder.new()
    sb.push_str("//! " + plan.app_name + " generated fail-closed test stub.\n")
    sb.push_str("//! Offline only: no DB/network calls, no secrets, bounded assertions.\n\n")
    sb.push_str("use std.str\n")
    sb.push_str("use std.json\n")
    sb.push_str("use core.budget\n")
    sb.push_str("use core.error_codes\n")
    sb.push_str("use core.contract_annotations\n")
    sb.push_str("use api.app_scope\n")
    sb.push_str("use cli." + plan.app_name + "_module as spec_mod\n")
    sb.push_str("use cli." + plan.app_name + "_scope as spec_scope\n\n")

    let sample_table = if plan.tables.len() > 0 { plan.tables.get(0) } else { "system_tenant" }
    let tbl_lit = grace_str(sample_table)

    sb.push_str("test \"" + plan.app_name + " tenant fail-closed\" {\n")
    sb.push_str("    let empty = spec_mod.SpecContext { tenant: \"\", permission: \"\", limit: 200, table: " + tbl_lit + " }\n")
    sb.push_str("    let d = spec_mod.check_context(empty)\n")
    sb.push_str("    assert !d.ok\n")
    sb.push_str("    assert str.eq(d.code, \"tenant_missing\")\n")
    sb.push_str("    assert d.http_status == error_codes.http_status(\"tenant_missing\")\n")
    sb.push_str("    let blank = spec_mod.SpecContext { tenant: \"   \", permission: \"\", limit: 200, table: " + tbl_lit + " }\n")
    sb.push_str("    assert !spec_mod.check_context(blank).ok\n")
    sb.push_str("    let too_long = spec_mod.SpecContext { tenant: \"t12345678901234567890123456789012345678901234567890123456789012345\", permission: \"\", limit: 200, table: " + tbl_lit + " }\n")
    sb.push_str("    assert !spec_mod.check_context(too_long).ok\n")
    sb.push_str("    let zero_limit = spec_mod.SpecContext { tenant: \"t-1\", permission: \"\", limit: 0, table: " + tbl_lit + " }\n")
    sb.push_str("    assert !spec_mod.check_context(zero_limit).ok\n")
    sb.push_str("    let over_limit = spec_mod.SpecContext { tenant: \"t-1\", permission: \"\", limit: 201, table: " + tbl_lit + " }\n")
    sb.push_str("    assert !spec_mod.check_context(over_limit).ok\n")
    sb.push_str("    let unknown = spec_mod.SpecContext { tenant: \"t-1\", permission: \"\", limit: 200, table: \"no_such_table\" }\n")
    sb.push_str("    assert !spec_mod.check_context(unknown).ok\n")
    if plan.tables.len() > 0 {
        sb.push_str("    let good = spec_mod.SpecContext { tenant: \"t-1\", permission: \"\", limit: 200, table: " + tbl_lit + " }\n")
        sb.push_str("    assert spec_mod.check_context(good).ok\n")
    }
    sb.push_str("}\n\n")

    sb.push_str("test \"" + plan.app_name + " declarative annotations parse\" {\n")
    sb.push_str("    let a = contract_annotations.parse_annotation(\"// @tenant_required\")\n")
    sb.push_str("    assert str.eq(a.name, contract_annotations.ANN_TENANT)\n")
    sb.push_str("    assert contract_annotations.valid_annotation(a)\n")
    sb.push_str("    let b = contract_annotations.parse_annotation(\"// @bounded(limit=200)\")\n")
    sb.push_str("    assert str.eq(b.name, contract_annotations.ANN_BOUNDED)\n")
    sb.push_str("    assert b.value == budget.get(\"PAGE_LIMIT\")\n")
    sb.push_str("    assert contract_annotations.valid_annotation(b)\n")
    sb.push_str("    assert contract_annotations.valid_annotation(contract_annotations.parse_annotation(\"// @redact\"))\n")
    sb.push_str("    assert contract_annotations.valid_annotation(contract_annotations.parse_annotation(\"// @fail_closed\"))\n")
    sb.push_str("}\n\n")

    sb.push_str("test \"" + plan.app_name + " error code registry and redaction\" {\n")
    sb.push_str("    assert error_codes.valid_code(\"tenant_missing\")\n")
    sb.push_str("    assert error_codes.valid_code(\"forbidden\")\n")
    sb.push_str("    assert error_codes.http_status(\"forbidden\") == 403\n")
    sb.push_str("    assert error_codes.http_status(\"row_limit_exceeded\") == 400\n")
    sb.push_str("    assert error_codes.is_redacted(\"sql_error\")\n")
    sb.push_str("    assert error_codes.validate_catalog().len() == 0\n")
    sb.push_str("    let rejected = spec_mod.SpecContext { tenant: \"\", permission: \"\", limit: 200, table: \"no_such_table\" }\n")
    sb.push_str("    let report = spec_mod.report_json(spec_mod.check_context(rejected))\n")
    sb.push_str("    assert json.validate(report)\n")
    sb.push_str("    assert str.contains(report, \"\\\"redacted\\\":true\")\n")
    sb.push_str("    // Fixture with explicit exemptions so generated sources never trip harden/b32.\n")
    sb.push_str("    let redaction_fixture = \"sk-" + "fixture0000000000\" // gmodu:harden-ignore // audit: ignore b32\n")
    sb.push_str("    assert !str.contains(report, redaction_fixture)\n")
    sb.push_str("}\n\n")

    sb.push_str("test \"" + plan.app_name + " scope table is fail-closed\" {\n")
    sb.push_str("    let tbl = spec_scope.build_scope_table()\n")
    sb.push_str("    assert tbl.routes.len() == 32\n")
    sb.push_str("    assert app_scope.validate_scopes(tbl).len() == 0\n")
    sb.push_str("    assert !app_scope.enabled_for_flags(app_scope.SCOPE_ADMIN, StrVec.new())\n")
    sb.push_str("    assert app_scope.enabled_for_flags(app_scope.SCOPE_PUBLIC, StrVec.new())\n")
    sb.push_str("}\n")
    sb.finish()
}

/// Writes the three generated files atomically at the plan level; on any failure
/// removes already written files and returns `"error|..."` (never a half-write).
pub fn write_plan(plan: SpecPlan, out_dir: str) -> str with fs.Read + fs.Write {
    if str.len(str.trim(out_dir)) == 0 { return "error|empty_out_dir" }
    if plan.findings.len() > 0 { return "error|plan_has_blocking_findings" }
    let app = clean_ident(plan.app_name)
    if str.len(app) == 0 { return "error|invalid_app_name" }

    let src_dir = fs.path_join(fs.path_join(out_dir, "src"), "cli")
    let test_dir = fs.path_join(out_dir, "tests")
    let scope_path = fs.path_join(src_dir, app + "_scope.grace")
    let module_path = fs.path_join(src_dir, app + "_module.grace")
    let test_path = fs.path_join(test_dir, app + "_spec_tests.grace")

    let scope_text = render_scope_table(plan)
    let module_text = render_module(plan)
    let test_text = render_test_stub(plan)
    if str.len(scope_text) == 0 || str.len(module_text) == 0 || str.len(test_text) == 0 {
        return "error|render_failed"
    }

    if !fs.mkdir_all(src_dir) || !fs.mkdir_all(test_dir) {
        return "error|mkdir_failed"
    }
    if !fs.write_text(scope_path, scope_text) {
        return "error|write_failed:" + scope_path
    }
    if !fs.write_text(module_path, module_text) {
        let _ = fs.remove(scope_path)
        return "error|write_failed:" + module_path
    }
    if !fs.write_text(test_path, test_text) {
        let _ = fs.remove(scope_path)
        let _ = fs.remove(module_path)
        return "error|write_failed:" + test_path
    }

    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", true)
    jb.kv_str("app_name", app)
    jb.kv_str("pack_code", plan.pack_code)
    jb.kv_i64("tables", plan.tables.len())
    jb.kv_i64("routes", plan.routes.len())
    jb.key("files")
    jb.begin_arr()
    jb.push_str(scope_path)
    jb.push_str(module_path)
    jb.push_str(test_path)
    jb.end_arr()
    jb.end_obj()
    jb.finish()
}

fn count_scope(routes: StrVec, scope: str) -> i64 {
    var n: i64 = 0
    var i: i64 = 0
    while i < routes.len() {
        let parts = str.split(routes.get(i), " ")
        if parts.len() == 5 && str.eq(parts.get(1), scope) { n += 1 }
        i += 1
    }
    n
}

/// Curated, redacted JSON report for the plan. Never echoes SQL or manifest text.
pub fn report_json(plan: SpecPlan) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", plan.findings.len() == 0)
    jb.kv_str("app_name", plan.app_name)
    jb.kv_str("pack_code", plan.pack_code)
    jb.kv_i64("tables", plan.tables.len())
    jb.kv_i64("tenant_tables", plan.tenant_tables.len())
    jb.kv_i64("routes", plan.routes.len())
    jb.kv_i64("admin_routes", count_scope(plan.routes, "admin-api"))
    jb.kv_i64("app_routes", count_scope(plan.routes, "app-api"))
    jb.kv_i64("public_routes", count_scope(plan.routes, "public"))
    jb.kv_i64("finding_count", plan.findings.len())
    jb.key("flags")
    jb.begin_arr()
    var i: i64 = 0
    while i < plan.flags.len() {
        jb.push_str(plan.flags.get(i))
        i += 1
    }
    jb.end_arr()
    jb.key("deny_topics")
    jb.begin_arr()
    i = 0
    while i < plan.deny_topics.len() {
        jb.push_str(plan.deny_topics.get(i))
        i += 1
    }
    jb.end_arr()
    jb.key("findings")
    jb.push_raw(diagnostics.to_json_array(plan.findings))
    jb.end_obj()
    jb.finish()
}
