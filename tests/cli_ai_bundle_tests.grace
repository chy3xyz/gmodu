// Tests for the complete AI contract bundle (P0-1).

use std.fs
use std.json
use std.str
use cli.ai_bundle
use cli.context

fn core_fixture() -> str {
    r#"//! core fixture with multi-line signatures and duplicate declarations
use std.str
use net.Tcp

pub struct OrderView {
    pub id: i64,
    pub tenant: str,
    private_tag: str,
}

pub fn exec_select(mut conn: postgres.PgConn, take plan: pg_life_store.LifeQueryPlan,
    tenant: str, limit: i64) -> PgLifeResult with net.Tcp {
    let hidden_body = "SUPER_SECRET_TOKEN_VALUE"
    return hidden_body
}

pub fn connect(take addr: str, timeout_ms: i64) -> Client with net.Tcp {
    let auth = "Authorization: Bearer hidden"
    return Client { addr: addr }
}

pub fn connect(take addr: str, timeout_ms: i64) -> Client with net.Tcp {
    return Client { addr: addr }
}

pub fn health() -> str { "ok" }

fn private_helper() -> i64 { 42 }
"#
}

fn routes_fixture() -> str {
    r#"fn build_routes() {
    routes.push(RouteSpec.new("GET", "/health", h_health, RouteMeta.new().public()))
    routes.push(RouteSpec.new("GET", "/health", h_health, RouteMeta.new().public()))
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/life/contracts", "life:contract:read", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/life/contracts", "life:contract:read", false)
    tbl = add(tbl, app_scope.SCOPE_APP, "POST", "/ai/plan", "ai:generate", false)
    tbl = add(tbl, app_scope.SCOPE_PUBLIC, "GET", "/p/:slug", "", true)
    tbl = add(tbl, "tenant", "DELETE", "/customers/:id", "customer:write", false)
    // tbl = add(tbl, app_scope.SCOPE_PUBLIC, "DELETE", "/ignored", "", true)
    // routes.push(RouteSpec.new("POST", "/ignored", h_bad, RouteMeta.new()))
}
"#
}

fn make_fixture_root(prefix: str) -> str with fs.Read + fs.Write {
    let root = fs.make_temp_dir(prefix)
    assert root != ""
    assert fs.mkdir_all(fs.path_join(root, "src/core"))
    assert fs.mkdir_all(fs.path_join(root, "src/api"))
    assert fs.mkdir_all(fs.path_join(root, "src/data"))
    assert fs.mkdir_all(fs.path_join(root, "src/runtime"))
    assert fs.mkdir_all(fs.path_join(root, "src/ai"))
    assert fs.mkdir_all(fs.path_join(root, "src/cli"))
    assert fs.mkdir_all(fs.path_join(root, "examples"))
    assert fs.write_text(fs.path_join(root, "src/core/contract.grace"), core_fixture())
    assert fs.write_text(fs.path_join(root, "src/data/notes.grace"), "pub fn ping() -> bool { true }\n")
    assert fs.write_text(fs.path_join(root, "examples/routes.grace"), routes_fixture())
    root
}

fn count_occurrences(haystack: str, needle: str) -> i64 {
    return str.split(haystack, needle).len() - 1
}

test "scan_all joins multi-line signatures with capability suffix and deduplicates" {
    let root = make_fixture_root("gmodu_ai_")
    defer { assert fs.remove_all(root) }
    let b = ai_bundle.scan_all(root)
    assert b.modules.len() == 6
    assert b.contracts.len() == 6
    assert str.eq(b.modules.get(0), "core")
    assert str.eq(b.modules.get(5), "cli")

    let core_json = b.contracts.get(0)
    assert json.validate(core_json)
    let want = "contract.grace:pub fn exec_select(mut conn: postgres.PgConn, take plan: pg_life_store.LifeQueryPlan, tenant: str, limit: i64) -> PgLifeResult with net.Tcp"
    assert str.contains(core_json, want)
    assert count_occurrences(core_json, "pub fn connect(") == 1
    assert count_occurrences(core_json, "pub fn exec_select(") == 1
    assert !str.contains(core_json, "hidden_body")
    assert !str.contains(core_json, "SUPER_SECRET_TOKEN_VALUE")
    assert !str.contains(core_json, "Authorization")
    assert !str.contains(core_json, "private_helper")
}

test "scan_app_routes extracts ScopeRoute and maps scopes with deduplication" {
    let root = make_fixture_root("gmodu_ai_")
    defer { assert fs.remove_all(root) }
    let routes = context.scan_app_routes(root)
    let b = ai_bundle.scan_all(root)
    assert routes.len() == 5
    assert b.app_routes.len() == routes.len()
    let joined = b.app_routes.join("\n")
    assert str.contains(joined, "GET /health")
    assert str.contains(joined, "GET admin-api/life/contracts")
    assert str.contains(joined, "POST app-api/ai/plan")
    assert str.contains(joined, "GET public/p/:slug")
    assert str.contains(joined, "DELETE tenant/customers/:id")
    assert count_occurrences(joined, "GET admin-api/life/contracts") == 1
    assert !str.contains(joined, "ignored")
    let cj = ai_bundle.contracts_json(b)
    assert str.contains(cj, "\"app_routes\":[\"GET /health\",\"GET admin-api/life/contracts\"")
}

test "scan_all collects public struct fields with visibility" {
    let root = make_fixture_root("gmodu_ai_")
    defer { assert fs.remove_all(root) }
    let b = ai_bundle.scan_all(root)
    assert b.types.len() == 1
    let td = b.types[0]
    assert str.eq(td.file, "contract.grace")
    assert str.eq(td.name, "OrderView")
    assert td.fields.len() == 3
    assert str.eq(td.fields[0].name, "id")
    assert str.eq(td.fields[0].typ, "i64")
    assert td.fields[0].public
    assert str.eq(td.fields[1].name, "tenant")
    assert str.eq(td.fields[1].typ, "str")
    assert td.fields[1].public
    assert str.eq(td.fields[2].name, "private_tag")
    assert str.eq(td.fields[2].typ, "str")
    assert !td.fields[2].public
}

test "contracts_json and context_md are valid and contain no function bodies" {
    let root = make_fixture_root("gmodu_ai_")
    defer { assert fs.remove_all(root) }
    let b = ai_bundle.scan_all(root)
    let cj = ai_bundle.contracts_json(b)
    assert json.validate(cj)
    assert str.contains(cj, "\"module\":\"core\"")
    assert str.contains(cj, "\"name\":\"OrderView\"")
    assert str.contains(cj, "\"public\":true")
    assert str.contains(cj, "\"public\":false")
    assert str.contains(cj, "\"digest\":\"" + b.digest + "\"")

    let md = ai_bundle.context_md(b)
    assert str.contains(md, "# AI Contract Context")
    assert str.contains(md, "## Layer Matrix")
    assert str.contains(md, "core <- {api,data,runtime} <- ai <- cli")
    assert str.contains(md, "## Forbidden")
    assert str.contains(md, "static mut")
    assert str.contains(md, "## Application Routes")
    assert str.contains(md, "GET admin-api/life/contracts")
    assert str.contains(md, "## Public Struct Fields")
    assert str.contains(md, "- pub id: i64")
    assert str.contains(md, "- private_tag: str")
    assert str.contains(md, "## Module Public Contracts")
    assert str.contains(md, "with net.Tcp")
    assert str.contains(md, "tenant: str, limit: i64")
    assert !str.contains(md, "hidden_body")
    assert !str.contains(md, "SUPER_SECRET_TOKEN_VALUE")
    assert !str.contains(md, "Authorization")
    assert !str.contains(md, "private_helper")
    assert !str.contains(md, "let ")
    assert !str.contains(md, "return ")
}

test "digest is deterministic and content-sensitive" {
    let root_a = make_fixture_root("gmodu_ai_a_")
    let root_b = make_fixture_root("gmodu_ai_b_")
    defer { assert fs.remove_all(root_a) }
    defer { assert fs.remove_all(root_b) }
    let ba = ai_bundle.scan_all(root_a)
    let bb = ai_bundle.scan_all(root_b)
    assert str.eq(ba.digest, bb.digest)
    assert str.starts_with(ba.digest, "v1:")
    assert !str.contains(ba.digest, "/")

    assert fs.write_text(
        fs.path_join(root_b, "src/core/contract.grace"),
        core_fixture() + "\npub fn extra_api() -> i64 { 1 }\n",
    )
    let bc = ai_bundle.scan_all(root_b)
    assert !str.eq(ba.digest, bc.digest)
}

test "report_json is valid desensitized JSON" {
    let root = make_fixture_root("gmodu_ai_")
    defer { assert fs.remove_all(root) }
    let b = ai_bundle.scan_all(root)
    let r = ai_bundle.report_json(b)
    assert json.validate(r)
    assert str.contains(r, "\"digest\":\"" + b.digest + "\"")
    assert str.contains(r, "\"redacted\":true")
    assert str.contains(r, "\"status\":\"ok\"")
    assert str.contains(r, "\"modules\":6")
    assert str.contains(r, "\"app_routes\":5")
    assert str.contains(r, "static mut")
    assert !str.contains(r, "hidden_body")
    assert !str.contains(r, "SUPER_SECRET_TOKEN_VALUE")
    assert !str.contains(r, "Authorization")
    assert !str.contains(r, "Bearer")
}
