// Tests for module contract summaries and static rule explanations.

use std.fs
use std.json
use std.str
use cli.context
use cli.rules

fn fixture_source() -> str {
    r#"//! fixture orders module
use std.str
use core.problem.{Problem}
use data.migrate.{sql_quote}
use api.route.{RouteSpec, RouteMeta}

pub struct OrderView {
    pub id: i64,
}

pub enum OrderState { open, closed }

pub trait OrderRepo {
    fn find(id: i64) -> OrderView;
}

pub type OrderId = i64;

pub fn list_orders(tenant: str) -> str {
    let hidden = "implementation-secret"
    return hidden + tenant
}

pub fn find_by_id(id: i64, take db: i64) -> i64 { id + db }

pub fn with_comment() -> str { "ok" } // trailing note

fn private_helper() -> i64 { 42 }

pub fn routes() -> Vec[RouteSpec] {
    var out = Vec[RouteSpec].new()
    out.push(RouteSpec.new("GET", "/orders", handler, RouteMeta.new().public()))
    out.push(RouteSpec.new("POST", "/orders", handler, RouteMeta.new()))
    out.push(RouteSpec.new("GET", "/orders", handler, RouteMeta.new().public()))
    out
}

use orders.self_dep
"#
}

fn fixture_root() -> str with fs.Read + fs.Write {
    let root = fs.make_temp_dir("gmodu_ctx_")
    assert root != ""
    assert fs.mkdir_all(fs.path_join(root, "src/orders"))
    assert fs.mkdir_all(fs.path_join(root, "src/core"))
    assert fs.mkdir_all(fs.path_join(root, "src/empty"))
    assert fs.mkdir_all(fs.path_join(root, "examples"))
    assert fs.write_text(fs.path_join(root, "src/orders/api.grace"), fixture_source())
    assert fs.write_text(fs.path_join(root, "src/core/notes.grace"), "pub fn health() -> str { \"ok\" }\n")
    assert fs.write_text(
        fs.path_join(root, "examples/app.grace"),
        "routes.push(RouteSpec.new(\"GET\", \"/health\", h_health, RouteMeta.new().public()))\n" +
        "routes.push(RouteSpec.new(\"POST\", \"/orders\", h_create, RouteMeta.new()))\n" +
        "routes.push(RouteSpec.new(\"GET\", \"/health\", h_health, RouteMeta.new().public()))\n" +
        "// routes.push(RouteSpec.new(\"DELETE\", \"/ignored\", h_ignored, RouteMeta.new()))\n",
    )
    root
}

test "scan_module extracts public functions, types, routes and dependencies without private code" {
    let root = fixture_root()
    defer { assert fs.remove_all(root) }
    let c = context.scan_module(root, "orders")
    assert str.eq(c.module, "orders")
    assert c.files.len() == 1
    assert str.eq(c.files.get(0), "api.grace")
    assert c.functions.len() == 4
    assert c.types.len() == 4
    assert c.routes.len() == 2
    assert c.dependencies.len() == 4
    assert c.findings == 0

    let f0 = c.functions.get(0)
    assert str.eq(f0, "api.grace:pub fn list_orders(tenant: str) -> str")
    assert str.contains(c.functions.get(1), "api.grace:pub fn find_by_id(id: i64, take db: i64) -> i64")
    assert str.contains(c.functions.get(2), "api.grace:pub fn with_comment() -> str")
    assert str.contains(c.functions.get(3), "api.grace:pub fn routes() -> Vec[RouteSpec]")
    let all_fns = c.functions.join("\n")
    assert !str.contains(all_fns, "private_helper")
    assert !str.contains(all_fns, "implementation-secret")
    assert !str.contains(all_fns, "id + db")
    assert !str.contains(all_fns, "trailing note")
    assert !str.contains(all_fns, "{")

    assert str.contains(c.types.join(","), "api.grace:OrderView")
    assert str.contains(c.types.join(","), "api.grace:OrderState")
    assert str.contains(c.types.join(","), "api.grace:OrderRepo")
    assert str.contains(c.types.join(","), "api.grace:OrderId")
    assert str.contains(c.routes.join(","), "GET /orders")
    assert str.contains(c.routes.join(","), "POST /orders")
    assert str.contains(c.dependencies.join(","), "std")
    assert str.contains(c.dependencies.join(","), "core")
    assert str.contains(c.dependencies.join(","), "data")
    assert str.contains(c.dependencies.join(","), "api")
    assert !str.contains(c.dependencies.join(","), "orders")
}

test "scan_module handles self dependencies and missing module directories" {
    let root = fixture_root()
    defer { assert fs.remove_all(root) }
    let missing = context.scan_module(root, "does_not_exist")
    assert str.eq(missing.module, "does_not_exist")
    assert missing.files.len() == 0
    assert missing.functions.len() == 0
    assert missing.dependencies.len() == 0
    let core = context.scan_module(root, "core")
    assert core.files.len() == 1
    assert core.functions.len() == 1
    assert str.eq(core.functions.get(0), "notes.grace:pub fn health() -> str")
}

test "contract_json emits stable escaped JSON and contract_compact reports counts" {
    let root = fixture_root()
    defer { assert fs.remove_all(root) }
    let c = context.scan_module(root, "orders")
    let j = context.contract_json(c)
    assert json.validate(j)
    assert str.contains(j, "\"module\":\"orders\"")
    assert str.contains(j, "\"public_files\":[\"api.grace\"]")
    assert str.contains(j, "\"public_functions\":[")
    assert str.contains(j, "\"public_types\":[")
    assert str.contains(j, "\"routes\":[\"GET /orders\",\"POST /orders\"]")
    assert str.contains(j, "\"app_routes\":[\"GET /health\",\"POST /orders\"]")
    assert str.contains(j, "\"dependencies\":[")
    assert str.contains(j, "\"findings\":0}")

    var escaped_files = StrVec.new()
    escaped_files.push("a\"b.grace")
    let esc = context.ModuleContract {
        module: "odd\"mod",
        files: escaped_files,
        functions: StrVec.new(),
        types: StrVec.new(),
        routes: StrVec.new(),
        app_routes: StrVec.new(),
        dependencies: StrVec.new(),
        findings: 0,
    }
    let j2 = context.contract_json(esc)
    assert json.validate(j2)
    assert str.contains(j2, "a\\\"b.grace")

    let compact = context.contract_compact(c)
    assert str.contains(compact, "module: orders\n")
    assert str.contains(compact, "public_files: 1 api.grace\n")
    assert str.contains(compact, "public_functions: 4 ")
    assert str.contains(compact, "public_types: 4 ")
    assert str.contains(compact, "routes: 2 GET /orders, POST /orders\n")
    assert str.contains(compact, "app_routes: 2 GET /health, POST /orders\n")
    assert str.contains(compact, "dependencies: 4 ")
    assert str.contains(compact, "findings: 0\n")
}

test "list_modules returns only src subdirectories containing grace files" {
    let root = fixture_root()
    defer { assert fs.remove_all(root) }
    let mods = context.list_modules(root)
    assert mods.len() == 2
    let joined = mods.join(",")
    assert str.contains(joined, "orders")
    assert str.contains(joined, "core")
    assert !str.contains(joined, "empty")
}

test "all_rules covers at least twelve rules with all eight fields populated" {
    let docs = rules.all_rules()
    assert docs.len() >= 12
    var i = 0
    while i < docs.len() {
        assert str.len(docs[i].id) > 0
        assert str.len(docs[i].severity) > 0
        assert str.len(docs[i].summary) > 0
        assert str.len(docs[i].exact_condition) > 0
        assert str.len(docs[i].bad_example) > 0
        assert str.len(docs[i].good_example) > 0
        assert str.len(docs[i].ignore_syntax) > 0
        assert str.len(docs[i].fix_hint) > 0
        i += 1
    }
    for id in ["b32", "b33", "b34", "b35", "dynamic_sql", "hardcoded_secret", "untagged_ffi", "layer_import", "bounded_global", "unbounded_cache", "sql_placeholder_gap", "weak_secret"] {
        assert rules.find_rule(id) >= 0
    }
}

test "explain reports all six fields and unknown_rule for missing ids" {
    let e = rules.explain("b32")
    assert str.contains(e, "rule: b32\n")
    assert str.contains(e, "severity: fatal\n")
    assert str.contains(e, "summary: ")
    assert str.contains(e, "exact_condition: ")
    assert str.contains(e, "bad_example: ")
    assert str.contains(e, "good_example: ")
    assert str.contains(e, "ignore_syntax: ")
    assert str.contains(e, "fix_hint: ")

    let e2 = rules.explain("B34")
    assert str.contains(e2, "rule: b34\n")
    assert str.contains(e2, "summary: ")
    assert str.contains(e2, "exact_condition: ")
    assert str.contains(e2, "bad_example: ")
    assert str.contains(e2, "good_example: ")
    assert str.contains(e2, "ignore_syntax: ")
    assert str.contains(e2, "fix_hint: ")
    assert str.eq(rules.explain("nope"), "unknown_rule: nope")
    assert rules.find_rule("nope") == -1
}

test "list_json emits a compact JSON rules array" {
    let j = rules.list_json()
    assert json.validate(j)
    assert str.contains(j, "{\"rules\":[")
    assert str.contains(j, "\"id\":\"b32\",\"severity\":\"fatal\"")
    assert str.contains(j, "\"id\":\"sql_placeholder_gap\"")
    assert str.contains(j, "\"summary\":")
    assert !str.contains(j, "\"exact_condition\":")
}
