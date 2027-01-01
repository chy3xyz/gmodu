// Compilable layered scaffold generator: schema parsing and rendered Grace sources.

use std.str
use cli.scaffold_full

fn sample_sql() -> str {
    r#"CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT);
CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, total INTEGER);"#
}

fn sample_plan() -> scaffold_full.FullPlan {
    scaffold_full.FullPlan {
        app_name: "demo_app",
        tables: scaffold_full.parse_schema(sample_sql()),
    }
}

test "parse_schema extracts multiple tables and sanitized columns" {
    let tables = scaffold_full.parse_schema(sample_sql())
    assert tables.len() == 2
    assert str.eq(tables[0].name, "users")
    assert tables[0].cols.len() == 3
    assert str.eq(tables[0].cols.get(0), "id")
    assert str.eq(tables[0].cols.get(1), "name")
    assert str.eq(tables[0].cols.get(2), "email")
    assert str.eq(tables[1].name, "orders")
    assert tables[1].cols.len() == 3
    assert str.eq(tables[1].cols.get(1), "user_id")

    let dup = scaffold_full.parse_schema(sample_sql() + "\nCREATE TABLE users (id INTEGER);")
    assert dup.len() == 2
    assert scaffold_full.parse_schema("no tables here").len() == 0
}

test "render_model emits public structs and constructors for every table" {
    let plan = sample_plan()
    let model = scaffold_full.render_model(plan)
    assert str.contains(model, "pub struct UsersModel")
    assert str.contains(model, "pub struct OrdersModel")
    assert str.contains(model, "pub id: i64,")
    assert str.contains(model, "pub table: str,")
    assert str.contains(model, "pub fn new() -> UsersModel")
    assert str.contains(model, "pub fn with_id(id: i64) -> UsersModel")
    assert str.contains(model, r#"table: "users""#)
    assert str.contains(model, r#""id,name,email""#)
}

test "render_repository uses sql_quote and a table allowlist, never raw interpolation" {
    let plan = sample_plan()
    let repo = scaffold_full.render_repository(plan)
    assert str.contains(repo, "use std.sqlite.{Sqlite, SqliteRows}")
    assert str.contains(repo, "use data.migrate.{sql_quote}")
    assert str.contains(repo, "pub fn find_by_id(mut db: Sqlite, id: i64, take table: str) -> SqliteRows")
    assert str.contains(repo, "fn safe_table(table: str) -> str")
    assert str.contains(repo, r#"str.eq(table, "users")"#)
    assert str.contains(repo, r#"str.eq(table, "orders")"#)
    assert str.contains(repo, "sql_quote(label)")
    assert str.contains(repo, "str.from_i64(id)")
    assert !str.contains(repo, " + table +")
    assert !str.contains(repo, "sql_quote(table)")
}

test "render_api emits health handler and auth-annotated RouteSpec table" {
    let plan = sample_plan()
    let api = scaffold_full.render_api(plan)
    assert str.contains(api, "use std.http.{Request, Response}")
    assert str.contains(api, "use api.route.{RouteSpec, RouteMeta}")
    assert str.contains(api, "pub fn health(_req: Request) -> Response")
    assert str.contains(api, r#"Response.json("{\"status\":\"ok\"}")"#)
    assert str.contains(api, r#"RouteSpec.new("GET", "/health", health, RouteMeta.new().public()"#)
    assert str.contains(api, "pub fn routes() -> Vec[RouteSpec]")
    assert str.contains(api, r#"with_permission("users:read")"#)
    assert str.contains(api, "pub fn users_index(_req: Request) -> Response")
}

test "render_package emits deny-ffi package template" {
    let plan = sample_plan()
    let pkg = scaffold_full.render_package(plan)
    assert str.contains(pkg, "Package {")
    assert str.contains(pkg, r#"name: "demo_app""#)
    assert str.contains(pkg, r#"version: "0.1.0""#)
    assert str.contains(pkg, r#"entry: "src/cli/gmodu.grace""#)
    assert str.contains(pkg, "caps: [.Stdio, .FsRead, .FsWrite, .NetListen, .NetHttp, .Clock, .Env]")
    assert str.contains(pkg, "ffi: .Deny")
    assert str.contains(pkg, r#""std": Dep { source: .Std, caps: [] }"#)
}

test "hostile DDL identifiers are sanitized and never leak into generated SQL" {
    let tables = scaffold_full.parse_schema(r#"CREATE TABLE users; DROP TABLE secrets (id INTEGER, name TEXT);"#)
    assert tables.len() == 1
    assert str.eq(tables[0].name, "users")
    let plan = scaffold_full.FullPlan {
        app_name: "safe_app",
        tables: tables,
    }
    let repo = scaffold_full.render_repository(plan)
    assert str.contains(repo, r#"str.eq(table, "users")"#)
    assert !str.contains(repo, "DROP TABLE")
    assert !str.contains(repo, "secrets")
    let pkg = scaffold_full.render_package(plan)
    assert str.contains(pkg, r#"name: "safe_app""#)
}
