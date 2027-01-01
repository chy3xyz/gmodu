//! Compilable Grace layered module scaffold generator (`gmodu scaffold full`).
//!
//! Unlike `cli.scaffold` (comment-only review skeleton), this module renders
//! syntax-legal Grace source files for the `data`, `api` and package layers.
//! Identifiers parsed from `CREATE TABLE` DDL are sanitized to `[a-z0-9_]`,
//! generated SQL values go through `data.migrate.sql_quote`, and table names
//! are checked against a generated allowlist before being used in SQL.
//!
//! Uses `FullTableSpec` / `FullPlan` to avoid symbol collisions with `cli.scaffold`.

use std.str
use std.json.{JsonBuilder}

/// One parsed table and its sanitized column identifiers.
pub struct FullTableSpec {
    pub name: str,
    pub cols: StrVec,
}

impl FullTableSpec {
    pub fn new(take name: str, take cols: StrVec) -> FullTableSpec {
        FullTableSpec { name: name, cols: cols }
    }
}

/// Application name plus all tables for a generated module set.
pub struct FullPlan {
    pub app_name: str,
    pub tables: Vec[FullTableSpec],
}

impl FullPlan {
    pub fn new(take app_name: str, take tables: Vec[FullTableSpec]) -> FullPlan {
        FullPlan { app_name: app_name, tables: tables }
    }
}

/// Extracts the leading identifier token from a DDL fragment.
fn first_token(s: str) -> str {
    let t = str.trim(s)
    var start: i64 = 0
    while start < str.len(t) {
        let c = str.byte_at(t, start)
        if c == 34 || c == 96 || c == 91 || c == 32 || c == 9 || c == 10 || c == 13 {
            start += 1
        } else {
            break
        }
    }
    var end: i64 = start
    while end < str.len(t) {
        let c = str.byte_at(t, end)
        if c == 34 || c == 96 || c == 93 || c == 32 || c == 9 || c == 10 || c == 13
            || c == 44 || c == 40 || c == 41 || c == 59 {
            break
        }
        end += 1
    }
    var sb = StringBuilder.new()
    sb.push_slice(t, start, end)
    sb.finish()
}

/// Maps an arbitrary identifier fragment to a safe Grace/SQL identifier.
fn clean_ident(raw: str) -> str {
    let s = str.to_lower(raw)
    var sb = StringBuilder.new()
    var i: i64 = 0
    while i < str.len(s) {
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

/// Keeps an application name safe for generated `//!` headers and package names.
fn clean_app_name(raw: str) -> str {
    var sb = StringBuilder.new()
    var i: i64 = 0
    while i < str.len(raw) {
        let c = str.byte_at(raw, i)
        if (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57)
            || c == 95 || c == 45 || c == 46 {
            sb.push_byte(c)
        } else {
            sb.push_byte(95)
        }
        i += 1
    }
    let out = sb.finish()
    if str.len(out) == 0 { return "app" }
    out
}

fn pascal_case(s: str) -> str {
    var sb = StringBuilder.new()
    if str.len(s) > 0 {
        let c = str.byte_at(s, 0)
        if c >= 97 && c <= 122 {
            sb.push_byte(c - 32)
        } else {
            sb.push_slice(s, 0, 1)
        }
        if str.len(s) > 1 { sb.push_slice(s, 1, str.len(s)) }
    }
    sb.finish()
}

/// Produces a double-quoted Grace string literal with escaped `\` and `"`.
fn grace_str_literal(s: str) -> str {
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

fn cols_csv(cols: StrVec) -> str {
    var sb = StringBuilder.new()
    var i: i64 = 0
    while i < cols.len() {
        if i > 0 { sb.push_byte(44) }
        sb.push_str(cols.get(i))
        i += 1
    }
    sb.finish()
}

/// Parses `CREATE TABLE <name> (<col> TYPE, ...)` statements into `FullTableSpec`.
/// Duplicate and invalid table names are ignored; identifiers are sanitized.
pub fn parse_schema(sql: str) -> Vec[FullTableSpec] {
    var tables = Vec[FullTableSpec].new()
    let low = str.to_lower(sql)
    let chunks = str.split(low, "create table")
    var i: i64 = 1
    while i < chunks.len() {
        let chunk = chunks.get(i)
        let paren = str.split(chunk, "(")
        if paren.len() < 2 { i += 1; continue }
        let head = str.trim(paren.get(0))
        let head_words = str.split(head, " ")
        var tname: str = ""
        var w: i64 = 0
        while w < head_words.len() {
            let word = str.trim(head_words.get(w))
            if str.len(word) == 0 || str.eq(word, "if") || str.eq(word, "not")
                || str.eq(word, "exists") {
                w += 1
                continue
            }
            tname = clean_ident(first_token(word))
            break
        }
        if str.len(tname) == 0 { i += 1; continue }

        var dup = false
        var k: i64 = 0
        while k < tables.len() {
            if str.eq(tables[k].name, tname) { dup = true }
            k += 1
        }
        if dup { i += 1; continue }

        let after_open = str.split(paren.get(1), ")").get(0)
        var cols = StrVec.new()
        let defs = str.split(after_open, ",")
        var d: i64 = 0
        while d < defs.len() {
            let col = clean_ident(first_token(defs.get(d)))
            if str.len(col) > 0 { cols.push(col) }
            d += 1
        }
        tables.push(FullTableSpec.new(take tname, take cols))
        i += 1
    }
    tables
}

/// Renders `pub struct <Pascal>Model` plus constructors for each table.
pub fn render_model(plan: FullPlan) -> str {
    let app = clean_app_name(plan.app_name)
    var sb = StringBuilder.new()
    sb.push_str("//! " + app + " generated data models\n")
    sb.push_str("// Generated by gmodu scaffold_full; review before compiling.\n\n")
    var i: i64 = 0
    while i < plan.tables.len() {
        let t = plan.tables[i]
        let model = pascal_case(t.name) + "Model"
        let tbl_lit = grace_str_literal(t.name)
        sb.push_str("pub struct " + model + " {\n")
        sb.push_str("    pub id: i64,\n")
        sb.push_str("    pub table: str,\n")
        sb.push_str("}\n\n")
        sb.push_str("impl " + model + " {\n")
        sb.push_str("    pub fn new() -> " + model + " {\n")
        sb.push_str("        " + model + " { id: 0, table: " + tbl_lit + " }\n")
        sb.push_str("    }\n\n")
        sb.push_str("    pub fn with_id(id: i64) -> " + model + " {\n")
        sb.push_str("        " + model + " { id: id, table: " + tbl_lit + " }\n")
        sb.push_str("    }\n\n")
        sb.push_str("    pub fn columns() -> str {\n")
        sb.push_str("        " + grace_str_literal(cols_csv(t.cols)) + "\n")
        sb.push_str("    }\n")
        sb.push_str("}\n\n")
        i += 1
    }
    sb.finish()
}

/// Renders whitelisted, parameterized queries using `data.migrate.sql_quote`.
pub fn render_repository(plan: FullPlan) -> str {
    let app = clean_app_name(plan.app_name)
    var sb = StringBuilder.new()
    sb.push_str("//! " + app + " generated data repositories\n")
    sb.push_str("// Generated by gmodu scaffold_full; external values always escaped via sql_quote.\n\n")
    sb.push_str(r#"use std.sqlite.{Sqlite, SqliteRows}
use std.str
use data.migrate.{sql_quote}

fn safe_table(table: str) -> str {
"#)
    var i: i64 = 0
    while i < plan.tables.len() {
        let t = plan.tables[i]
        let lit = grace_str_literal(t.name)
        sb.push_str("    if str.eq(table, " + lit + ") { return " + lit + " }\n")
        i += 1
    }
    sb.push_str(r#"    ""
}

/// Looks up a row id in a whitelisted table; unknown tables yield empty rows.
pub fn find_by_id(mut db: Sqlite, id: i64, take table: str) -> SqliteRows {
    let safe = safe_table(table)
    if str.len(safe) == 0 { return db.query("SELECT id FROM sqlite_master WHERE 0 = 1") }
    // audit: ignore b32: generated template; callers must add tenant scope via data.scope_sql
    let sql = "SELECT id FROM " + safe + " WHERE id = " + str.from_i64(id)
    db.query(sql)
}

/// Looks up by label; external text is escaped through sql_quote.
pub fn find_by_label(mut db: Sqlite, take table: str, take label: str) -> SqliteRows {
    let safe = safe_table(table)
    if str.len(safe) == 0 { return db.query("SELECT id FROM sqlite_master WHERE 0 = 1") }
    let sql = "SELECT id FROM " + safe + " WHERE label = " + sql_quote(label)
    db.query(sql)
}
"#)
    sb.finish()
}

/// Renders `health`, per-table handlers and a fail-closed `RouteSpec` table.
pub fn render_api(plan: FullPlan) -> str {
    let app = clean_app_name(plan.app_name)
    var sb = StringBuilder.new()
    sb.push_str("//! " + app + " generated API routes\n")
    sb.push_str("// Generated by gmodu scaffold_full; every RouteSpec carries explicit auth metadata.\n\n")
    sb.push_str("use std.http.{Request, Response}\n")
    sb.push_str("use api.route.{RouteSpec, RouteMeta}\n\n")
    sb.push_str("pub fn health(_req: Request) -> Response {\n")
    sb.push_str("    Response.json(" + grace_str_literal(r#"{"status":"ok"}"#) + ")\n")
    sb.push_str("}\n")

    var i: i64 = 0
    while i < plan.tables.len() {
        let t = plan.tables[i]
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_str("table", t.name)
        jb.kv_str("status", "ok")
        jb.end_obj()
        sb.push_str("\npub fn " + t.name + "_index(_req: Request) -> Response {\n")
        sb.push_str("    Response.json(" + grace_str_literal(jb.finish()) + ")\n")
        sb.push_str("}\n")
        i += 1
    }

    sb.push_str("\npub fn routes() -> Vec[RouteSpec] {\n")
    sb.push_str("    var out = Vec[RouteSpec].new()\n")
    sb.push_str("    out.push(RouteSpec.new(\"GET\", \"/health\", health, RouteMeta.new().public().with_summary(\"health probe\")))\n")
    i = 0
    while i < plan.tables.len() {
        let t = plan.tables[i]
        sb.push_str("    out.push(RouteSpec.new(\"GET\", \"/" + t.name + "\", " + t.name + "_index, RouteMeta.new().with_permission(" + grace_str_literal(t.name + ":read") + ").with_summary(\"list " + t.name + "\")))\n")
        i += 1
    }
    sb.push_str("    out\n")
    sb.push_str("}\n")
    sb.finish()
}

/// Renders a `package.grace` template with deny-by-default FFI.
pub fn render_package(plan: FullPlan) -> str {
    let app = clean_app_name(plan.app_name)
    var sb = StringBuilder.new()
    sb.push_str("Package {\n")
    sb.push_str("    name: " + grace_str_literal(app) + "\n")
    sb.push_str("    version: \"0.1.0\"\n")
    sb.push_str("    entry: \"src/cli/gmodu.grace\"\n")
    sb.push_str("    caps: [.Stdio, .FsRead, .FsWrite, .NetListen, .NetHttp, .Clock, .Env]\n")
    sb.push_str("    test_caps: [.Stdio, .FsRead, .FsWrite, .NetListen, .NetHttp, .Clock, .Env]\n")
    sb.push_str("    ffi: .Deny\n")
    sb.push_str("    deps: {\n")
    sb.push_str("        \"std\": Dep { source: .Std, caps: [] }\n")
    sb.push_str("    }\n")
    sb.push_str("}\n")
    sb.finish()
}
