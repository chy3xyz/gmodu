//! Module public contract summary for AI/Agent consumption.
//!
//! `scan_module` reads `<root>/src/<module_name>/*.grace` and extracts only the
//! public boundary: file names, public function signatures (without bodies),
//! public type names, declared `RouteSpec.new` routes and top-level layer
//! imports. `scan_app_routes` additionally extracts the application-level route
//! catalog from `<root>/examples/*.grace`, so `api`-layer contracts still expose
//! the real HTTP surface without leaking handler implementations. `contract_json`
//! / `contract_compact` render stable summaries so an agent can understand a
//! module without reading implementations.

use std.fs
use std.str
use std.json.{JsonBuilder}

/// Machine-readable public boundary of one gmodu module.
pub struct ModuleContract {
    pub module: str,
    pub files: StrVec,
    pub functions: StrVec,
    pub types: StrVec,
    pub routes: StrVec,
    pub app_routes: StrVec,
    pub dependencies: StrVec,
    pub findings: i64,
}

fn is_comment(line: str) -> bool {
    let t = str.trim(line)
    str.starts_with(t, "//") || str.starts_with(t, "/*") || str.starts_with(t, "*")
}

fn is_ident_byte(c: i64) -> bool {
    (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95
}

fn first_ident(s: str) -> str {
    var end = 0
    while end < str.len(s) && is_ident_byte(str.byte_at(s, end)) {
        end += 1
    }
    var sb = StringBuilder.new()
    sb.push_slice(s, 0, end)
    sb.finish()
}

/// Removes trailing `//` comments and everything from the first `{` body opener.
fn strip_body(s: str) -> str {
    let n = str.len(s)
    var in_quote = false
    var end = n
    var i = 0
    while i < n {
        let c = str.byte_at(s, i)
        if c == 34 { in_quote = !in_quote }
        if !in_quote {
            if c == 47 && i + 1 < n && str.byte_at(s, i + 1) == 47 {
                end = i
                break
            }
            if c == 123 {
                end = i
                break
            }
        }
        i += 1
    }
    var sb = StringBuilder.new()
    sb.push_slice(s, 0, end)
    str.trim(sb.finish())
}

/// Extracts the declared type name from `pub struct|enum|trait|type <Name>`.
fn pub_type_name(line: str) -> str {
    let words = str.split(line, " ")
    var i = 0
    while i + 2 < words.len() {
        if str.eq(words.get(i), "pub") {
            let k = words.get(i + 1)
            if str.eq(k, "struct") || str.eq(k, "enum") || str.eq(k, "trait") || str.eq(k, "type") {
                let name = first_ident(words.get(i + 2))
                if str.len(name) > 0 { return name }
            }
        }
        i += 1
    }
    ""
}

fn is_http_method(m: str) -> bool {
    str.eq(m, "GET") || str.eq(m, "POST") || str.eq(m, "PUT") || str.eq(m, "PATCH")
        || str.eq(m, "DELETE") || str.eq(m, "HEAD") || str.eq(m, "OPTIONS") || str.eq(m, "*")
}

/// Extracts `"METHOD /path"` from `RouteSpec.new("METHOD", "/path", ...)`.
fn extract_route(line: str) -> str {
    let parts = str.split(line, "\"")
    var i = 0
    while i + 3 < parts.len() {
        if str.contains(parts.get(i), "RouteSpec.new(") {
            let method = parts.get(i + 1)
            let path = parts.get(i + 3)
            if is_http_method(method) && str.starts_with(path, "/") {
                return method + " " + path
            }
        }
        i += 1
    }
    ""
}

/// Maps scope identifiers used by `add(tbl, <scope>, ...)` to route prefixes.
fn scope_from_token(s: str) -> str {
    if str.contains(s, "SCOPE_ADMIN") { return "admin-api" }
    if str.contains(s, "SCOPE_APP") { return "app-api" }
    if str.contains(s, "SCOPE_PUBLIC") { return "public" }
    ""
}

fn valid_scope_literal(s: str) -> bool {
    if str.len(s) == 0 || is_http_method(s) { return false }
    !str.contains(s, "/") && !str.contains(s, " ") && !str.contains(s, "\"")
}

/// Extracts `"METHOD <scope>/<path>"` from `add(tbl, <scope>, "METHOD", "/path", ...)`.
fn extract_scope_route(line: str) -> str {
    let parts = str.split(line, "\"")
    if parts.len() < 7 { return "" }
    let head = parts.get(0)
    if !str.contains(head, "add(") { return "" }
    let id_scope = scope_from_token(head)
    if str.len(id_scope) > 0 {
        let method = parts.get(1)
        let path = parts.get(3)
        if is_http_method(method) && str.starts_with(path, "/") {
            return method + " " + id_scope + path
        }
        return ""
    }
    let scope = parts.get(1)
    let method = parts.get(3)
    let path = parts.get(5)
    if valid_scope_literal(scope) && is_http_method(method) && str.starts_with(path, "/") {
        return method + " " + scope + path
    }
    ""
}

fn parens_balanced(s: str) -> bool {
    var open: i64 = 0
    var close: i64 = 0
    var in_quote = false
    var i = 0
    while i < str.len(s) {
        let c = str.byte_at(s, i)
        if c == 34 { in_quote = !in_quote }
        if !in_quote {
            if c == 40 { open += 1 }
            if c == 41 { close += 1 }
        }
        i += 1
    }
    open > 0 && open == close
}

/// A signature is complete once parentheses balance and the tail is not a continuation.
fn signature_complete(s: str) -> bool {
    if !parens_balanced(s) { return false }
    let t = str.trim(s)
    if str.ends_with(t, ",") || str.ends_with(t, "(") || str.ends_with(t, "->")
        || str.ends_with(t, "with") {
        return false
    }
    true
}

/// Bounded (max 10 lines) end index for a multi-line `pub fn` signature.
fn signature_end(lines: StrVec, start: i64) -> i64 {
    var sig = strip_body(str.trim(lines.get(start)))
    var line_no = start
    var extra = 0
    while !signature_complete(sig) && extra < 9 && line_no + 1 < lines.len() {
        line_no += 1
        let raw = str.trim(lines.get(line_no))
        if is_comment(raw) { continue }
        extra += 1
        let part = strip_body(raw)
        if str.len(part) > 0 { sig = sig + " " + part }
    }
    line_no
}

/// Joins stripped signature lines into one line without any function body.
fn collect_signature(lines: StrVec, start: i64, end: i64) -> str {
    var sb = StringBuilder.new()
    var i = start
    while i <= end {
        let raw = str.trim(lines.get(i))
        if !is_comment(raw) {
            let part = strip_body(raw)
            if str.len(part) > 0 {
                if i > start { sb.push_str(" ") }
                sb.push_str(part)
            }
        }
        i += 1
    }
    sb.finish()
}

fn is_layer(name: str) -> bool {
    str.eq(name, "core") || str.eq(name, "api") || str.eq(name, "data")
        || str.eq(name, "runtime") || str.eq(name, "ai") || str.eq(name, "cli")
        || str.eq(name, "std")
}

/// Returns the top-level layer of `use <layer>...`, or `""`.
fn top_layer(line: str) -> str {
    let t = str.trim(line)
    if !str.starts_with(t, "use ") { return "" }
    let words = str.split(t, " ")
    var i = 1
    while i < words.len() {
        let w = words.get(i)
        if str.len(w) > 0 {
            let head = str.split(w, ".").get(0)
            if is_layer(head) { return head }
            return ""
        }
        i += 1
    }
    ""
}

fn push_unique(mut vec: StrVec, value: str) {
    if str.len(value) == 0 { return }
    var i = 0
    while i < vec.len() {
        if str.eq(vec.get(i), value) { return }
        i += 1
    }
    vec.push(value)
}

/// Conservative harden-style blocking-line counter (dynamic SQL / untagged FFI).
fn looks_like_finding(line: str) -> bool {
    let t = str.trim(line)
    if str.starts_with(t, "//") || str.contains(t, "gmodu:harden-ignore") { return false }
    if str.starts_with(t, "extern \"C\"") { return true }
    let sql = str.contains(t, "\"SELECT ") || str.contains(t, "\"INSERT ")
        || str.contains(t, "\"UPDATE ") || str.contains(t, "\"DELETE ")
    if sql && str.contains(t, " +") && !str.contains(t, "sql_quote")
        && !str.contains(t, "str.from_i64") {
        return true
    }
    false
}

/// Extracts declared `RouteSpec.new` and scope `add(...)` routes from `<root>/examples/*.grace`.
pub fn scan_app_routes(root: str) -> StrVec with fs.Read {
    var routes = StrVec.new()
    let dir = fs.path_join(root, "examples")
    let entries = fs.list_dir(dir)
    var ei = 0
    while ei < entries.len() {
        let name = entries.get(ei)
        if str.ends_with(name, ".grace") {
            let lines = fs.read_lines(fs.path_join(dir, name))
            var li = 0
            while li < lines.len() {
                let trimmed = str.trim(lines.get(li))
                if !is_comment(trimmed) {
                    let route = extract_route(trimmed)
                    if str.len(route) > 0 { push_unique(routes, route) }
                    let scoped = extract_scope_route(trimmed)
                    if str.len(scoped) > 0 { push_unique(routes, scoped) }
                }
                li += 1
            }
        }
        ei += 1
    }
    routes
}

/// Scans `<root>/src/<module_name>/*.grace` and returns the public contract.
pub fn scan_module(root: str, take module_name: str) -> ModuleContract with fs.Read {
    var files = StrVec.new()
    var functions = StrVec.new()
    var types = StrVec.new()
    var routes = StrVec.new()
    var dependencies = StrVec.new()
    var findings: i64 = 0

    let dir = fs.path_join(fs.path_join(root, "src"), module_name)
    let entries = fs.list_dir(dir)
    var ei = 0
    while ei < entries.len() {
        let name = entries.get(ei)
        if str.ends_with(name, ".grace") {
            let path = fs.path_join(dir, name)
            files.push(name)
            let lines = fs.read_lines(path)
            var li = 0
            while li < lines.len() {
                let line = lines.get(li)
                let trimmed = str.trim(line)
                if !is_comment(trimmed) {
                    if str.starts_with(trimmed, "pub fn ") {
                        let end = signature_end(lines, li)
                        let sig = collect_signature(lines, li, end)
                        li = end
                        if str.len(sig) > 0 { push_unique(functions, name + ":" + sig) }
                    } else {
                        let tname = pub_type_name(trimmed)
                        if str.len(tname) > 0 { push_unique(types, name + ":" + tname) }
                        let route = extract_route(trimmed)
                        if str.len(route) > 0 { push_unique(routes, route) }
                        let layer = top_layer(trimmed)
                        if str.len(layer) > 0 && !str.eq(layer, module_name) {
                            push_unique(dependencies, layer)
                        }
                        if looks_like_finding(trimmed) { findings += 1 }
                    }
                }
                li += 1
            }
        }
        ei += 1
    }

    ModuleContract {
        module: module_name,
        files: files,
        functions: functions,
        types: types,
        routes: routes,
        app_routes: scan_app_routes(root),
        dependencies: dependencies,
        findings: findings,
    }
}

/// Renders a stable JSON object with escaped strings (field order is fixed).
pub fn contract_json(c: ModuleContract) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("module", c.module)
    jb.key("public_files")
    jb.begin_arr()
    var i = 0
    while i < c.files.len() {
        jb.push_str(c.files.get(i))
        i += 1
    }
    jb.end_arr()
    jb.key("public_functions")
    jb.begin_arr()
    i = 0
    while i < c.functions.len() {
        jb.push_str(c.functions.get(i))
        i += 1
    }
    jb.end_arr()
    jb.key("public_types")
    jb.begin_arr()
    i = 0
    while i < c.types.len() {
        jb.push_str(c.types.get(i))
        i += 1
    }
    jb.end_arr()
    jb.key("routes")
    jb.begin_arr()
    i = 0
    while i < c.routes.len() {
        jb.push_str(c.routes.get(i))
        i += 1
    }
    jb.end_arr()
    jb.key("app_routes")
    jb.begin_arr()
    i = 0
    while i < c.app_routes.len() {
        jb.push_str(c.app_routes.get(i))
        i += 1
    }
    jb.end_arr()
    jb.key("dependencies")
    jb.begin_arr()
    i = 0
    while i < c.dependencies.len() {
        jb.push_str(c.dependencies.get(i))
        i += 1
    }
    jb.end_arr()
    jb.kv_i64("findings", c.findings)
    jb.end_obj()
    jb.finish()
}

/// Renders one compact line per contract section with counts and entries.
pub fn contract_compact(c: ModuleContract) -> str {
    var sb = StringBuilder.new()
    sb.push_str("module: " + c.module + "\n")
    sb.push_str("public_files: " + str.from_i64(c.files.len()) + " " + c.files.join(", ") + "\n")
    sb.push_str("public_functions: " + str.from_i64(c.functions.len()) + " " + c.functions.join(", ") + "\n")
    sb.push_str("public_types: " + str.from_i64(c.types.len()) + " " + c.types.join(", ") + "\n")
    sb.push_str("routes: " + str.from_i64(c.routes.len()) + " " + c.routes.join(", ") + "\n")
    sb.push_str("app_routes: " + str.from_i64(c.app_routes.len()) + " " + c.app_routes.join(", ") + "\n")
    sb.push_str("dependencies: " + str.from_i64(c.dependencies.len()) + " " + c.dependencies.join(", ") + "\n")
    sb.push_str("findings: " + str.from_i64(c.findings) + "\n")
    sb.finish()
}

/// Lists `<root>/src/` subdirectories that contain at least one `.grace` file.
pub fn list_modules(root: str) -> StrVec with fs.Read {
    var out = StrVec.new()
    let src = fs.path_join(root, "src")
    let entries = fs.list_dir(src)
    var i = 0
    while i < entries.len() {
        let name = entries.get(i)
        let sub = fs.path_join(src, name)
        if fs.is_dir(sub) {
            let files = fs.list_dir(sub)
            var has_grace = false
            var j = 0
            while j < files.len() {
                if str.ends_with(files.get(j), ".grace") { has_grace = true }
                j += 1
            }
            if has_grace { out.push(name) }
        }
        i += 1
    }
    out
}
