//! Multi app scope route groups and permission / module-flag gates.
//!
//! The healing MVP serves `admin-api`, `app-api` and `public` routes from one
//! `HttpServer`. This module models those groups as pure values so a pre-serve
//! gate can reject invalid scopes, malformed paths, duplicate method+full_path
//! pairs, and conflicting `public` / `permission` metadata before any socket is
//! bound. No `static mut` slots, no `api.router` global table, no `net.Tcp`.

use std.str
use std.json.{JsonBuilder}

pub const SCOPE_ADMIN: str = "admin-api"
pub const SCOPE_APP: str = "app-api"
pub const SCOPE_PUBLIC: str = "public"

/// Tenant `module_flags` that unlock each non-public scope (fail-closed).
pub const FLAG_ADMIN: str = "admin"
pub const FLAG_LIFE_CORE: str = "life_core"
pub const FLAG_APP: str = "app"
pub const FLAG_AI_GROWTH: str = "ai_growth"

pub struct ScopeRoute {
    pub scope: str,
    pub method: str,
    pub path: str,           // business path without the scope prefix
    pub permission: str,
    pub public: bool,
}

pub struct ScopeTable {
    pub routes: Vec[ScopeRoute],
    pub findings: StrVec,
}

pub fn valid_scope(scope: str) -> bool {
    str.eq(scope, SCOPE_ADMIN) || str.eq(scope, SCOPE_APP) || str.eq(scope, SCOPE_PUBLIC)
}

/// Returns `""` for an unknown scope; normalizes a missing leading slash.
pub fn full_path(scope: str, path: str) -> str {
    if !valid_scope(scope) { return "" }
    let body = if str.starts_with(path, "/") { path } else { "/" + path }
    if str.eq(scope, SCOPE_PUBLIC) { return str.concat(body, "") }
    "/" + scope + body
}

/// Appends a route and records its intrinsic / duplicate findings on the table.
pub fn add_route(mut table: ScopeTable, take r: ScopeRoute) -> ScopeTable {
    let fp = full_path(r.scope, r.path)
    check_route(r, mut table.findings)
    if valid_scope(r.scope) && str.len(fp) > 0 {
        var i: i64 = 0
        while i < table.routes.len() {
            let prev = table.routes[i]
            if valid_scope(prev.scope) {
                let pfp = full_path(prev.scope, prev.path)
                if str.eq(r.method, prev.method) && str.eq(fp, pfp) {
                    table.findings.push(scope_finding("duplicate_route", r.method + " " + fp))
                    break
                }
            }
            i += 1
        }
    }
    table.routes.push(r)
    ScopeTable { routes: table.routes.clone(), findings: table.findings.clone() }
}

/// Recomputes all fatal findings over the table, in route order.
/// Every finding uses the `fatal|scope_<reason>|...` shape.
pub fn validate_scopes(table: ScopeTable) -> StrVec {
    var findings = StrVec.new()
    var j: i64 = 0
    while j < table.routes.len() {
        let r = table.routes[j]
        let fp = full_path(r.scope, r.path)
        check_route(r, mut findings)
        if valid_scope(r.scope) && str.len(fp) > 0 {
            var i: i64 = 0
            while i < j {
                let prev = table.routes[i]
                if valid_scope(prev.scope) {
                    let pfp = full_path(prev.scope, prev.path)
                    if str.eq(r.method, prev.method) && str.eq(fp, pfp) {
                        findings.push(scope_finding("duplicate_route", r.method + " " + fp))
                        break
                    }
                }
                i += 1
            }
        }
        j += 1
    }
    findings
}

/// Fail-closed module gate: empty flags disable every scoped route group
/// except `public`.
pub fn enabled_for_flags(scope: str, take flags: StrVec) -> bool {
    if str.eq(scope, SCOPE_PUBLIC) { return true }
    if str.eq(scope, SCOPE_ADMIN) {
        return str_vec_has(flags, FLAG_ADMIN) || str_vec_has(flags, FLAG_LIFE_CORE)
    }
    if str.eq(scope, SCOPE_APP) {
        return str_vec_has(flags, FLAG_APP) || str_vec_has(flags, FLAG_AI_GROWTH)
    }
    false
}

/// Deterministic report JSON with `routes` / `findings` counts and details.
pub fn report_json(take table: ScopeTable) -> str {
    let findings = validate_scopes(table)
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", findings.len() == 0)
    jb.kv_i64("routes", table.routes.len())
    jb.kv_i64("findings", findings.len())
    jb.key("route_details")
    jb.begin_arr()
    var i: i64 = 0
    while i < table.routes.len() {
        let r = table.routes[i]
        jb.begin_obj()
        jb.kv_str("scope", r.scope)
        jb.kv_str("method", r.method)
        jb.kv_str("path", r.path)
        jb.kv_str("full_path", full_path(r.scope, r.path))
        jb.kv_str("permission", r.permission)
        jb.kv_bool("public", r.public)
        jb.end_obj()
        i += 1
    }
    jb.end_arr()
    jb.key("finding_details")
    jb.begin_arr()
    var k: i64 = 0
    while k < findings.len() {
        jb.push_str(findings.get(k))
        k += 1
    }
    jb.end_arr()
    jb.end_obj()
    jb.finish()
}

fn scope_finding(reason: str, detail: str) -> str {
    "fatal|scope_" + reason + "|" + detail
}

fn check_route(r: ScopeRoute, mut out: StrVec) {
    let scope_ok = valid_scope(r.scope)
    let label = r.scope + " " + r.method + " " + r.path
    let perr = validate_path(r.path)
    if !scope_ok {
        out.push(scope_finding("invalid_scope", label))
    }
    if str.len(perr) > 0 {
        out.push(scope_finding("invalid_path", label + "|" + perr))
    }
    if !valid_method(r.method) {
        out.push(scope_finding("invalid_method", label))
    }
    if r.public && str.len(r.permission) > 0 {
        out.push(scope_finding("public_with_permission", label + "|" + r.permission))
    }
    if str.eq(r.scope, SCOPE_PUBLIC) && !r.public {
        out.push(scope_finding("public_not_public", label))
    }
    if !r.public && str.len(r.permission) == 0 {
        out.push(scope_finding("missing_permission", label))
    }
}

fn str_vec_has(list: StrVec, needle: str) -> bool {
    var i: i64 = 0
    while i < list.len() {
        if str.eq(list.get(i), needle) { return true }
        i += 1
    }
    false
}

/// Equivalent to `api.route.validate_path`, kept local so `api.app_scope`
/// imports only `std.*` and never touches the global router.
fn validate_path(path: str) -> str {
    if str.len(path) == 0 || !str.starts_with(path, "/") { return "path_must_start_with_slash" }
    if str.contains(path, "//") { return "empty_path_segment" }
    if str.ends_with(path, "/") && str.len(path) > 1 { return "trailing_slash" }
    let segs = str.split(path, "/")
    var i: i64 = 0
    while i < segs.len() {
        let seg = segs.get(i)
        if str.len(seg) > 1 && str.starts_with(seg, ":") {
            let name = str.slice(seg, 1, str.len(seg))
            if !is_ident(name) { return "invalid_param_name" }
        } else if str.len(seg) > 1 && str.starts_with(seg, "*") {
            if i != segs.len() - 1 { return "wildcard_must_be_last" }
        } else if str.contains(seg, ":") || str.contains(seg, "*") {
            return "malformed_segment"
        }
        i += 1
    }
    ""
}

fn is_ident(s: str) -> bool {
    if str.len(s) == 0 { return false }
    let c0 = str.byte_at(s, 0)
    if !((c0 >= 65 && c0 <= 90) || (c0 >= 97 && c0 <= 122) || c0 == 95) { return false }
    var i: i64 = 1
    while i < str.len(s) {
        let c = str.byte_at(s, i)
        if !((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95) {
            return false
        }
        i += 1
    }
    true
}

fn valid_method(m: str) -> bool {
    str.eq(m, "GET") || str.eq(m, "POST") || str.eq(m, "PUT")
        || str.eq(m, "PATCH") || str.eq(m, "DELETE") || str.eq(m, "*")
}
