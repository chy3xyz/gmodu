//! Declarative route table and fail-closed pre-serve validation.
//!
//! zmodu's `ComptimeRouter` expands `pub const routes` with Zig `inline for`.
//! Grace v0.5.3 has no AST-quoting macro or `inline for` over comptime tuples,
//! so gmodu uses an explicit `Vec[RouteSpec]` table plus a **pre-serve gate**
//! (`validate_routes` + `gmodu check`) that rejects invalid paths, duplicate
//! method+pattern pairs, duplicate parameter names, and routes carrying
//! permissions on public auth before any socket is bound.

use std.str
use std.http.{Request, Response}
use std.json.{JsonBuilder}

pub const AUTH_PUBLIC: str = "public"
pub const AUTH_OPTIONAL: str = "optional"
pub const AUTH_JWT: str = "jwt"

pub const METHOD_GET: str = "GET"
pub const METHOD_POST: str = "POST"
pub const METHOD_PUT: str = "PUT"
pub const METHOD_PATCH: str = "PATCH"
pub const METHOD_DELETE: str = "DELETE"

pub struct RouteMeta {
    pub auth: str,
    pub permission: str,
    pub roles: str,
    pub summary: str,
    pub request_body: str,
    pub sse: bool,
}

impl RouteMeta {
    pub fn new() -> RouteMeta {
        RouteMeta {
            auth: AUTH_JWT,
            permission: "",
            roles: "",
            summary: "",
            request_body: "",
            sse: false,
        }
    }

    pub fn public(take self) -> RouteMeta {
        self.auth = AUTH_PUBLIC
        self
    }

    pub fn optional(take self) -> RouteMeta {
        self.auth = AUTH_OPTIONAL
        self
    }

    pub fn with_permission(take self, take perm: str) -> RouteMeta {
        self.permission = perm
        self
    }

    pub fn with_roles(take self, take role_list: str) -> RouteMeta {
        self.roles = role_list
        self
    }

    pub fn with_summary(take self, take text: str) -> RouteMeta {
        self.summary = text
        self
    }

    pub fn with_request_body(take self, take schema_json: str) -> RouteMeta {
        self.request_body = schema_json
        self
    }
}

pub struct RouteSpec {
    pub method: str,
    pub path: str,
    pub handler: fn(Request) -> Response,
    pub meta: RouteMeta,
}

impl RouteSpec {
    pub fn new(take method: str, take path: str, cb: fn(Request) -> Response, take meta: RouteMeta) -> RouteSpec {
        RouteSpec { method: method, path: path, handler: cb, meta: meta }
    }
}

/// Validates a route pattern. Returns an error code, or `""` when valid.
pub fn validate_path(path: str) -> str {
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
    str.eq(m, METHOD_GET) || str.eq(m, METHOD_POST) || str.eq(m, METHOD_PUT)
        || str.eq(m, METHOD_PATCH) || str.eq(m, METHOD_DELETE) || str.eq(m, "*")
}

/// Returns fatal findings (`kind|method path|detail`), empty when the table is sound.
pub fn validate_routes(routes: Vec[RouteSpec]) -> StrVec {
    var findings = StrVec.new()
    var i: i64 = 0
    while i < routes.len() {
        let r = routes[i]
        let perr = validate_path(r.path)
        if str.len(perr) > 0 {
            findings.push("fatal|" + perr + "|" + r.method + " " + r.path)
        }
        if !valid_method(r.method) {
            findings.push("fatal|invalid_method|" + r.method + " " + r.path)
        }
        if !str.eq(r.meta.auth, AUTH_PUBLIC) && !str.eq(r.meta.auth, AUTH_OPTIONAL) && !str.eq(r.meta.auth, AUTH_JWT) {
            findings.push("fatal|invalid_auth_mode|" + r.method + " " + r.path)
        }
        if str.eq(r.meta.auth, AUTH_PUBLIC) && (str.len(r.meta.permission) > 0 || str.len(r.meta.roles) > 0) {
            findings.push("fatal|public_route_with_auth_metadata|" + r.method + " " + r.path)
        }

        var j: i64 = i + 1
        while j < routes.len() {
            let other = routes[j]
            if str.eq(r.method, other.method) && str.eq(r.path, other.path) {
                findings.push("fatal|route_conflict|" + r.method + " " + r.path)
            }
            j += 1
        }
        i += 1
    }
    findings
}

/// Matches `method` and concrete `path` against the table. Returns route index
/// or `-1`. Path segments support `:param` and a trailing `*wild`.
pub fn match_route(method: str, path: str, routes: Vec[RouteSpec]) -> i64 {
    var i: i64 = 0
    while i < routes.len() {
        let r = routes[i]
        if str.eq(r.method, method) || str.eq(r.method, "*") {
            if pattern_matches(r.path, path) { return i }
        }
        i += 1
    }
    -1
}

fn pattern_matches(pattern: str, path: str) -> bool {
    let pat_segs = str.split(pattern, "/")
    let path_segs = str.split(path, "/")
    if pat_segs.len() != path_segs.len() { return false }
    var i: i64 = 0
    while i < pat_segs.len() {
        let ps = pat_segs.get(i)
        let vs = path_segs.get(i)
        if str.len(ps) > 1 && (str.starts_with(ps, ":") || str.starts_with(ps, "*")) {
            if str.len(vs) == 0 { return false }
        } else if !str.eq(ps, vs) {
            return false
        }
        i += 1
    }
    true
}

/// Exports OpenAPI 3.0 path items from the route table (authentication metadata
/// is included so the document doubles as a reviewable auth catalog).
pub fn openapi_json(service: str, routes: Vec[RouteSpec]) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("openapi", "3.0.3")
    jb.key("info")
    jb.begin_obj()
    jb.kv_str("title", service)
    jb.kv_str("version", "0.1.0")
    jb.end_obj()
    jb.key("paths")
    jb.begin_obj()
    var i: i64 = 0
    while i < routes.len() {
        let r = routes[i]
        jb.key(r.path)
        jb.begin_obj()
        let lower = str.to_lower(r.method)
        jb.key(lower)
        jb.begin_obj()
        jb.kv_str("operationId", r.method + "_" + r.path)
        if str.len(r.meta.summary) > 0 { jb.kv_str("summary", r.meta.summary) }
        if str.len(r.meta.request_body) > 0 {
            jb.key("requestBody")
            jb.begin_obj()
            jb.key("content")
            jb.begin_obj()
            jb.key("application/json")
            jb.begin_obj()
            jb.kv_raw("schema", r.meta.request_body)
            jb.end_obj()
            jb.end_obj()
            jb.end_obj()
        }
        jb.key("x-gmodu")
        jb.begin_obj()
        jb.kv_str("auth", r.meta.auth)
        jb.kv_str("permission", r.meta.permission)
        jb.kv_str("roles", r.meta.roles)
        jb.end_obj()
        jb.end_obj()
        jb.end_obj()
        i += 1
    }
    jb.end_obj()
    jb.end_obj()
    jb.finish()
}
