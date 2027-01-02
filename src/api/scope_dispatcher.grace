//! Runtime request matching and permission / module-flag authorization for
//! `api.app_scope.ScopeTable`.
//!
//! Pure value pipeline: `match_route` resolves a `(method, full_path)` pair to
//! a `RouteMatch`, and `authorize` applies the `public` / `permission` /
//! `enabled_for_flags` gates. No mutable global slots, no global router, no `net.Tcp`.

use std.str
use std.json.{JsonBuilder}
use api.app_scope
use api.app_scope.{ScopeRoute, ScopeTable}

pub const ERR_NO_ROUTE: str = "scope_no_route"
pub const ERR_FORBIDDEN: str = "scope_forbidden"

pub struct RouteMatch {
    pub ok: bool,
    pub scope: str,
    pub method: str,
    pub path: str,
    pub permission: str,
    pub public: bool,
    pub slug: str,
    pub resource_id: str,
    pub route_index: i64,
    pub code: str,
    pub findings: StrVec,
}

impl RouteMatch {
    /// Deep copy so callers can keep a match after `report_json(take m)`.
    pub fn clone(self) -> RouteMatch {
        copy_match(self)
    }
}

/// Resolves `method` + `full_path` against `t.routes` in table order.
/// Exact literal routes win over parameterized (`:slug` / `:id`) routes.
/// Wildcards (`*`) and cross-scope hits are never accepted.
pub fn match_route(t: ScopeTable, method: str, full_path: str) -> RouteMatch {
    var i: i64 = 0
    while i < t.routes.len() {
        let r = t.routes[i]
        let fp = app_scope.full_path(r.scope, r.path)
        if app_scope.valid_scope(r.scope) && str.len(fp) > 0
            && !str.contains(r.path, "*") && !str.contains(r.path, ":")
            && str.eq(r.method, method) && str.eq(fp, full_path) {
            return ok_match(r, i, "", "")
        }
        i += 1
    }

    i = 0
    while i < t.routes.len() {
        let r = t.routes[i]
        let fp = app_scope.full_path(r.scope, r.path)
        if app_scope.valid_scope(r.scope) && str.len(fp) > 0
            && str.eq(r.method, method) && !str.contains(r.path, "*") {
            let caps = param_capture(fp, full_path)
            if caps.len() == 2 {
                return ok_match(r, i, caps.get(0), caps.get(1))
            }
        }
        i += 1
    }

    var findings = StrVec.new()
    findings.push("fatal|" + ERR_NO_ROUTE + "|" + method + " " + full_path)
    RouteMatch {
        ok: false,
        scope: "",
        method: str.concat(method, ""),
        path: "",
        permission: "",
        public: false,
        slug: "",
        resource_id: "",
        route_index: -1,
        code: ERR_NO_ROUTE,
        findings: findings,
    }
}

/// Applies fail-closed authorization. A failed match is returned untouched.
/// Public routes skip permission / flag checks, but must not carry a permission.
/// Other fields are preserved verbatim on denial.
pub fn authorize(m: RouteMatch, take permissions: StrVec, take flags: StrVec) -> RouteMatch {
    if !m.ok { return copy_match(m) }

    var denied = false
    if m.public {
        if str.len(m.permission) > 0 { denied = true }
    } else {
        if str.len(m.permission) == 0 || !str_vec_has(permissions, m.permission) { denied = true }
        if !app_scope.enabled_for_flags(m.scope, flags.clone()) { denied = true }
    }

    if denied {
        var findings = m.findings.clone()
        findings.push("fatal|" + ERR_FORBIDDEN + "|" + m.method + " " + m.scope + " " + m.path)
        return RouteMatch {
            ok: false,
            scope: str.concat(m.scope, ""),
            method: str.concat(m.method, ""),
            path: str.concat(m.path, ""),
            permission: str.concat(m.permission, ""),
            public: m.public,
            slug: str.concat(m.slug, ""),
            resource_id: str.concat(m.resource_id, ""),
            route_index: m.route_index,
            code: ERR_FORBIDDEN,
            findings: findings,
        }
    }
    copy_match(m)
}

/// Deterministic JSON summary; never contains secrets or request bodies.
pub fn report_json(take m: RouteMatch) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", m.ok)
    jb.kv_str("scope", m.scope)
    jb.kv_str("method", m.method)
    jb.kv_str("path", m.path)
    jb.kv_str("permission", m.permission)
    jb.kv_bool("public", m.public)
    jb.kv_str("slug", m.slug)
    jb.kv_str("resource_id", m.resource_id)
    jb.kv_i64("route_index", m.route_index)
    jb.kv_str("code", m.code)
    jb.kv_i64("findings", m.findings.len())
    jb.end_obj()
    jb.finish()
}

fn ok_match(r: app_scope.ScopeRoute, idx: i64, take slug: str, take resource_id: str) -> RouteMatch {
    RouteMatch {
        ok: true,
        scope: str.concat(r.scope, ""),
        method: str.concat(r.method, ""),
        path: str.concat(r.path, ""),
        permission: str.concat(r.permission, ""),
        public: r.public,
        slug: slug,
        resource_id: resource_id,
        route_index: idx,
        code: "",
        findings: StrVec.new(),
    }
}

fn copy_match(m: RouteMatch) -> RouteMatch {
    RouteMatch {
        ok: m.ok,
        scope: str.concat(m.scope, ""),
        method: str.concat(m.method, ""),
        path: str.concat(m.path, ""),
        permission: str.concat(m.permission, ""),
        public: m.public,
        slug: str.concat(m.slug, ""),
        resource_id: str.concat(m.resource_id, ""),
        route_index: m.route_index,
        code: str.concat(m.code, ""),
        findings: m.findings.clone(),
    }
}

/// Returns `[slug, resource_id]` on a single-segment-aligned match, else empty.
fn param_capture(pattern: str, path: str) -> StrVec {
    let pat_segs = str.split(pattern, "/")
    let path_segs = str.split(path, "/")
    var caps = StrVec.new()
    if pat_segs.len() != path_segs.len() { return caps }
    caps.push("")
    caps.push("")
    var i: i64 = 0
    while i < pat_segs.len() {
        let ps = pat_segs.get(i)
        let vs = path_segs.get(i)
        if str.eq(ps, ":slug") || str.eq(ps, ":id") {
            if !valid_param(vs) {
                var empty = StrVec.new()
                return empty
            }
            if str.eq(ps, ":slug") { caps.set(0, vs) } else { caps.set(1, vs) }
        } else {
            if str.starts_with(ps, ":") || str.starts_with(ps, "*") {
                var empty = StrVec.new()
                return empty
            }
            if !str.eq(ps, vs) {
                var empty = StrVec.new()
                return empty
            }
        }
        i += 1
    }
    caps
}

/// Parameter segments accept only `[a-zA-Z0-9_-]` with length 1..=64.
fn valid_param(s: str) -> bool {
    let n = str.len(s)
    if n < 1 || n > 64 { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        let alnum = (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57)
        if !alnum && c != 45 && c != 95 { return false }
        i += 1
    }
    true
}

fn str_vec_has(list: StrVec, needle: str) -> bool {
    var i: i64 = 0
    while i < list.len() {
        if str.eq(list.get(i), needle) { return true }
        i += 1
    }
    false
}
