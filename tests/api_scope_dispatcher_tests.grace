// Offline P2.7-1 tests: ScopeTable runtime route matching, permission /
// module-flag authorization and redacted JSON reporting. Pure value only.

use std.str
use std.json.{JsonDoc, validate as json_valid}
use api.app_scope
use api.app_scope.{ScopeRoute, ScopeTable}
use api.scope_dispatcher
use api.scope_dispatcher.{RouteMatch, ERR_NO_ROUTE, ERR_FORBIDDEN}

fn sr(take scope: str, take method: str, take path: str, take permission: str, public: bool) -> ScopeRoute {
    ScopeRoute {
        scope: scope,
        method: method,
        path: path,
        permission: permission,
        public: public,
    }
}

fn add(mut tbl: ScopeTable, take scope: str, take method: str, take path: str,
       take permission: str, public: bool) -> ScopeTable {
    app_scope.add_route(tbl, sr(scope, method, path, permission, public))
}

/// The 32-route healing MVP scope table (19 admin-api, 10 app-api, 3 public).
fn build_32() -> ScopeTable {
    var tbl = ScopeTable { routes: Vec[ScopeRoute].new(), findings: StrVec.new() }
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/life/contracts", "life:contract:read", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/life/contracts", "life:contract:write", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/life/entitlements", "life:entitlement:read", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/life/entitlements", "life:entitlement:write", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/life/billing-schedules", "life:billing:read", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/life/billing-schedules", "life:billing:write", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/life/journeys", "life:journey:read", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/life/journeys", "life:journey:write", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/life/fulfillments", "life:fulfillment:read", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/life/fulfillments", "life:fulfillment:write", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/life/attribution-splits", "life:split:read", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/life/attribution-splits", "life:split:write", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/healing/assessments", "healing:assessment:read", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/healing/assessments", "healing:assessment:write", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/healing/crisis-guards", "healing:review", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/healing/crisis-guards/:id/review", "healing:review", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/packs/healing/precheck", "pack:admin", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/packs/healing/install", "pack:admin", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/packs/healing/status", "pack:admin", false)
    tbl = add(tbl, app_scope.SCOPE_PUBLIC, "GET", "/p/:slug", "", true)
    tbl = add(tbl, app_scope.SCOPE_PUBLIC, "POST", "/p/:slug/assessment", "", true)
    tbl = add(tbl, app_scope.SCOPE_PUBLIC, "POST", "/p/:slug/utm", "", true)
    tbl = add(tbl, app_scope.SCOPE_APP, "GET", "/healing/check-ins", "healing:practice:read", false)
    tbl = add(tbl, app_scope.SCOPE_APP, "POST", "/healing/check-ins", "healing:practice:write", false)
    tbl = add(tbl, app_scope.SCOPE_APP, "GET", "/healing/moods", "healing:mood:read", false)
    tbl = add(tbl, app_scope.SCOPE_APP, "POST", "/healing/moods", "healing:mood:write", false)
    tbl = add(tbl, app_scope.SCOPE_APP, "GET", "/healing/milestones", "healing:review", false)
    tbl = add(tbl, app_scope.SCOPE_APP, "POST", "/ai/plan", "ai:generate", false)
    tbl = add(tbl, app_scope.SCOPE_APP, "POST", "/ai/copy", "ai:generate", false)
    tbl = add(tbl, app_scope.SCOPE_APP, "GET", "/ai/conversations", "ai:generate", false)
    tbl = add(tbl, app_scope.SCOPE_APP, "GET", "/ws/im", "im:connect", false)
    tbl = add(tbl, app_scope.SCOPE_APP, "GET", "/ws/im/status", "im:connect", false)
    tbl
}

fn sv(take s: str) -> StrVec {
    var out = StrVec.new()
    out.push(s)
    out
}

fn empty_strvec() -> StrVec {
    StrVec.new()
}

fn all_flags() -> StrVec {
    var f = StrVec.new()
    f.push("life_core")
    f.push("ai_growth")
    f
}

fn has_finding(list: StrVec, marker: str) -> bool {
    var i: i64 = 0
    while i < list.len() {
        if str.contains(list.get(i), marker) { return true }
        i += 1
    }
    false
}

test "match_route resolves every literal route in the 32-route table" {
    let tbl = build_32()
    assert tbl.routes.len() == 32
    assert app_scope.validate_scopes(tbl).len() == 0
    var i: i64 = 0
    var literals: i64 = 0
    while i < tbl.routes.len() {
        let r = tbl.routes[i]
        if !str.contains(r.path, ":") {
            literals += 1
            let fp = app_scope.full_path(r.scope, r.path)
            let m = scope_dispatcher.match_route(tbl, r.method, fp)
            assert m.ok
            assert m.route_index == i
            assert str.eq(m.scope, r.scope)
            assert str.eq(m.method, r.method)
            assert str.eq(m.path, r.path)
            assert str.eq(m.permission, r.permission)
            assert m.public == r.public
            assert str.eq(m.slug, "")
            assert str.eq(m.resource_id, "")
            assert str.eq(m.code, "")
            assert m.findings.len() == 0
        }
        i += 1
    }
    assert literals == 28
}

test "public :slug routes capture slug and authorize without permissions" {
    let tbl = build_32()
    let m0 = scope_dispatcher.match_route(tbl, "GET", "/p/healing-101")
    assert m0.ok
    assert m0.route_index == 19
    assert str.eq(m0.scope, app_scope.SCOPE_PUBLIC)
    assert str.eq(m0.method, "GET")
    assert str.eq(m0.path, "/p/:slug")
    assert str.eq(m0.slug, "healing-101")
    assert str.eq(m0.resource_id, "")
    assert m0.public
    assert str.eq(m0.permission, "")
    assert str.eq(m0.code, "")

    let m1 = scope_dispatcher.match_route(tbl, "POST", "/p/A_b-9/assessment")
    assert m1.ok
    assert m1.route_index == 20
    assert str.eq(m1.path, "/p/:slug/assessment")
    assert str.eq(m1.slug, "A_b-9")

    let m2 = scope_dispatcher.match_route(tbl, "POST", "/p/utm_7/utm")
    assert m2.ok
    assert m2.route_index == 21
    assert str.eq(m2.path, "/p/:slug/utm")
    assert str.eq(m2.slug, "utm_7")

    let a0 = scope_dispatcher.authorize(m0, empty_strvec(), empty_strvec())
    assert a0.ok
    assert str.eq(a0.code, "")
    assert a0.findings.len() == 0
    let a1 = scope_dispatcher.authorize(m1, empty_strvec(), empty_strvec())
    assert a1.ok
    let a2 = scope_dispatcher.authorize(m2, empty_strvec(), empty_strvec())
    assert a2.ok
}

test "admin :id/review captures resource_id and enforces permission" {
    let tbl = build_32()
    let m = scope_dispatcher.match_route(tbl, "POST", "/admin-api/healing/crisis-guards/guard_42-AB/review")
    assert m.ok
    assert m.route_index == 15
    assert str.eq(m.scope, app_scope.SCOPE_ADMIN)
    assert str.eq(m.method, "POST")
    assert str.eq(m.path, "/healing/crisis-guards/:id/review")
    assert str.eq(m.permission, "healing:review")
    assert str.eq(m.slug, "")
    assert str.eq(m.resource_id, "guard_42-AB")
    assert !m.public

    let ok = scope_dispatcher.authorize(m, sv("healing:review"), all_flags())
    assert ok.ok
    assert str.eq(ok.code, "")
    assert str.eq(ok.resource_id, "guard_42-AB")
    assert ok.findings.len() == 0
}

test "illegal parameter characters, empty parameters and wildcards are rejected" {
    let tbl = build_32()
    var bad = StrVec.new()
    bad.push("/p/")
    bad.push("/p/bad.slug")
    bad.push("/p/bad%20slug")
    bad.push("/p/a/b")
    bad.push("/p/a:b")
    bad.push("/p/:slug")
    bad.push("/p/abc?x=1")
    bad.push("/p/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-X")
    bad.push("/p/\u{4e2d}")
    bad.push("/p/*rest")
    var i: i64 = 0
    while i < bad.len() {
        let m = scope_dispatcher.match_route(tbl, "GET", bad.get(i))
        assert !m.ok
        assert str.eq(m.code, ERR_NO_ROUTE)
        assert m.route_index == -1
        assert has_finding(m.findings, "fatal|scope_no_route|")
        i += 1
    }
    let r = scope_dispatcher.match_route(tbl, "POST", "/admin-api/healing/crisis-guards//review")
    assert !r.ok
    assert str.eq(r.code, ERR_NO_ROUTE)
    assert r.route_index == -1
    let r2 = scope_dispatcher.match_route(tbl, "POST", "/admin-api/healing/crisis-guards/guard.1/review")
    assert !r2.ok
    assert str.eq(r2.code, ERR_NO_ROUTE)

    var wtbl = ScopeTable { routes: Vec[ScopeRoute].new(), findings: StrVec.new() }
    wtbl = add(wtbl, app_scope.SCOPE_PUBLIC, "GET", "/catch/*rest", "", true)
    let w = scope_dispatcher.match_route(wtbl, "GET", "/catch/anything")
    assert !w.ok
    assert str.eq(w.code, ERR_NO_ROUTE)
}

test "no match and cross-scope hits fail closed" {
    let tbl = build_32()
    var misses = StrVec.new()
    misses.push("/life/contracts")
    misses.push("/healing/check-ins")
    misses.push("/admin-api/healing/check-ins")
    misses.push("/app-api/life/contracts")
    misses.push("/tenant-api/life/contracts")
    misses.push("/p/ok/unknown")
    misses.push("")
    var i: i64 = 0
    while i < misses.len() {
        let m = scope_dispatcher.match_route(tbl, "GET", misses.get(i))
        assert !m.ok
        assert str.eq(m.code, ERR_NO_ROUTE)
        assert m.route_index == -1
        assert m.findings.len() == 1
        assert str.starts_with(m.findings.get(0), "fatal|scope_no_route|")
        i += 1
    }
}

test "case sensitivity and method mismatch never match" {
    let tbl = build_32()
    var m = scope_dispatcher.match_route(tbl, "POST", "/admin-api/packs/healing/status")
    assert !m.ok
    assert str.eq(m.code, ERR_NO_ROUTE)
    m = scope_dispatcher.match_route(tbl, "get", "/admin-api/packs/healing/status")
    assert !m.ok
    m = scope_dispatcher.match_route(tbl, "GET", "/ADMIN-API/packs/healing/status")
    assert !m.ok
    m = scope_dispatcher.match_route(tbl, "GET", "/admin-api/PACKS/healing/status")
    assert !m.ok
    m = scope_dispatcher.match_route(tbl, "GET", "/admin-api/packs/healing/status/")
    assert !m.ok
    m = scope_dispatcher.match_route(tbl, "PUT", "/p/slug-1")
    assert !m.ok
    m = scope_dispatcher.match_route(tbl, "GET", "/p/slug-1/assessment")
    assert !m.ok
}

test "authorize enforces permission and flags on non-public routes" {
    let tbl = build_32()
    let m = scope_dispatcher.match_route(tbl, "GET", "/admin-api/life/contracts")
    assert m.ok
    assert m.route_index == 0

    let no_perm = scope_dispatcher.authorize(m, empty_strvec(), all_flags())
    assert !no_perm.ok
    assert str.eq(no_perm.code, ERR_FORBIDDEN)
    assert has_finding(no_perm.findings, "fatal|scope_forbidden|")
    assert str.eq(no_perm.scope, "admin-api")
    assert str.eq(no_perm.method, "GET")
    assert str.eq(no_perm.path, "/life/contracts")
    assert str.eq(no_perm.permission, "life:contract:read")
    assert no_perm.route_index == 0
    assert !no_perm.public

    let wrong_perm = scope_dispatcher.authorize(m, sv("life:contract:write"), all_flags())
    assert !wrong_perm.ok
    assert str.eq(wrong_perm.code, ERR_FORBIDDEN)

    let no_flags = scope_dispatcher.authorize(m, sv("life:contract:read"), empty_strvec())
    assert !no_flags.ok
    assert str.eq(no_flags.code, ERR_FORBIDDEN)
    assert has_finding(no_flags.findings, "fatal|scope_forbidden|")

    let wrong_flags = scope_dispatcher.authorize(m, sv("life:contract:read"), sv("ai_growth"))
    assert !wrong_flags.ok
    assert str.eq(wrong_flags.code, ERR_FORBIDDEN)

    let ok = scope_dispatcher.authorize(m, sv("life:contract:read"), sv("life_core"))
    assert ok.ok
    assert str.eq(ok.code, "")
    assert ok.findings.len() == 0
}

test "public route carrying permission fails closed" {
    var tbl = ScopeTable { routes: Vec[ScopeRoute].new(), findings: StrVec.new() }
    tbl = add(tbl, app_scope.SCOPE_PUBLIC, "POST", "/p/:slug/lead", "lead:write", true)
    let m = scope_dispatcher.match_route(tbl, "POST", "/p/acme/lead")
    assert m.ok
    assert str.eq(m.slug, "acme")
    assert str.eq(m.permission, "lead:write")
    let a = scope_dispatcher.authorize(m, sv("lead:write"), all_flags())
    assert !a.ok
    assert str.eq(a.code, ERR_FORBIDDEN)
    assert has_finding(a.findings, "fatal|scope_forbidden|")
    assert str.eq(a.slug, "acme")
    assert str.eq(a.permission, "lead:write")
    assert a.route_index == 0
    assert a.public
}

test "authorize does not alter an unresolved match" {
    let tbl = build_32()
    let m = scope_dispatcher.match_route(tbl, "GET", "/nope/nowhere")
    assert !m.ok
    let a = scope_dispatcher.authorize(m, all_flags(), all_flags())
    assert !a.ok
    assert str.eq(a.code, ERR_NO_ROUTE)
    assert a.route_index == -1
    assert a.findings.len() == 1
    assert has_finding(a.findings, "fatal|scope_no_route|")
}

test "report_json is valid, complete and redacted" {
    let tbl = build_32()
    let m = scope_dispatcher.match_route(tbl, "POST", "/admin-api/healing/crisis-guards/g-9/review")
    let ok = scope_dispatcher.authorize(m, sv("healing:review"), sv("life_core"))
    let rep = scope_dispatcher.report_json(take ok.clone())
    assert json_valid(rep)
    assert str.eq(rep, scope_dispatcher.report_json(ok.clone()))
    let doc = JsonDoc.parse(rep)
    assert doc.get_bool("ok")
    assert str.eq(doc.get_str("scope"), "admin-api")
    assert str.eq(doc.get_str("method"), "POST")
    assert str.eq(doc.get_str("path"), "/healing/crisis-guards/:id/review")
    assert str.eq(doc.get_str("permission"), "healing:review")
    assert !doc.get_bool("public")
    assert str.eq(doc.get_str("slug"), "")
    assert str.eq(doc.get_str("resource_id"), "g-9")
    assert doc.get_i64("route_index") == 15
    assert str.eq(doc.get_str("code"), "")
    assert doc.get_i64("findings") == 0
    assert !str.contains(rep, "secret")
    assert !str.contains(rep, "body")

    let denied = scope_dispatcher.authorize(m, empty_strvec(), empty_strvec())
    let drep = scope_dispatcher.report_json(denied)
    assert json_valid(drep)
    let ddoc = JsonDoc.parse(drep)
    assert !ddoc.get_bool("ok")
    assert str.eq(ddoc.get_str("code"), ERR_FORBIDDEN)
    assert ddoc.get_i64("findings") == 1
    assert !str.contains(drep, "secret")
    assert !str.contains(drep, "body")
}
