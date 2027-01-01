// Multi app scope route groups, permission / module-flag gates and report JSON.

use std.str
use std.json.{JsonDoc, validate as json_valid}
use api.app_scope
use api.app_scope.{ScopeRoute, ScopeTable}

fn empty_table() -> ScopeTable {
    ScopeTable { routes: Vec[ScopeRoute].new(), findings: StrVec.new() }
}

fn route(take scope: str, take method: str, take path: str, take permission: str, public: bool) -> ScopeRoute {
    ScopeRoute {
        scope: scope,
        method: method,
        path: path,
        permission: permission,
        public: public,
    }
}

fn has_finding(list: StrVec, marker: str) -> bool {
    var i: i64 = 0
    while i < list.len() {
        if str.contains(list.get(i), marker) { return true }
        i += 1
    }
    false
}

fn clone_table(t: ScopeTable) -> ScopeTable {
    ScopeTable { routes: t.routes.clone(), findings: t.findings.clone() }
}

fn healer_flags() -> StrVec {
    var f = StrVec.new()
    f.push("life_core")
    f.push("ai_growth")
    f
}

test "valid_scope accepts the three scopes and rejects lookalikes" {
    assert app_scope.valid_scope(app_scope.SCOPE_ADMIN)
    assert app_scope.valid_scope(app_scope.SCOPE_APP)
    assert app_scope.valid_scope(app_scope.SCOPE_PUBLIC)
    assert str.eq(app_scope.SCOPE_ADMIN, "admin-api")
    assert str.eq(app_scope.SCOPE_APP, "app-api")
    assert str.eq(app_scope.SCOPE_PUBLIC, "public")
    assert !app_scope.valid_scope("")
    assert !app_scope.valid_scope("admin")
    assert !app_scope.valid_scope("app")
    assert !app_scope.valid_scope("ADMIN-API")
    assert !app_scope.valid_scope("admin-api/")
    assert !app_scope.valid_scope("public-api")
}

test "full_path prefixes admin and app scopes and passes public through" {
    assert str.eq(app_scope.full_path(app_scope.SCOPE_ADMIN, "/life/contracts"), "/admin-api/life/contracts")
    assert str.eq(app_scope.full_path(app_scope.SCOPE_ADMIN, "life/contracts"), "/admin-api/life/contracts")
    assert str.eq(app_scope.full_path(app_scope.SCOPE_APP, "/healing/checkin"), "/app-api/healing/checkin")
    assert str.eq(app_scope.full_path(app_scope.SCOPE_APP, "healing/checkin"), "/app-api/healing/checkin")
    assert str.eq(app_scope.full_path(app_scope.SCOPE_PUBLIC, "/p/:slug"), "/p/:slug")
    assert str.eq(app_scope.full_path(app_scope.SCOPE_PUBLIC, "p/:slug"), "/p/:slug")
    assert str.eq(app_scope.full_path("unknown", "/life/contracts"), "")
    assert str.eq(app_scope.full_path("", "/"), "")
}

test "add_route builds a sound table with consistent findings" {
    var tbl = empty_table()
    tbl = app_scope.add_route(tbl, route(app_scope.SCOPE_ADMIN, "GET", "/life/contracts", "life:contract:read", false))
    tbl = app_scope.add_route(tbl, route(app_scope.SCOPE_APP, "POST", "/healing/checkin", "healing:checkin:write", false))
    tbl = app_scope.add_route(tbl, route(app_scope.SCOPE_PUBLIC, "GET", "/p/:slug", "", true))
    assert tbl.routes.len() == 3
    assert tbl.findings.len() == 0
    let findings = app_scope.validate_scopes(tbl)
    assert findings.len() == 0
    assert str.eq(app_scope.full_path(tbl.routes[0].scope, tbl.routes[0].path), "/admin-api/life/contracts")
    assert str.eq(app_scope.full_path(tbl.routes[2].scope, tbl.routes[2].path), "/p/:slug")
}

test "duplicate method and full_path are rejected, different scopes are distinct" {
    var tbl = empty_table()
    tbl = app_scope.add_route(tbl, route(app_scope.SCOPE_ADMIN, "GET", "/life/contracts", "life:contract:read", false))
    tbl = app_scope.add_route(tbl, route(app_scope.SCOPE_ADMIN, "POST", "/life/contracts", "life:contract:write", false))
    tbl = app_scope.add_route(tbl, route(app_scope.SCOPE_APP, "GET", "/life/contracts", "life:contract:read", false))
    let clean = app_scope.validate_scopes(tbl)
    assert clean.len() == 0
    assert tbl.findings.len() == 0

    tbl = app_scope.add_route(tbl, route(app_scope.SCOPE_ADMIN, "GET", "/life/contracts", "life:contract:read", false))
    assert tbl.routes.len() == 4
    assert has_finding(tbl.findings, "fatal|scope_duplicate_route|")
    let findings = app_scope.validate_scopes(tbl)
    assert findings.len() == 1
    assert has_finding(findings, "fatal|scope_duplicate_route|GET /admin-api/life/contracts")
    assert findings.len() == tbl.findings.len()
}

test "invalid scope, path and method fail closed" {
    var tbl = empty_table()
    tbl = app_scope.add_route(tbl, route("tenant-api", "GET", "/life/contracts", "life:contract:read", false))
    tbl = app_scope.add_route(tbl, route(app_scope.SCOPE_ADMIN, "GET", "/life//contracts", "life:contract:read", false))
    tbl = app_scope.add_route(tbl, route(app_scope.SCOPE_ADMIN, "GET", "/life/contracts/", "life:contract:read", false))
    tbl = app_scope.add_route(tbl, route(app_scope.SCOPE_APP, "GET", "/healing/:9bad", "healing:read", false))
    tbl = app_scope.add_route(tbl, route(app_scope.SCOPE_APP, "GET", "/healing/*rest/more", "healing:read", false))
    tbl = app_scope.add_route(tbl, route(app_scope.SCOPE_PUBLIC, "GET", "p/:slug", "", true))
    tbl = app_scope.add_route(tbl, route(app_scope.SCOPE_ADMIN, "FETCH", "/life/contracts", "life:contract:read", false))

    let findings = app_scope.validate_scopes(tbl)
    assert has_finding(findings, "fatal|scope_invalid_scope|")
    assert has_finding(findings, "fatal|scope_invalid_path|")
    assert has_finding(findings, "fatal|scope_invalid_method|")
    assert findings.len() == tbl.findings.len()
    var i: i64 = 0
    while i < findings.len() {
        assert str.starts_with(findings.get(i), "fatal|scope_")
        i += 1
    }
}

test "public and permission metadata conflicts are rejected" {
    var tbl = empty_table()
    tbl = app_scope.add_route(tbl, route(app_scope.SCOPE_APP, "POST", "/portal/:slug", "lead:write", true))
    tbl = app_scope.add_route(tbl, route(app_scope.SCOPE_PUBLIC, "GET", "/health", "", false))
    tbl = app_scope.add_route(tbl, route(app_scope.SCOPE_ADMIN, "GET", "/packs/status", "", false))
    let findings = app_scope.validate_scopes(tbl)
    assert findings.len() == 4
    assert has_finding(findings, "fatal|scope_public_with_permission|")
    assert has_finding(findings, "fatal|scope_public_not_public|")
    assert has_finding(findings, "fatal|scope_missing_permission|")

    var ok_tbl = empty_table()
    ok_tbl = app_scope.add_route(ok_tbl, route(app_scope.SCOPE_APP, "POST", "/portal/:slug", "", true))
    ok_tbl = app_scope.add_route(ok_tbl, route(app_scope.SCOPE_PUBLIC, "GET", "/health", "", true))
    ok_tbl = app_scope.add_route(ok_tbl, route(app_scope.SCOPE_ADMIN, "GET", "/packs/status", "pack:admin", false))
    assert app_scope.validate_scopes(ok_tbl).len() == 0
}

test "enabled_for_flags is fail-closed on missing module flags" {
    var none = StrVec.new()
    assert !app_scope.enabled_for_flags(app_scope.SCOPE_ADMIN, none.clone())
    assert !app_scope.enabled_for_flags(app_scope.SCOPE_APP, none.clone())
    assert app_scope.enabled_for_flags(app_scope.SCOPE_PUBLIC, none)
    assert !app_scope.enabled_for_flags("unknown", healer_flags())

    var admin = StrVec.new()
    admin.push("admin")
    assert app_scope.enabled_for_flags(app_scope.SCOPE_ADMIN, admin.clone())
    assert !app_scope.enabled_for_flags(app_scope.SCOPE_APP, admin)

    var app = StrVec.new()
    app.push("app")
    assert app_scope.enabled_for_flags(app_scope.SCOPE_APP, app.clone())
    assert !app_scope.enabled_for_flags(app_scope.SCOPE_ADMIN, app)

    var flags = healer_flags()
    assert app_scope.enabled_for_flags(app_scope.SCOPE_ADMIN, flags.clone())
    assert app_scope.enabled_for_flags(app_scope.SCOPE_APP, flags.clone())
    assert app_scope.enabled_for_flags(app_scope.SCOPE_PUBLIC, flags)
}

test "report_json is valid, detailed and deterministic" {
    var tbl = empty_table()
    tbl = app_scope.add_route(tbl, route(app_scope.SCOPE_ADMIN, "GET", "/life/contracts", "life:contract:read", false))
    tbl = app_scope.add_route(tbl, route(app_scope.SCOPE_APP, "POST", "/healing/checkin", "healing:checkin:write", true))
    let rep = app_scope.report_json(clone_table(tbl))
    assert json_valid(rep)
    assert str.eq(rep, app_scope.report_json(tbl))
    let doc = JsonDoc.parse(rep)
    assert !doc.get_bool("ok")
    assert doc.get_i64("routes") == 2
    assert doc.get_i64("findings") == 1
    assert doc.has_key("route_details")
    assert doc.has_key("finding_details")
    assert doc.path_len("route_details") == 2
    assert doc.path_len("finding_details") == 1
    assert str.eq(doc.get_path("route_details.0.full_path"), "/admin-api/life/contracts")
    assert str.contains(doc.get_path("finding_details.0"), "fatal|scope_public_with_permission|")

    var clean = empty_table()
    clean = app_scope.add_route(clean, route(app_scope.SCOPE_PUBLIC, "GET", "/p/:slug", "", true))
    clean = app_scope.add_route(clean, route(app_scope.SCOPE_ADMIN, "GET", "/life/notes", "life:\"read\"", false))
    let clean_rep = app_scope.report_json(clean)
    assert json_valid(clean_rep)
    let clean_doc = JsonDoc.parse(clean_rep)
    assert clean_doc.get_bool("ok")
    assert clean_doc.get_i64("routes") == 2
    assert clean_doc.get_i64("findings") == 0
}
