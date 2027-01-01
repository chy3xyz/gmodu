// Declarative route validation, JWT, RBAC, tenant isolation and backpressure.

use std.str
use std.http.{Request, Response}
use api.route
use api.jwt
use api.rbac.{RbacCatalog}
use api.middleware.{RateLimiter}

fn ok(_req: Request) -> Response {
    Response.text("ok")
}

test "route path validation and conflict detection" {
    assert str.len(route.validate_path("/orders/:id")) == 0
    assert str.len(route.validate_path("/files/*path")) == 0
    assert str.len(route.validate_path("/")) == 0
    assert str.len(route.validate_path("orders")) > 0
    assert str.len(route.validate_path("/a//b")) > 0
    assert str.len(route.validate_path("/a/:9bad")) > 0
    assert str.len(route.validate_path("/a/*x/more")) > 0
    assert str.len(route.validate_path("/a/")) > 0

    var routes = Vec[route.RouteSpec].new()
    routes.push(route.RouteSpec.new("GET", "/orders/:id", ok, route.RouteMeta.new().public()))
    routes.push(route.RouteSpec.new("GET", "/orders/:id", ok, route.RouteMeta.new().public()))
    let findings = route.validate_routes(routes)
    var has_conflict = false
    var i: i64 = 0
    while i < findings.len() {
        if str.contains(findings.get(i), "route_conflict") { has_conflict = true }
        i += 1
    }
    assert has_conflict
    assert route.match_route("GET", "/orders/42", routes) == 0
    assert route.match_route("POST", "/orders/42", routes) == -1

    let spec = route.openapi_json("shop", routes)
    assert str.contains(spec, "\"openapi\":\"3.0.3\"")
    assert str.contains(spec, "\"auth\":\"public\"")
}

test "JWT signs, verifies and rejects tampering, expiry and wrong audience" {
    let secret = "test-secret-key"
    let now: i64 = 1000
    let tok = jwt.sign(secret, "u-7", "t-9", "admin", "order:cancel", "web", 60, now)
    let vr = jwt.verify(tok, secret, "web", now + 10)
    assert vr.ok
    assert str.eq(vr.claims.sub, "u-7")
    assert str.eq(vr.claims.tenant, "t-9")
    assert str.eq(vr.claims.aud, "web")
    assert vr.claims.exp == 1060

    assert !jwt.verify(tok, "other-secret", "web", now + 10).ok
    assert str.eq(jwt.verify(tok, secret, "web", 1060).err, jwt.ERR_EXPIRED)
    assert str.eq(jwt.verify(tok, secret, "ops", now + 10).err, jwt.ERR_AUDIENCE)
    assert !jwt.verify("not.a.jwt", secret, "web", now + 10).ok
    assert str.eq(jwt.bearer_token("Bearer " + tok), tok)
    assert str.eq(jwt.bearer_token("Basic abc"), "")
}

test "RBAC grants, portals and tenant isolation" {
    var cat = RbacCatalog.new()
    cat.grant("admin", "order:cancel")
    cat.grant("member", "order:read")
    cat.portal("web", "admin|member")
    cat.portal("ops", "admin")

    let admin_tok = jwt.sign("s", "u1", "t1", "admin", "", "web", 60, 1000)
    let member_tok = jwt.sign("s", "u2", "t1", "member", "", "web", 60, 1000)
    let av = jwt.verify(admin_tok, "s", "web", 1005)
    let mv = jwt.verify(member_tok, "s", "web", 1005)

    assert str.len(cat.check(av.claims, "order:cancel", "admin", "t1")) == 0
    assert str.eq(cat.check(mv.claims, "order:cancel", "", "t1"), "forbidden")
    assert str.eq(cat.check(av.claims, "order:cancel", "admin", "t2"), "tenant_mismatch")
    assert str.eq(cat.check(av.claims, "order:cancel", "member", "t1"), "forbidden")

    let ops_tok = jwt.sign("s", "u3", "t1", "member", "", "ops", 60, 1000)
    let ov = jwt.verify(ops_tok, "s", "ops", 1005)
    assert str.eq(cat.check(ov.claims, "order:read", "", "t1"), "forbidden")
}

test "rate limiter sheds load without growing memory" {
    var rl = RateLimiter.new(2, 100)
    assert rl.allow(0)
    assert rl.allow(0)
    assert !rl.allow(0)
    assert !rl.allow(99)
    assert rl.allow(100)
    assert !rl.allow(100)
    assert rl.allow(200)
    assert !rl.allow(200)
}
