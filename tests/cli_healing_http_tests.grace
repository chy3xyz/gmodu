// Offline tests for the fail-closed HTTP bridge (P2.7-4).
// Requests are synthesized in memory using the `std.http.Request` runtime ABI
// (method/path/body/raw-headers views, zeroed KV slots) and responses are
// inspected through the `std.http.Response` runtime ABI, so no socket,
// listener or `static mut` is needed.

use __mem
use std.str
use std.json.{JsonDoc, validate as json_valid}
use std.http
use api.jwt
use api.app_scope
use api.app_scope.{ScopeRoute, ScopeTable}
use api.scope_dispatcher
use cli.healing_app
use cli.healing_http

const SECRET: str = "p27-bridge-test-secret"
const AUD: str = "web"
const TENANT: str = "acme"
const NOW: i64 = 1700000000

// GraceHttpReq raw layout (184 bytes) from std/rt_net_http.grace.
const REQ_METHOD_PTR: i64 = 0
const REQ_METHOD_LEN: i64 = 8
const REQ_PATH_PTR: i64 = 16
const REQ_PATH_LEN: i64 = 24
const REQ_BODY_PTR: i64 = 48
const REQ_BODY_LEN: i64 = 56
const REQ_RAW_HDRS_PTR: i64 = 88
const REQ_RAW_HDRS_LEN: i64 = 96
const REQ_STRUCT_SZ: i64 = 184

// GraceHttpResp raw layout (64 bytes) + 24B KV header + 32B KV entry.
const RESP_STATUS: i64 = 0
const RESP_CTYPE_PTR: i64 = 8
const RESP_CTYPE_LEN: i64 = 16
const RESP_BODY_PTR: i64 = 24
const RESP_BODY_LEN: i64 = 32
const RESP_HDRS: i64 = 40
const KV_ENTRY_SZ: i64 = 32

fn route(take scope: str, take method: str, take path: str,
    take permission: str, public: bool) -> ScopeRoute
{
    ScopeRoute {
        scope: scope,
        method: method,
        path: path,
        permission: permission,
        public: public,
    }
}

fn scope_table() -> ScopeTable {
    var t = ScopeTable { routes: Vec[ScopeRoute].new(), findings: StrVec.new() }
    t = app_scope.add_route(t, route("admin-api", "GET", "/life/contracts", "life:contract:read", false))
    t = app_scope.add_route(t, route("app-api", "POST", "/healing/check-ins", "healing:practice:write", false))
    t = app_scope.add_route(t, route("public", "GET", "/p/:slug", "", true))
    t = app_scope.add_route(t, route("public", "POST", "/p/:slug/assessment", "", true))
    t
}

fn flags() -> StrVec {
    var f = StrVec.new()
    f.push("life_core")
    f.push("app")
    f
}

fn raw_str(p: i64, n: i64) -> str {
    if p == 0 || n <= 0 { return "" }
    var b = Bytes.zeroed(n)
    var i: i64 = 0
    while i < n {
        b[i] = __mem.load_u8(p, i)
        i += 1
    }
    b.to_str()
}

/// Fills a caller-owned 184-byte stack slot with a borrow-backed Request view.
fn fill_req(p: i64, method: str, path: str, headers: str, body: str) -> http.Request {
    var off: i64 = 0
    while off < REQ_STRUCT_SZ {
        __mem.store_i64(p, off, 0)
        off += 8
    }
    __mem.store_i64(p, REQ_METHOD_PTR, __mem.ptr_of(method))
    __mem.store_i64(p, REQ_METHOD_LEN, str.len(method))
    __mem.store_i64(p, REQ_PATH_PTR, __mem.ptr_of(path))
    __mem.store_i64(p, REQ_PATH_LEN, str.len(path))
    __mem.store_i64(p, REQ_BODY_PTR, __mem.ptr_of(body))
    __mem.store_i64(p, REQ_BODY_LEN, str.len(body))
    __mem.store_i64(p, REQ_RAW_HDRS_PTR, __mem.ptr_of(headers))
    __mem.store_i64(p, REQ_RAW_HDRS_LEN, str.len(headers))
    p as http.Request
}

fn call(take app: healing_app.HealingApp, method: str, path: str, headers: str,
    body: str, take table: ScopeTable, take fl: StrVec, take secret: str) -> healing_app.AppStep
{
    let now = app.now_sec
    let buf = __mem.stack_alloc(REQ_STRUCT_SZ)
    let req = fill_req(buf, method, path, headers, body)
    healing_http.handle_request(app, req, table, fl, secret, AUD, now)
}

fn resp_status(r: http.Response) -> i64 { __mem.load_i64(r as i64, RESP_STATUS) }
fn resp_ctype(r: http.Response) -> str {
    raw_str(__mem.load_i64(r as i64, RESP_CTYPE_PTR), __mem.load_i64(r as i64, RESP_CTYPE_LEN))
}
fn resp_body(r: http.Response) -> str {
    raw_str(__mem.load_i64(r as i64, RESP_BODY_PTR), __mem.load_i64(r as i64, RESP_BODY_LEN))
}
fn resp_header(r: http.Response, name: str) -> str {
    let rp = r as i64
    let arr = __mem.load_i64(rp, RESP_HDRS)
    let n = __mem.load_i64(rp, RESP_HDRS + 8)
    var i: i64 = 0
    while i < n {
        let e = arr + i * KV_ENTRY_SZ
        let k = raw_str(__mem.load_i64(e, 0), __mem.load_i64(e, 8))
        if str.eq(k, name) { return raw_str(__mem.load_i64(e, 16), __mem.load_i64(e, 24)) }
        i += 1
    }
    ""
}

fn bearer(sub: str, tenant: str, perms: str) -> str {
    "Authorization: Bearer " + jwt.sign(SECRET, sub, tenant, "member", perms, AUD, 3600, NOW) + "\r\n"
}

fn app_reply(status: i64, take body: str, take code: str) -> healing_app.AppStep {
    healing_app.AppStep {
        app: healing_app.new_app(TENANT, NOW),
        reply: healing_app.AppReply {
            status: status,
            body: body,
            code: code,
            findings: StrVec.new(),
        },
    }
}

test "to_response maps AppReply to JSON with X-Gmodu-Code header" {
    let step = app_reply(403, "{\"ok\":false,\"code\":\"scope_forbidden\"}", "scope_forbidden")
    let resp = healing_http.to_response(step)
    assert resp_status(resp) == 403
    assert str.contains(resp_ctype(resp), "application/json")
    assert str.eq(resp_header(resp, "X-Gmodu-Code"), "scope_forbidden")
    let body = resp_body(resp)
    assert json_valid(body)
    assert str.eq(JsonDoc.parse(body).get_str("code"), "scope_forbidden")

    let ok = app_reply(200, "{\"ok\":true}", "")
    let ok_resp = healing_http.to_response(ok)
    assert resp_status(ok_resp) == 200
    assert str.eq(resp_header(ok_resp, "X-Gmodu-Code"), "")
}

test "unmatched route returns 404 scope_no_route JSON and preserves app" {
    let step = call(healing_app.new_app(TENANT, NOW), "GET", "/admin-api/life/missing",
        "Host: localhost\r\n", "", scope_table(), flags(), SECRET)
    assert step.reply.status == 404
    assert str.eq(step.reply.code, scope_dispatcher.ERR_NO_ROUTE)
    assert step.app.processed == 0
    assert step.reply.findings.len() > 0
    let body = step.reply.body
    assert json_valid(body)
    let doc = JsonDoc.parse(body)
    assert doc.get_i64("status") == 404
    assert str.eq(doc.get_str("code"), "scope_no_route")
    assert !str.contains(body, SECRET)

    let resp = healing_http.to_response(step)
    assert resp_status(resp) == 404
    assert str.eq(resp_header(resp, "X-Gmodu-Code"), "scope_no_route")
    assert json_valid(resp_body(resp))
}

test "public route is JWT-free and uses app tenant" {
    let step = call(healing_app.new_app(TENANT, NOW), "GET", "/p/calm",
        "Host: localhost\r\n", "", scope_table(), flags(), SECRET)
    assert step.reply.status == 200

    let step2 = call(healing_app.new_app(TENANT, NOW), "GET", "/p/calm",
        "Host: localhost\r\nX-Tenant: acme\r\n", "", scope_table(), flags(), SECRET)
    assert step2.reply.status == 200
    assert step2.app.processed == 0
    assert str.eq(resp_header(healing_http.to_response(step2), "X-Gmodu-Code"), "")
}

test "public route rejects mismatched X-Tenant with 403" {
    let step = call(healing_app.new_app(TENANT, NOW), "GET", "/p/calm",
        "Host: localhost\r\nX-Tenant: other\r\n", "", scope_table(), flags(), SECRET)
    assert step.reply.status == 403
    assert step.app.processed == 0
    assert json_valid(step.reply.body)
    assert str.eq(JsonDoc.parse(step.reply.body).get_str("code"), "app_tenant_mismatch")
    assert !str.contains(step.reply.body, "other")
    assert str.contains(resp_body(healing_http.to_response(step)), "app_tenant_mismatch")
}

test "non-public route without bearer token returns 401 unauthenticated" {
    let step = call(healing_app.new_app(TENANT, NOW), "GET", "/admin-api/life/contracts",
        "Host: localhost\r\n", "", scope_table(), flags(), SECRET)
    assert step.reply.status == 401
    assert str.eq(step.reply.code, healing_http.ERR_UNAUTHENTICATED)
    assert step.app.processed == 0
    assert json_valid(step.reply.body)
    assert str.eq(JsonDoc.parse(step.reply.body).get_str("code"), "unauthenticated")
    assert str.eq(resp_header(healing_http.to_response(step), "X-Gmodu-Code"), "unauthenticated")

    let step2 = call(healing_app.new_app(TENANT, NOW), "GET", "/admin-api/life/contracts",
        "Authorization: Basic abc\r\n", "", scope_table(), flags(), SECRET)
    assert step2.reply.status == 401
    assert str.eq(step2.reply.code, healing_http.ERR_UNAUTHENTICATED)
}

test "bad signature, expired token and audience mismatch return 401 invalid_token" {
    let bad_sig = "Authorization: Bearer " + jwt.sign("wrong-secret", "u1", TENANT,
        "member", "life:contract:read", AUD, 3600, NOW) + "\r\n"
    let step = call(healing_app.new_app(TENANT, NOW), "GET", "/admin-api/life/contracts",
        bad_sig, "", scope_table(), flags(), SECRET)
    assert step.reply.status == 401
    assert str.eq(step.reply.code, healing_http.ERR_INVALID_TOKEN)
    assert step.app.processed == 0
    assert !str.contains(step.reply.body, SECRET)
    assert !str.contains(step.reply.body, "wrong-secret")

    let step2 = call(healing_app.new_app(TENANT, NOW + 3600), "GET", "/admin-api/life/contracts",
        bearer("u1", TENANT, "life:contract:read"), "", scope_table(), flags(), SECRET)
    assert step2.reply.status == 401
    assert str.eq(step2.reply.code, healing_http.ERR_INVALID_TOKEN)

    let wrong_aud = "Authorization: Bearer " + jwt.sign(SECRET, "u1", TENANT,
        "member", "life:contract:read", "other-aud", 3600, NOW) + "\r\n"
    let step3 = call(healing_app.new_app(TENANT, NOW), "GET", "/admin-api/life/contracts",
        wrong_aud, "", scope_table(), flags(), SECRET)
    assert step3.reply.status == 401
    assert str.eq(step3.reply.code, healing_http.ERR_INVALID_TOKEN)
}

test "tenant header and claim mismatch return 403" {
    let hdr = bearer("u1", TENANT, "life:contract:read") + "X-Tenant: other\r\n"
    let step = call(healing_app.new_app(TENANT, NOW), "GET", "/admin-api/life/contracts",
        hdr, "", scope_table(), flags(), SECRET)
    assert step.reply.status == 403
    assert step.app.processed == 0
    assert json_valid(step.reply.body)
    assert str.eq(JsonDoc.parse(step.reply.body).get_str("code"), "app_tenant_mismatch")

    let step2 = call(healing_app.new_app(TENANT, NOW), "GET", "/admin-api/life/contracts",
        bearer("u1", "other", "life:contract:read"), "", scope_table(), flags(), SECRET)
    assert step2.reply.status == 403
    assert step2.app.processed == 0
    assert str.eq(step2.reply.code, healing_app.ERR_TENANT)
}

test "missing permission or disabled module flags return 403 scope_forbidden" {
    let step = call(healing_app.new_app(TENANT, NOW), "GET", "/admin-api/life/contracts",
        bearer("u1", TENANT, "healing:practice:read"), "", scope_table(), flags(), SECRET)
    assert step.reply.status == 403
    assert str.eq(step.reply.code, scope_dispatcher.ERR_FORBIDDEN)
    assert step.app.processed == 0
    assert json_valid(step.reply.body)
    assert str.eq(JsonDoc.parse(step.reply.body).get_str("code"), "scope_forbidden")
    assert str.eq(resp_header(healing_http.to_response(step), "X-Gmodu-Code"), "scope_forbidden")

    let step2 = call(healing_app.new_app(TENANT, NOW), "GET", "/admin-api/life/contracts",
        bearer("u1", TENANT, "life:contract:read|healing:practice:write"),
        "", scope_table(), StrVec.new(), SECRET)
    assert step2.reply.status == 403
    assert str.eq(step2.reply.code, scope_dispatcher.ERR_FORBIDDEN)
    assert step2.app.processed == 0
}

test "authorized write dispatches to healing_app with idempotent event keys" {
    let hdr = bearer("u1", TENANT, "life:contract:read|healing:practice:write") +
        "X-Tenant: acme\r\nX-Event-Key: evt-bridge-1\r\n"
    let step = call(healing_app.new_app(TENANT, NOW), "POST", "/app-api/healing/check-ins",
        hdr, "{\"units\":1}", scope_table(), flags(), SECRET)
    assert step.reply.status == 201
    assert step.app.processed == 1
    assert json_valid(step.reply.body)
    assert !str.contains(step.reply.body, SECRET)
    assert !str.contains(step.reply.body, "evt-bridge-1")

    let step2 = call(step.app, "POST", "/app-api/healing/check-ins",
        hdr, "{\"units\":1}", scope_table(), flags(), SECRET)
    assert step2.reply.status == 200
    assert step2.app.processed == 1
    assert json_valid(step2.reply.body)
    assert str.contains(step2.reply.body, "\"duplicate\":true")

    // Without X-Event-Key the bridge generates a stable "auto|METHOD|PATH|now" key.
    let step3 = call(step2.app, "POST", "/app-api/healing/check-ins",
        bearer("u1", TENANT, "healing:practice:write"), "{\"units\":1}",
        scope_table(), flags(), SECRET)
    assert step3.reply.status == 201
    assert step3.app.processed == 2
    let resp = healing_http.to_response(step3)
    assert resp_status(resp) == 201
    assert json_valid(resp_body(resp))
    assert str.eq(resp_header(resp, "X-Gmodu-Code"), "")
}
