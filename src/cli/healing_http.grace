//! Fail-closed HTTP bridge: `std.http.Request` -> `api.scope_dispatcher` ->
//! `cli.healing_app` -> `std.http.Response`.
//!
//! Pure value pipeline in the `cli` layer: no mutable global slots, no socket I/O,
//! no ambient global router. Every rejection returns a JSON problem detail
//! carrying an explicit `code`, never the JWT secret, prompt or request body.

use std.str
use std.json.{JsonBuilder}
use std.http
use api.jwt
use api.app_scope
use api.scope_dispatcher
use cli.healing_app

pub const ERR_UNAUTHENTICATED: str = "unauthenticated"
pub const ERR_INVALID_TOKEN: str = "invalid_token"

const ERR_TENANT_HEADER: str = "app_tenant_mismatch"

/// Translates one HTTP request into an `AppStep` without performing any I/O.
pub fn handle_request(app: healing_app.HealingApp, req: http.Request,
    take table: app_scope.ScopeTable, take flags: StrVec,
    secret: str, expected_aud: str, now_sec: i64) -> healing_app.AppStep
{
    let method = req.method()
    let path = req.path()
    let m = scope_dispatcher.match_route(table, method, path)
    if !m.ok {
        return error_step(healing_app.clone_app(app),404, scope_dispatcher.ERR_NO_ROUTE,
            "no matching route", m.findings.clone())
    }

    let x_tenant = req.header("X-Tenant")
    var tenant = ""
    var actor_id = ""

    if m.public {
        // Public routes skip JWT verification, but an explicit X-Tenant must
        // never be allowed to address another tenant's data.
        if str.len(x_tenant) > 0 && !str.eq(x_tenant, app.tenant) {
            return error_step(healing_app.clone_app(app),403, ERR_TENANT_HEADER,
                "tenant header mismatch", StrVec.new())
        }
        tenant = app.tenant
    } else {
        let tok = jwt.bearer_token(req.header("Authorization"))
        if str.len(tok) == 0 {
            return error_step(healing_app.clone_app(app),401, ERR_UNAUTHENTICATED,
                "bearer token required", StrVec.new())
        }
        let vr = jwt.verify(tok, secret, expected_aud, now_sec)
        if !vr.ok {
            return error_step(healing_app.clone_app(app),401, ERR_INVALID_TOKEN,
                "token verification failed", StrVec.new())
        }
        let claims = vr.claims
        if str.len(x_tenant) > 0 && !str.eq(x_tenant, claims.tenant) {
            return error_step(healing_app.clone_app(app),403, ERR_TENANT_HEADER,
                "tenant header mismatch", StrVec.new())
        }
        // Fail closed when the signed tenant claim is empty or belongs to a
        // different app instance; the app never falls back to its own tenant.
        if str.len(claims.tenant) == 0 || !str.eq(claims.tenant, app.tenant) {
            return error_step(healing_app.clone_app(app),403, healing_app.ERR_TENANT,
                "claim tenant mismatch", StrVec.new())
        }
        let perms = split_permissions(claims.permissions)
        let am = scope_dispatcher.authorize(m, perms, flags)
        if !am.ok {
            return error_step(healing_app.clone_app(app),403, scope_dispatcher.ERR_FORBIDDEN,
                "permission or module flag denied", am.findings.clone())
        }
        tenant = claims.tenant
        actor_id = claims.sub
        let areq = healing_app.AppRequest {
            route: am,
            tenant: tenant,
            actor_id: actor_id,
            event_key: event_key(req.header("X-Event-Key"), method, path, now_sec),
            body_json: req.body(),
        }
        return healing_app.handle(healing_app.clone_app(app), areq)
    }

    let areq = healing_app.AppRequest {
        route: m,
        tenant: tenant,
        actor_id: actor_id,
        event_key: event_key(req.header("X-Event-Key"), method, path, now_sec),
        body_json: req.body(),
    }
    healing_app.handle(healing_app.clone_app(app), areq)
}

/// Maps an `AppStep` reply to a JSON HTTP response with the machine code header.
pub fn to_response(take step: healing_app.AppStep) -> http.Response {
    http.Response.json(step.reply.status, step.reply.body)
        .header("X-Gmodu-Code", step.reply.code)
}

fn error_step(take app: healing_app.HealingApp, status: i64, take code: str,
    take detail: str, take findings: StrVec) -> healing_app.AppStep
{
    let reply = healing_app.AppReply {
        status: status,
        body: problem_body(status, code, detail),
        code: code,
        findings: findings,
    }
    healing_app.AppStep { app: app, reply: reply }
}

fn problem_body(status: i64, code: str, detail: str) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", false)
    jb.kv_i64("status", status)
    jb.kv_str("code", code)
    jb.kv_str("detail", detail)
    jb.end_obj()
    jb.finish()
}

/// Splits `|`-separated JWT permissions, trimming blanks and empty entries.
fn split_permissions(raw: str) -> StrVec {
    var out = StrVec.new()
    let items = str.split(raw, "|")
    var i: i64 = 0
    while i < items.len() {
        let item = str.trim(items.get(i))
        if str.len(item) > 0 { out.push(item) }
        i += 1
    }
    out
}

/// Stable deterministic idempotency key when `X-Event-Key` is absent.
/// Method + path + `now_sec` keeps retries inside the same second idempotent
/// without requiring the caller to invent a header.
fn event_key(header_val: str, method: str, path: str, now_sec: i64) -> str {
    if str.len(header_val) > 0 { return str.trim(header_val) }
    "auto|" + method + "|" + path + "|" + str.from_i64(now_sec)
}
