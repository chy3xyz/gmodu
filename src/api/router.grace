//! Router installation and the pre-serve validation gate.
//!
//! `HttpServer.route` accepts a non-capturing `fn(Request) -> Response`, so
//! gmodu installs one universal entry point backed by a process-local route
//! table. All unauthorized requests are rejected before the module handler is
//! entered, and the failure counter is observable via `stats_json`.

use std.str
use std.time
use std.http.{HttpServer, Request, Response}
use std.json.{JsonBuilder}
use core.problem
use api.route.{RouteSpec, match_route, validate_routes, openapi_json}
use api.middleware.{RateLimiter, authorize}
use api.rbac.{RbacCatalog}

static mut g_routes: Vec[RouteSpec] = 0
static mut g_findings: StrVec = 0
static mut g_catalog: RbacCatalog = 0
static mut g_limiter: RateLimiter = 0
static mut g_secret: str = ""
static mut g_audience: str = ""
static mut g_max_body: i64 = 1048576
static mut g_denied: i64 = 0

pub struct Router {
    pub routes: Vec[RouteSpec],
    pub catalog: RbacCatalog,
    pub limiter: RateLimiter,
    pub secret: str,
    pub audience: str,
    pub max_body_bytes: i64,
}

impl Router {
    pub fn new(
        take secret: str,
        take audience: str,
        take catalog: RbacCatalog,
        take limiter: RateLimiter,
        max_body_bytes: i64,
    ) -> Router {
        Router {
            routes: Vec[RouteSpec].new(),
            catalog: catalog,
            limiter: limiter,
            secret: secret,
            audience: audience,
            max_body_bytes: max_body_bytes,
        }
    }

    pub fn mount(mut self, take spec: RouteSpec) {
        self.routes.push(spec)
    }

    /// Validates the route catalog without installing a server (used by `gmodu check`).
    /// Returns fatal findings joined by newlines; empty string means pass.
    pub fn validate(self) -> str {
        let findings = validate_routes(self.routes)
        var out = StrVec.new()
        var i: i64 = 0
        while i < findings.len() {
            let f = findings.get(i)
            if str.starts_with(f, "fatal|") { out.push(f) }
            i += 1
        }
        out.join("\n")
    }

    /// Installs the validated route table onto `srv` and returns `false`
    /// without binding anything if the catalog has fatal findings.
    pub fn install(take self, mut srv: HttpServer) -> bool {
        let err = self.validate()
        if str.len(err) > 0 {
            eprintln("gmodu route preflight failed:\n" + err)
            return false
        }
        // Move fields out of `self` explicitly: a plain field read into a static
        // does not transfer ownership, so the compiler's drop of `self` would
        // free the very buffers now held by the globals (use-after-free).
        g_routes = take self.routes
        g_findings = validate_routes(g_routes)
        g_catalog = take self.catalog
        g_limiter = take self.limiter
        g_secret = take self.secret
        g_audience = take self.audience
        g_max_body = self.max_body_bytes
        g_denied = 0
        var i: i64 = 0
        while i < g_routes.len() {
            let r = g_routes[i]
            srv.route(r.method, r.path, router_entry)
            i += 1
        }
        true
    }
}

/// Updates the router's active JWT signing key (used by key rotation).
pub fn set_signing_secret(take secret: str) {
    g_secret = secret
}

/// Universal non-capturing handler registered for every route.
pub fn router_entry(req: Request) -> Response {
    let idx = match_route(req.method(), req.path(), g_routes)
    if idx < 0 {
        return Response.json(404, problem.problem_json(404, problem.ERR_NOT_FOUND, "route not found", req.method() + " " + req.path()))
    }
    let r = g_routes[idx]
    let (status, body) = authorize(
        g_secret, g_audience, g_catalog, g_limiter,
        req, r.meta, g_max_body, time.unix_sec(), time.unix_ms(),
    )
    if status > 0 {
        g_denied += 1
        return Response.json(status, body)
    }
    r.handler(req)
}

pub fn stats_json(service: str) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("service", service)
    jb.kv_i64("routes", g_routes.len())
    jb.kv_i64("denied", g_denied)
    jb.kv_i64("limiter_tokens", g_limiter.tokens)
    jb.end_obj()
    jb.finish()
}

pub fn routes_openapi(service: str) -> str {
    openapi_json(service, g_routes)
}
