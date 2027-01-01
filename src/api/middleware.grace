//! Fail-closed request middleware: body limits, backpressure, JWT, RBAC, tenant.
//!
//! All decisions happen before the route handler runs. A rejected request
//! receives an RFC 7807 `Problem` with a stable `code`; the handler is never
//! entered. Identity claims are verified in-process rather than forwarded as
//! client-modifiable headers, so the design stays sound under multiple workers.

use std.str
use std.http.{Request}
use core.problem
use api.route.{RouteMeta, AUTH_PUBLIC, AUTH_OPTIONAL}
use api.jwt
use api.rbac.{RbacCatalog}

pub struct RateLimiter {
    pub capacity: i64,
    pub tokens: i64,
    pub interval_ms: i64,
    pub last_ms: i64,
}

impl RateLimiter {
    pub fn new(capacity: i64, interval_ms: i64) -> RateLimiter {
        RateLimiter { capacity: capacity, tokens: capacity, interval_ms: interval_ms, last_ms: 0 }
    }

    /// Integer token bucket: refills one token every `interval_ms`.
    /// Returns `false` when the request must be shed with 429.
    pub fn allow(mut self, now_ms: i64) -> bool {
        if self.interval_ms > 0 {
            let elapsed = now_ms - self.last_ms
            if elapsed >= 0 {
                let add = elapsed / self.interval_ms
                if add > 0 {
                    self.tokens += add
                    if self.tokens > self.capacity { self.tokens = self.capacity }
                    self.last_ms += add * self.interval_ms
                }
            }
        }
        if self.tokens > 0 {
            self.tokens -= 1
            true
        } else {
            false
        }
    }
}

/// Runs the pre-handler gate. Returns `(0, "")` when the request may proceed,
/// otherwise `(http_status, serialized RFC 7807 Problem)`.
pub fn authorize(
    secret: str,
    audience: str,
    mut catalog: RbacCatalog,
    mut limiter: RateLimiter,
    req: Request,
    meta: RouteMeta,
    max_body_bytes: i64,
    now_sec: i64,
    now_ms: i64,
) -> (i64, str) {
    if max_body_bytes >= 0 && str.len(req.body()) > max_body_bytes {
        return (413, problem.problem_json(413, problem.ERR_PAYLOAD_TOO_LARGE, "payload too large", "request body exceeds configured limit"))
    }
    if !limiter.allow(now_ms) {
        return (429, problem.problem_json(429, problem.ERR_RATE_LIMITED, "rate limited", "token bucket exhausted"))
    }
    if str.eq(meta.auth, AUTH_PUBLIC) { return (0, "") }

    let token = jwt.bearer_token(req.header("Authorization"))
    if str.len(token) == 0 {
        if str.eq(meta.auth, AUTH_OPTIONAL) { return (0, "") }
        return (401, problem.problem_json(401, problem.ERR_UNAUTHENTICATED, "unauthenticated", "valid Bearer JWT required"))
    }
    let vr = jwt.verify(token, secret, audience, now_sec)
    if str.eq(meta.auth, AUTH_OPTIONAL) && !vr.ok {
        return (0, "")
    }
    if !vr.ok {
        let code = if str.eq(vr.err, jwt.ERR_EXPIRED) { problem.ERR_TOKEN_EXPIRED } else { problem.ERR_TOKEN_INVALID }
        return (401, problem.problem_json(401, code, "unauthenticated", "valid Bearer JWT required"))
    }

    let code = catalog.check(vr.claims, meta.permission, meta.roles, req.header("X-Gmodu-Tenant"))
    if str.len(code) > 0 {
        return (403, problem.problem_json(403, code, "forbidden", "identity lacks required authority"))
    }
    (0, "")
}
