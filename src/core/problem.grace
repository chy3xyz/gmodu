//! RFC 7807-style problem details and the canonical gmodu error catalog.
//!
//! Every fail-closed decision (module graph, route conflicts, auth, RBAC,
//! tenant isolation, backpressure, AI guard) returns a `Problem` with a stable
//! machine code so clients and audits can branch without parsing prose.

use std.str
use std.json.{JsonBuilder}

pub const ERR_MODULE_GRAPH: str = "module_graph_invalid"
pub const ERR_ROUTE_CONFLICT: str = "route_conflict"
pub const ERR_ROUTE_INVALID: str = "route_invalid"
pub const ERR_UNAUTHENTICATED: str = "unauthenticated"
pub const ERR_TOKEN_INVALID: str = "token_invalid"
pub const ERR_TOKEN_EXPIRED: str = "token_expired"
pub const ERR_FORBIDDEN: str = "forbidden"
pub const ERR_TENANT_MISMATCH: str = "tenant_mismatch"
pub const ERR_PAYLOAD_TOO_LARGE: str = "payload_too_large"
pub const ERR_RATE_LIMITED: str = "rate_limited"
pub const ERR_NOT_FOUND: str = "not_found"
pub const ERR_INTERNAL: str = "internal_error"
pub const ERR_AI_DENIED: str = "ai_denied"
pub const ERR_AI_SHADOW: str = "ai_shadow_would_execute"
pub const ERR_WORKER_FULL: str = "worker_mailbox_full"
pub const ERR_AUDIT_FULL: str = "audit_log_full"
pub const ERR_MIGRATION: str = "migration_failed"
pub const ERR_OUTBOX: str = "outbox_failed"

pub struct Problem {
    pub status: i64,
    pub code: str,
    pub title: str,
    pub detail: str,
    pub module: str,
}

impl Problem {
    pub fn new(status: i64, take code: str, take title: str, take detail: str) -> Problem {
        Problem { status: status, code: code, title: title, detail: detail, module: "" }
    }

    pub fn in_module(take self, take mod_name: str) -> Problem {
        self.module = mod_name
        self
    }

    pub fn to_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_i64("status", self.status)
        jb.kv_str("type", "urn:gmodu:error:" + self.code)
        jb.kv_str("code", self.code)
        jb.kv_str("title", self.title)
        jb.kv_str("detail", self.detail)
        if str.len(self.module) > 0 { jb.kv_str("module", self.module) }
        jb.end_obj()
        jb.finish()
    }
}

pub fn problem_json(status: i64, take code: str, take title: str, take detail: str) -> str {
    Problem.new(status, take code, take title, take detail).to_json()
}
