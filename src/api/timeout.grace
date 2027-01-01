//! HTTP timeout budget and body limit gate for slow-connection DoS defense.
//!
//! `TimeoutBudget` carries the three-phase connection deadline budget
//! (`header`, `read`, `idle`) plus the request body ceiling. All checks are
//! pure integer comparisons with fail-closed rejection accounting, so they can
//! be evaluated at the server edge before a request reaches any route handler.
//! A budget <= 0 disables that phase's deadline check; `max_body_bytes < 0`
//! disables the body ceiling. `header_value()` exposes the configured contract
//! to response headers or an upstream gateway.

use std.str
use std.json.{JsonBuilder}

pub const PHASE_HEADER: str = "header"
pub const PHASE_READ: str = "read"
pub const PHASE_IDLE: str = "idle"

pub struct TimeoutBudget {
    pub header_ms: i64,
    pub read_ms: i64,
    pub idle_ms: i64,
    pub max_body_bytes: i64,
    pub rejected: i64,
}

fn budget_desc(header_ms: i64, read_ms: i64, idle_ms: i64, max_body_bytes: i64) -> str {
    "header=" + str.from_i64(header_ms) + ";read=" + str.from_i64(read_ms) +
        ";idle=" + str.from_i64(idle_ms) + ";body=" + str.from_i64(max_body_bytes)
}

impl TimeoutBudget {
    pub fn new(header_ms: i64, read_ms: i64, idle_ms: i64, max_body_bytes: i64) -> TimeoutBudget {
        TimeoutBudget {
            header_ms: header_ms,
            read_ms: read_ms,
            idle_ms: idle_ms,
            max_body_bytes: max_body_bytes,
            rejected: 0,
        }
    }

    /// Checks one connection phase. Unknown phases and budgets <= 0 are no-ops.
    /// A strict overrun increments `rejected` and fails closed.
    pub fn check_phase(mut self, phase: str, elapsed_ms: i64) -> bool {
        var budget: i64 = 0
        if str.eq(phase, PHASE_HEADER) {
            budget = self.header_ms
        } else if str.eq(phase, PHASE_READ) {
            budget = self.read_ms
        } else if str.eq(phase, PHASE_IDLE) {
            budget = self.idle_ms
        }
        if budget > 0 && elapsed_ms > budget {
            self.rejected += 1
            return false
        }
        true
    }

    /// Checks the accumulated request body size against `max_body_bytes`.
    /// A negative limit disables the check.
    pub fn check_body(mut self, size_bytes: i64) -> bool {
        if self.max_body_bytes >= 0 && size_bytes > self.max_body_bytes {
            self.rejected += 1
            return false
        }
        true
    }

    /// Deterministic budget description for response headers / gateway contract:
    /// `header=2000;read=5000;idle=10000;body=65536`.
    pub fn header_value(self) -> str {
        budget_desc(self.header_ms, self.read_ms, self.idle_ms, self.max_body_bytes)
    }

    pub fn stats_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_i64("header_ms", self.header_ms)
        jb.kv_i64("read_ms", self.read_ms)
        jb.kv_i64("idle_ms", self.idle_ms)
        jb.kv_i64("max_body_bytes", self.max_body_bytes)
        jb.kv_i64("rejected", self.rejected)
        jb.kv_str("header_value", budget_desc(self.header_ms, self.read_ms, self.idle_ms, self.max_body_bytes))
        jb.end_obj()
        jb.finish()
    }
}
