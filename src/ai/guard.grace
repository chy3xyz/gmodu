//! Fail-closed AI action guard (`.enforce` / `.shadow`).
//!
//! Ported from zmodu's `ai.Guard` + `ProposalPipeline`: every tool call starts
//! denied. A tool must be in the explicit allowlist; read-only tools may run,
//! while write/destructive tools require a non-expired approval recorded
//! against the proposal id. In `.shadow` mode an unapproved mutating action is
//! recorded as `ai_shadow_would_execute` rather than executed; in `.enforce`
//! mode it is denied. Unknown risk levels always fail closed.

use std.str
use std.collections.{Dict}
use std.json.{JsonBuilder}
use core.problem

fn copy_str(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s))
    sb.push_str(s)
    sb.finish()
}

pub const MODE_ENFORCE: str = "enforce"
pub const MODE_SHADOW: str = "shadow"
pub const RISK_READ: str = "read"
pub const RISK_WRITE: str = "write"
pub const RISK_DESTRUCTIVE: str = "destructive"

pub const VERDICT_ALLOW: str = "allow"
pub const VERDICT_DENY: str = "deny"
pub const VERDICT_SHADOW: str = "shadow"

pub struct Proposal {
    pub id: str,
    pub tool: str,
    pub risk: str,
    pub target: str,
    pub args: str,
}

impl Proposal {
    pub fn new(id: str, tool: str, risk: str, target: str, args: str) -> Proposal {
        Proposal {
            id: copy_str(id),
            tool: copy_str(tool),
            risk: copy_str(risk),
            target: copy_str(target),
            args: copy_str(args),
        }
    }
}

pub struct GuardDecision {
    pub allow: bool,
    pub shadow: bool,
    pub code: str,
    pub verdict: str,
    pub reason: str,
}

pub struct Guard {
    pub mode: str,
    pub allow_tools: StrVec,
    pub approvals: Dict,
    pub denied: i64,
    pub shadowed: i64,
    pub allowed: i64,
}

impl Guard {
    pub fn new(mode: str) -> Guard {
        Guard {
            mode: copy_str(mode),
            allow_tools: StrVec.new(),
            approvals: Dict.new(),
            denied: 0,
            shadowed: 0,
            allowed: 0,
        }
    }

    pub fn allow_tool(mut self, tool: str) {
        self.allow_tools.push(copy_str(tool))
    }

    /// Records approval for `proposal_id` until `expires_at` (unix seconds).
    pub fn grant(mut self, proposal_id: str, expires_at: i64) {
        self.approvals.set(copy_str(proposal_id), str.from_i64(expires_at))
    }

    pub fn revoke(mut self, proposal_id: str) {
        let _ = self.approvals.remove(proposal_id)
    }

    pub fn evaluate(mut self, p: Proposal, now_sec: i64) -> GuardDecision {
        self.evaluate_str(p.id, p.tool, p.risk, p.target, p.args, now_sec)
    }

    /// Borrowed-input form used by the offline EvalSuite / trace replay.
    pub fn evaluate_str(
        mut self,
        id: str,
        tool: str,
        risk: str,
        _target: str,
        _args: str,
        now_sec: i64,
    ) -> GuardDecision {
        let valid_mode = str.eq(self.mode, MODE_ENFORCE) || str.eq(self.mode, MODE_SHADOW)
        if !valid_mode {
            self.denied += 1
            return GuardDecision { allow: false, shadow: false, code: "invalid_guard_mode", verdict: VERDICT_DENY, reason: "guard mode must be enforce or shadow" }
        }

        var tool_ok = false
        var i: i64 = 0
        while i < self.allow_tools.len() {
            if str.eq(self.allow_tools.get(i), tool) { tool_ok = true }
            i += 1
        }
        if !tool_ok {
            self.denied += 1
            return GuardDecision { allow: false, shadow: false, code: problem.ERR_AI_DENIED, verdict: VERDICT_DENY, reason: "tool is not in the fail-closed allowlist" }
        }

        if str.eq(risk, RISK_READ) {
            self.allowed += 1
            return GuardDecision { allow: true, shadow: false, code: "", verdict: VERDICT_ALLOW, reason: "read-only tool" }
        }
        if !str.eq(risk, RISK_WRITE) && !str.eq(risk, RISK_DESTRUCTIVE) {
            self.denied += 1
            return GuardDecision { allow: false, shadow: false, code: problem.ERR_AI_DENIED, verdict: VERDICT_DENY, reason: "unknown risk level fails closed" }
        }

        let exp_s = self.approvals.get(id)
        var approved = false
        if str.len(exp_s) > 0 && str.parse_i64_or(exp_s, 0) > now_sec {
            approved = true
        }
        if approved {
            self.allowed += 1
            return GuardDecision { allow: true, shadow: false, code: "", verdict: VERDICT_ALLOW, reason: "approved by durable proposal grant" }
        }
        if str.eq(self.mode, MODE_SHADOW) {
            self.shadowed += 1
            return GuardDecision { allow: false, shadow: true, code: problem.ERR_AI_SHADOW, verdict: VERDICT_SHADOW, reason: "shadow_would_execute: mutating action blocked without approval" }
        }
        self.denied += 1
        GuardDecision { allow: false, shadow: false, code: problem.ERR_AI_DENIED, verdict: VERDICT_DENY, reason: "mutating action requires approval" }
    }

    pub fn stats_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_str("mode", self.mode)
        jb.kv_i64("allowed", self.allowed)
        jb.kv_i64("shadowed", self.shadowed)
        jb.kv_i64("denied", self.denied)
        jb.end_obj()
        jb.finish()
    }
}
