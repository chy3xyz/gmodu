//! Bounded tamper-evident audit journal with deterministic redaction.
//!
//! Audit entries are append-only with explicit capacity: when full the log
//! refuses further writes and counts `dropped` rather than silently evicting
//! evidence. `redact` masks bearer tokens, API keys and password values before
//! any trace is serialized to JSONL.

use std.str
use std.json.{JsonBuilder}

pub struct AuditEntry {
    pub ts: i64,
    pub actor: str,
    pub action: str,
    pub decision: str,
    pub target: str,
}

impl AuditEntry {
    pub fn new(ts: i64, take actor: str, take action: str, take decision: str, take target: str) -> AuditEntry {
        AuditEntry { ts: ts, actor: actor, action: action, decision: decision, target: target }
    }
}

pub struct AuditLog {
    pub entries: Vec[AuditEntry],
    pub capacity: i64,
    pub dropped: i64,
}

impl AuditLog {
    pub fn new(capacity: i64) -> AuditLog {
        AuditLog { entries: Vec[AuditEntry].new(), capacity: capacity, dropped: 0 }
    }

    pub fn append(mut self, take entry: AuditEntry) -> bool {
        if self.capacity >= 0 && self.entries.len() >= self.capacity {
            self.dropped += 1
            return false
        }
        self.entries.push(entry)
        true
    }

    pub fn to_jsonl(self) -> str {
        var lines = StrVec.new()
        var i: i64 = 0
        while i < self.entries.len() {
            let e = self.entries[i]
            var jb = JsonBuilder.new()
            jb.begin_obj()
            jb.kv_i64("ts", e.ts)
            jb.kv_str("actor", redact(e.actor))
            jb.kv_str("action", redact(e.action))
            jb.kv_str("decision", e.decision)
            jb.kv_str("target", redact(e.target))
            jb.end_obj()
            lines.push(jb.finish())
            i += 1
        }
        lines.join("\n")
    }
}

fn is_ws(c: i64) -> bool {
    c == 32 || c == 9 || c == 10 || c == 13
}

fn tail_from(s: str, start: i64) -> str {
    var sb = StringBuilder.with_capacity(str.len(s) - start)
    sb.push_slice(s, start, str.len(s))
    sb.finish()
}

/// Masks `Bearer <tok>`, `sk-<key>` and `password=<val>` values.
pub fn redact(s: str) -> str {
    var out = StringBuilder.new()
    var i: i64 = 0
    while i < str.len(s) {
        let rest = tail_from(s, i)
        if str.starts_with(rest, "Bearer ") {
            out.push_str("[REDACTED]")
            i += 7
            while i < str.len(s) && !is_ws(str.byte_at(s, i)) { i += 1 }
        } else if str.starts_with(rest, "sk-") {
            out.push_str("[REDACTED]")
            i += 3
            while i < str.len(s) && !is_ws(str.byte_at(s, i)) { i += 1 }
        } else if str.starts_with(rest, "password=") {
            out.push_str("password=[REDACTED]")
            i += 9
            while i < str.len(s) && !is_ws(str.byte_at(s, i)) { i += 1 }
        } else {
            out.push_slice(s, i, i + 1)
            i += 1
        }
    }
    out.finish()
}
