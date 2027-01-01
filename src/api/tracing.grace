//! Bounded span trace log with OTLP/JSON export.
//!
//! Spans are created with `begin` and committed with `finish`; when the log is
//! at capacity `finish` refuses the span and increments `dropped`, mirroring
//! `ai.audit.AuditLog` so telemetry backpressure is explicit instead of silent.
//! `otlp_json` produces the OTLP `resourceSpans -> scopeSpans -> spans` envelope
//! with millisecond timestamps converted to Unix nanoseconds.

use std.str
use std.json.{JsonBuilder}

pub const STATUS_UNSET: str = "unset"
pub const STATUS_OK: str = "ok"
pub const STATUS_ERROR: str = "error"

pub struct Span {
    pub trace_id: str,
    pub span_id: str,
    pub name: str,
    pub start_ms: i64,
    pub end_ms: i64,
    pub status: str,
}

impl Span {
    pub fn new(take trace_id: str, take span_id: str, take name: str, start_ms: i64) -> Span {
        Span {
            trace_id: trace_id,
            span_id: span_id,
            name: name,
            start_ms: start_ms,
            end_ms: 0,
            status: STATUS_UNSET,
        }
    }
}

pub struct TraceLog {
    pub spans: Vec[Span],
    pub capacity: i64,
    pub dropped: i64,
}

impl TraceLog {
    pub fn new(capacity: i64) -> TraceLog {
        TraceLog { spans: Vec[Span].new(), capacity: capacity, dropped: 0 }
    }

    /// Allocates an unfinished span; call `finish` to record it in the log.
    pub fn begin(take trace_id: str, take span_id: str, take name: str, start_ms: i64) -> Span {
        Span.new(trace_id, span_id, name, start_ms)
    }

    /// Commits a finished span, or increments `dropped` when at capacity.
    pub fn finish(mut self, take span: Span, end_ms: i64, take status: str) -> bool {
        if self.capacity >= 0 && self.spans.len() >= self.capacity {
            self.dropped += 1
            return false
        }
        span.end_ms = end_ms
        span.status = status
        self.spans.push(span)
        true
    }

    /// Exports committed spans in OTLP `resourceSpans`/`scopeSpans` JSON shape.
    pub fn otlp_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.key("resourceSpans")
        jb.begin_arr()
        jb.begin_obj()
        jb.key("scopeSpans")
        jb.begin_arr()
        jb.begin_obj()
        jb.key("spans")
        jb.begin_arr()
        var i: i64 = 0
        while i < self.spans.len() {
            let s = self.spans[i]
            jb.begin_obj()
            jb.kv_str("traceId", s.trace_id)
            jb.kv_str("spanId", s.span_id)
            jb.kv_str("name", s.name)
            jb.kv_i64("startTimeUnixNano", s.start_ms * 1000000)
            jb.kv_i64("endTimeUnixNano", s.end_ms * 1000000)
            jb.kv_str("status", s.status)
            jb.end_obj()
            i += 1
        }
        jb.end_arr()
        jb.end_obj()
        jb.end_arr()
        jb.end_obj()
        jb.end_arr()
        jb.end_obj()
        jb.finish()
    }

    /// Returns bounded log statistics as JSON.
    pub fn stats_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_i64("spans", self.spans.len())
        jb.kv_i64("capacity", self.capacity)
        jb.kv_i64("dropped", self.dropped)
        jb.end_obj()
        jb.finish()
    }
}
