//! Deterministic OTLP trace sampling with an explicit cap and drop counter.
//!
//! `SamplingPolicy` is a pure local decision gate meant to run before spans are
//! created or exported over OTLP. In `trace_id_ratio` mode the `trace_id` is
//! mixed with FNV-1a and `hash % 1000` is compared against `ratio_permille`, so
//! the same trace id always yields the same decision without randomness or a
//! clock. `max_traces` bounds how many traces are admitted; kept-but-rejected
//! traces increment `dropped` instead of disappearing silently. `stats_json`
//! never emits trace ids.

use std.str
use std.json.{JsonBuilder}

pub const MODE_ALWAYS_ON: str = "always_on"
pub const MODE_ALWAYS_OFF: str = "always_off"
pub const MODE_TRACEID_RATIO: str = "trace_id_ratio"

pub struct SamplingPolicy {
    pub mode: str,
    pub ratio_permille: i64,
    pub max_traces: i64,
    pub sampled: i64,
    pub dropped: i64,
}

/// 32-bit FNV-1a over `trace_id`, reduced to the `0..1000` permille range.
/// Masking after each multiply keeps `--checked-arith` free of overflow.
fn fnv1a_permille(trace_id: str) -> i64 {
    var h: i64 = 2166136261
    var i: i64 = 0
    let n = str.len(trace_id)
    while i < n {
        h = ((h ^ str.byte_at(trace_id, i)) * 16777619) & 4294967295
        i += 1
    }
    h % 1000
}

impl SamplingPolicy {
    /// Creates a policy. `ratio_permille` is clamped to `0..1000`; any mode
    /// other than the three known modes degrades fail-closed to `always_off`.
    pub fn new(take mode: str, ratio_permille: i64, max_traces: i64) -> SamplingPolicy {
        let known = str.eq(mode, MODE_ALWAYS_ON)
            || str.eq(mode, MODE_ALWAYS_OFF)
            || str.eq(mode, MODE_TRACEID_RATIO)
        let m = if known { mode } else { MODE_ALWAYS_OFF }
        var ratio = ratio_permille
        if ratio < 0 { ratio = 0 }
        if ratio > 1000 { ratio = 1000 }
        SamplingPolicy {
            mode: m,
            ratio_permille: ratio,
            max_traces: max_traces,
            sampled: 0,
            dropped: 0,
        }
    }

    /// Decides whether `trace_id` is admitted, subject to `max_traces`.
    /// Capacity rejections increment `dropped`; admitted traces increment
    /// `sampled`. Decisions rejected by the mode/ratio rule touch neither counter.
    pub fn should_sample(mut self, trace_id: str) -> bool {
        var keep = false
        if str.eq(self.mode, MODE_ALWAYS_ON) {
            keep = true
        } else if str.eq(self.mode, MODE_ALWAYS_OFF) {
            keep = false
        } else {
            keep = fnv1a_permille(trace_id) < self.ratio_permille
        }
        if !keep { return false }
        if self.max_traces >= 0 && self.sampled >= self.max_traces {
            self.dropped += 1
            return false
        }
        self.sampled += 1
        true
    }

    /// Emits redacted policy statistics as JSON (no trace ids).
    pub fn stats_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_str("mode", self.mode)
        jb.kv_i64("ratio_permille", self.ratio_permille)
        jb.kv_i64("max_traces", self.max_traces)
        jb.kv_i64("sampled", self.sampled)
        jb.kv_i64("dropped", self.dropped)
        jb.end_obj()
        jb.finish()
    }
}
