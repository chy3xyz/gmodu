//! Compact CI gate aggregation and bounded failure logging.
//!
//! `gmodu ci --json` collects each gate outcome in a `CiReport`, serializes
//! the compact result with `to_json`, and prints at most a bounded number of
//! error lines through `limited_log` so stdout stays within CI log limits.

use std.str
use std.json.{JsonBuilder}

pub struct CiGate {
    pub name: str,
    pub ok: bool,
    pub detail: str,
}

pub struct CiReport {
    pub ok: bool,
    pub gates: Vec[CiGate],
    pub errors: StrVec,
}

pub fn new() -> CiReport {
    CiReport { ok: true, gates: Vec[CiGate].new(), errors: StrVec.new() }
}

impl CiReport {
    /// Records one gate outcome; failed gates append `"<name>: <detail>"`.
    pub fn add(mut self, take name: str, ok: bool, take detail: str) {
        self.gates.push(CiGate { name: name, ok: ok, detail: detail })
        if !ok {
            self.errors.push(name + ": " + detail)
        }
    }

    /// Computes the final `ok` flag from the collected errors.
    pub fn finalize(take self) -> CiReport {
        self.ok = self.errors.len() == 0
        self
    }
}

/// Serializes `{"ok":...,"gates":[...],"errors":[...]}`.
pub fn to_json(report: CiReport) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", report.ok)
    jb.key("gates")
    jb.begin_arr()
    var i: i64 = 0
    while i < report.gates.len() {
        let g = report.gates[i]
        jb.begin_obj()
        jb.kv_str("name", g.name)
        jb.kv_bool("ok", g.ok)
        jb.kv_str("detail", g.detail)
        jb.end_obj()
        i += 1
    }
    jb.end_arr()
    jb.key("errors")
    jb.begin_arr()
    i = 0
    while i < report.errors.len() {
        jb.push_str(report.errors.get(i))
        i += 1
    }
    jb.end_arr()
    jb.end_obj()
    jb.finish()
}

/// Renders at most `max_lines` error lines, appending
/// `... truncated (N more lines)` when output was cut. Pass 39 to keep stdout
/// at or below 40 total lines.
pub fn limited_log(report: CiReport, max_lines: i64) -> str {
    let total = report.errors.len()
    if total == 0 { return "ci: all gates passed" }
    let cap = if max_lines < 0 { 0 } else if max_lines > total { total } else { max_lines }
    var sb = StringBuilder.new()
    var i: i64 = 0
    while i < cap {
        if i > 0 { sb.push_str("\n") }
        sb.push_str(report.errors.get(i))
        i += 1
    }
    if total > cap {
        if cap > 0 { sb.push_str("\n") }
        sb.push_str("... truncated (")
        sb.push_i64(total - cap)
        sb.push_str(" more lines)")
    }
    sb.finish()
}

/// Maps a finalized report to a process exit code (0 or 1).
pub fn exit_code(report: CiReport) -> i64 {
    if report.ok { 0 } else { 1 }
}
