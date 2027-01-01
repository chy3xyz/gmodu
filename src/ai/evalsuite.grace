//! Deterministic offline EvalSuite, JSONL TraceLog replay and policy diff.
//!
//! "No evidence, no permission." A shadow trace is a set of recorded
//! proposals; replaying it against `.enforce` or diffing `.shadow -> .enforce`
//! shows exactly which actions would change verdicts before any agent gets
//! execution authority. All evaluation is pure and reproducible given `now_sec`.

use std.str
use std.json.{JsonDoc, JsonBuilder}
use ai.guard

pub struct EvalCase {
    pub name: str,
    pub tool: str,
    pub risk: str,
    pub target: str,
    pub args: str,
    pub approved: bool,
    pub expect: str,
}

impl EvalCase {
    pub fn new(
        take name: str,
        take tool: str,
        take risk: str,
        take target: str,
        take args: str,
        approved: bool,
        take expect: str,
    ) -> EvalCase {
        EvalCase {
            name: name, tool: tool, risk: risk, target: target,
            args: args, approved: approved, expect: expect,
        }
    }
}

pub struct EvalReport {
    pub passed: i64,
    pub failed: i64,
    pub details: StrVec,
}

fn make_guard(mode: str, allow_tools: StrVec, case_id: str, approved: bool, now_sec: i64) -> guard.Guard {
    var g = guard.Guard.new(mode)
    var i: i64 = 0
    while i < allow_tools.len() {
        g.allow_tool(allow_tools.get(i))
        i += 1
    }
    if approved { g.grant(case_id, now_sec + 3600) }
    g
}

pub fn run(cases: Vec[EvalCase], mode: str, allow_tools: StrVec, now_sec: i64) -> EvalReport {
    var passed: i64 = 0
    var failed: i64 = 0
    var details = StrVec.new()
    var i: i64 = 0
    while i < cases.len() {
        let c = cases[i]
        var g = make_guard(mode, allow_tools, c.name, c.approved, now_sec)
        let d = g.evaluate_str(c.name, c.tool, c.risk, c.target, c.args, now_sec)
        if str.eq(d.verdict, c.expect) {
            passed += 1
        } else {
            failed += 1
            details.push(c.name + ": want " + c.expect + ", got " + d.verdict)
        }
        i += 1
    }
    EvalReport { passed: passed, failed: failed, details: details }
}

pub fn report_json(mode: str, report: EvalReport) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("mode", mode)
    jb.kv_i64("passed", report.passed)
    jb.kv_i64("failed", report.failed)
    jb.key("failures")
    jb.begin_arr()
    var i: i64 = 0
    while i < report.details.len() {
        jb.push_str(report.details.get(i))
        i += 1
    }
    jb.end_arr()
    jb.end_obj()
    jb.finish()
}

fn parse_trace(jsonl: str) -> Vec[EvalCase] {
    var cases = Vec[EvalCase].new()
    let lines = str.split(jsonl, "\n")
    var i: i64 = 0
    while i < lines.len() {
        let line = str.trim(lines.get(i))
        if str.len(line) > 0 {
            let doc = JsonDoc.parse(line)
            if doc.is_valid() {
                cases.push(EvalCase.new(
                    doc.get_str("name"),
                    doc.get_str("tool"),
                    doc.get_str("risk"),
                    doc.get_str("target"),
                    doc.get_str("args"),
                    doc.get_bool("approved"),
                    doc.get_str("expect"),
                ))
            }
        }
        i += 1
    }
    cases
}

/// Replays a JSONL trace against `mode` and returns a JSON EvalReport.
pub fn replay_trace(jsonl: str, mode: str, allow_tools: StrVec, now_sec: i64) -> str {
    report_json(mode, run(parse_trace(jsonl), mode, allow_tools, now_sec))
}

/// Compares two guard policies over the same JSONL trace.
pub fn policy_diff(jsonl: str, from_mode: str, to_mode: str, allow_tools: StrVec, now_sec: i64) -> str {
    let cases = parse_trace(jsonl)
    var changed: i64 = 0
    var escalated: i64 = 0
    var i: i64 = 0
    while i < cases.len() {
        let c = cases[i]
        var g1 = make_guard(from_mode, allow_tools, c.name, c.approved, now_sec)
        var g2 = make_guard(to_mode, allow_tools, c.name, c.approved, now_sec)
        let d1 = g1.evaluate_str(c.name, c.tool, c.risk, c.target, c.args, now_sec)
        let d2 = g2.evaluate_str(c.name, c.tool, c.risk, c.target, c.args, now_sec)
        if !str.eq(d1.verdict, d2.verdict) {
            changed += 1
            if str.eq(d1.verdict, guard.VERDICT_SHADOW) && str.eq(d2.verdict, guard.VERDICT_DENY) {
                escalated += 1
            }
        }
        i += 1
    }
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("from", from_mode)
    jb.kv_str("to", to_mode)
    jb.kv_i64("total", cases.len())
    jb.kv_i64("changed", changed)
    jb.kv_i64("escalated", escalated)
    jb.end_obj()
    jb.finish()
}
