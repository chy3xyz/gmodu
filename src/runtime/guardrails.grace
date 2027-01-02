//! Startup guardrails for gmodu's process-local `static mut` state.
//!
//! Latest Grace (`upstream/master`) diagnoses `static_mut_data_race` /
//! `captured_mut_data_race` prototypes but does not yet statically prove full
//! race freedom for `static mut` containers (route tables, RBAC catalogs, rate
//! limiters, SQLite handles, event buses, etc.). `HttpServer.workers() > 1` exposes
//! unsynchronized shared mutations. `WorkerPolicy` turns the "single worker +
//! explicit allowlist of controlled static slots" rule into a checkable,
//! printable, testable startup policy with `severity|kind|subject|detail`
//! findings compatible with `core.module.ModuleGraph`.

use std.str
use std.json.{JsonBuilder}

/// Only one HTTP worker is safe while gmodu owns unsynchronized `static mut` state.
pub const MAX_SAFE_WORKERS: i64 = 1

pub struct WorkerPolicy {
    pub max_workers: i64,
    pub allowed_static_slots: StrVec,
    pub violations: StrVec,
}

pub struct StartupReport {
    pub ok: bool,
    pub workers: i64,
    pub static_slots: i64,
    pub violations: StrVec,
}

impl WorkerPolicy {
    pub fn new(max_workers: i64, take allowed_slots: StrVec) -> WorkerPolicy {
        WorkerPolicy {
            max_workers: max_workers,
            allowed_static_slots: allowed_slots,
            violations: StrVec.new(),
        }
    }

    /// Registers one additional controlled `static mut` slot name.
    pub fn allow_slot(mut self, take slot: str) {
        if !str_vec_contains(self.allowed_static_slots, slot) {
            self.allowed_static_slots.push(slot)
        }
    }

    /// Rejects `configured < 1` or `configured > max_workers` with a fatal finding.
    pub fn check_workers(mut self, configured: i64) -> bool {
        let finding = worker_violation(self.max_workers, configured)
        if str.len(finding) > 0 {
            self.violations.push(finding)
            return false
        }
        true
    }

    /// Rejects every used slot that is not in `allowed_static_slots`.
    pub fn check_static_slots(mut self, used: StrVec) -> bool {
        let bad = slot_violations(self.allowed_static_slots, used)
        var ok = true
        var i: i64 = 0
        while i < bad.len() {
            self.violations.push(bad.get(i))
            ok = false
            i += 1
        }
        ok
    }

    /// Combines both checks into a printable startup report without mutating `self`.
    pub fn gate(self, configured_workers: i64, used_slots: StrVec) -> StartupReport {
        var findings = StrVec.new()
        var i: i64 = 0
        while i < self.violations.len() {
            findings.push(self.violations.get(i))
            i += 1
        }
        let wf = worker_violation(self.max_workers, configured_workers)
        if str.len(wf) > 0 { findings.push(wf) }
        let sf = slot_violations(self.allowed_static_slots, used_slots)
        i = 0
        while i < sf.len() {
            findings.push(sf.get(i))
            i += 1
        }
        StartupReport {
            ok: findings.len() == 0,
            workers: configured_workers,
            static_slots: used_slots.len(),
            violations: findings,
        }
    }
}

impl StartupReport {
    /// Human-readable gate decision; fatal findings are newline separated.
    pub fn report(self) -> str {
        if self.violations.len() == 0 {
            return "gmodu startup guard: ok (workers=" + str.from_i64(self.workers) + ", static_slots=" + str.from_i64(self.static_slots) + ")"
        }
        "gmodu startup guard: blocked (workers=" + str.from_i64(self.workers) + ", static_slots=" + str.from_i64(self.static_slots) + ")\n" + self.violations.join("\n")
    }

    pub fn stats_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_bool("ok", self.ok)
        jb.kv_i64("workers", self.workers)
        jb.kv_i64("static_slots", self.static_slots)
        jb.kv_i64("violations", self.violations.len())
        jb.end_obj()
        jb.finish()
    }
}

/// Fast fail-closed check for `HttpServer.workers(configured)` before server creation.
pub fn enforce_single_worker(configured: i64) -> bool {
    if configured != MAX_SAFE_WORKERS {
        eprintln("gmodu startup guard: fatal|worker_count|" + str.from_i64(configured) + "|max_safe_workers=" + str.from_i64(MAX_SAFE_WORKERS) + " (latest Grace has race-freedom diagnostics but no full multi-worker proof for static mut)")
        return false
    }
    true
}

/// Deduplicated inventory of gmodu's known controlled `static mut` slots.
pub fn default_gmodu_slots() -> StrVec {
    var raw = StrVec.new()
    raw.push("g_routes")
    raw.push("g_findings")
    raw.push("g_catalog")
    raw.push("g_limiter")
    raw.push("g_secret")
    raw.push("g_max_body")
    raw.push("g_denied")
    raw.push("g_db")
    raw.push("g_bus")
    raw.push("g_worker")
    raw.push("g_catalog")
    raw.push("g_guard")
    raw.push("g_audit")
    raw.push("g_events")
    raw.push("g_registry")
    raw.push("g_traces")
    raw.push("g_sf")
    raw.push("g_policy")
    raw.push("g_sup")
    raw.push("g_hot")
    raw.push("g_pool")
    raw.push("g_cluster")
    raw.push("g_locks")
    raw.push("g_policy_ok")
    raw.push("g_policy_mode")
    raw.push("g_pg_pool")
    raw.push("g_ws_hub")
    raw.push("g_healing_app")
    dedup_slots(raw)
}

fn worker_violation(max_workers: i64, configured: i64) -> str {
    if configured < 1 || configured > max_workers {
        return "fatal|worker_count|" + str.from_i64(configured) + "|max_safe_workers=" + str.from_i64(max_workers)
    }
    ""
}

fn slot_violations(allowed: StrVec, used: StrVec) -> StrVec {
    var bad = StrVec.new()
    var i: i64 = 0
    while i < used.len() {
        let slot = used.get(i)
        if !str_vec_contains(allowed, slot) {
            bad.push("fatal|unbounded_global|" + slot + "|static mut slot outside allowlist")
        }
        i += 1
    }
    bad
}

fn dedup_slots(src: StrVec) -> StrVec {
    var out = StrVec.new()
    var i: i64 = 0
    while i < src.len() {
        let slot = src.get(i)
        if !str_vec_contains(out, slot) { out.push(slot) }
        i += 1
    }
    out
}

fn str_vec_contains(v: StrVec, needle: str) -> bool {
    var i: i64 = 0
    while i < v.len() {
        if str.eq(v.get(i), needle) { return true }
        i += 1
    }
    false
}
