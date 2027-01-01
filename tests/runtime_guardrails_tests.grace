//! Startup guardrails: single worker enforcement and controlled static slot allowlist.

use std.str
use runtime.guardrails.{MAX_SAFE_WORKERS, WorkerPolicy, enforce_single_worker, default_gmodu_slots}

fn str_vec_has(v: StrVec, needle: str) -> bool {
    var i: i64 = 0
    while i < v.len() {
        if str.eq(v.get(i), needle) { return true }
        i += 1
    }
    false
}

test "single worker with allowlisted slots passes the gate" {
    assert MAX_SAFE_WORKERS == 1
    assert enforce_single_worker(1)

    var allowed = StrVec.new()
    allowed.push("g_routes")
    allowed.push("g_db")
    var policy = WorkerPolicy.new(MAX_SAFE_WORKERS, take allowed)
    policy.allow_slot("g_bus")
    policy.allow_slot("g_bus")
    assert policy.allowed_static_slots.len() == 3
    assert policy.check_workers(1)
    assert policy.violations.len() == 0

    var used = StrVec.new()
    used.push("g_routes")
    used.push("g_db")
    used.push("g_bus")
    assert policy.check_static_slots(used)
    assert policy.violations.len() == 0

    let rep = policy.gate(1, used)
    assert rep.ok
    assert rep.workers == 1
    assert rep.static_slots == 3
    assert rep.violations.len() == 0
    assert str.contains(rep.report(), "gmodu startup guard: ok")
    assert str.contains(rep.report(), "static_slots=3")
    assert str.contains(rep.stats_json(), "\"ok\":true")
    assert str.contains(rep.stats_json(), "\"violations\":0")
}

test "workers 2 and 0 are rejected with fatal worker_count findings" {
    assert !enforce_single_worker(2)
    assert !enforce_single_worker(0)
    assert !enforce_single_worker(-1)

    var allowed = default_gmodu_slots()
    var policy = WorkerPolicy.new(MAX_SAFE_WORKERS, take allowed)
    assert !policy.check_workers(2)
    assert !policy.check_workers(0)
    assert policy.violations.len() == 2
    assert str.starts_with(policy.violations.get(0), "fatal|worker_count|2|max_safe_workers=1")
    assert str.starts_with(policy.violations.get(1), "fatal|worker_count|0|max_safe_workers=1")

    var used = StrVec.new()
    used.push("g_routes")
    let rep = policy.gate(4, used)
    assert !rep.ok
    assert rep.workers == 4
    assert rep.static_slots == 1
    assert str.contains(rep.report(), "gmodu startup guard: blocked")
    assert str.contains(rep.report(), "fatal|worker_count|4|max_safe_workers=1")
    assert str.contains(rep.stats_json(), "\"ok\":false")
    assert str.contains(rep.stats_json(), "\"violations\":3")
}

test "unregistered static mut slots are rejected with fatal unbounded_global findings" {
    var allowed = StrVec.new()
    allowed.push("g_routes")
    var policy = WorkerPolicy.new(MAX_SAFE_WORKERS, take allowed)
    assert policy.check_workers(1)

    var used = StrVec.new()
    used.push("g_routes")
    used.push("g_mystery_cache")
    used.push("g_other_global")
    assert !policy.check_static_slots(used)
    assert policy.violations.len() == 2
    assert str.starts_with(policy.violations.get(0), "fatal|unbounded_global|g_mystery_cache|")
    assert str.starts_with(policy.violations.get(1), "fatal|unbounded_global|g_other_global|")

    let rep = policy.gate(1, used)
    assert !rep.ok
    assert rep.static_slots == 3
    assert rep.violations.len() == 4
    assert str.contains(rep.report(), "fatal|unbounded_global|g_mystery_cache|")
    assert str.contains(rep.report(), "fatal|unbounded_global|g_other_global|")
    assert str.contains(rep.stats_json(), "\"violations\":4")
}

test "default_gmodu_slots is deduplicated and drives the gate report" {
    let slots = default_gmodu_slots()
    assert slots.len() == 24
    var seen = StrVec.new()
    var i: i64 = 0
    while i < slots.len() {
        let s = slots.get(i)
        var dup: i64 = 0
        var j: i64 = 0
        while j < seen.len() {
            if str.eq(seen.get(j), s) { dup += 1 }
            j += 1
        }
        assert dup == 0
        seen.push(s)
        i += 1
    }
    assert str_vec_has(slots, "g_routes")
    assert str_vec_has(slots, "g_catalog")
    assert str_vec_has(slots, "g_policy_ok")
    assert str_vec_has(slots, "g_policy_mode")
    assert !str_vec_has(slots, "g_mystery_cache")

    var policy = WorkerPolicy.new(MAX_SAFE_WORKERS, take slots)
    let used = default_gmodu_slots()
    let rep = policy.gate(1, used)
    assert rep.ok
    assert rep.workers == 1
    assert rep.static_slots == 24
    assert rep.violations.len() == 0
    assert str.contains(rep.report(), "static_slots=24")
    assert str.contains(rep.stats_json(), "\"workers\":1")
    assert str.contains(rep.stats_json(), "\"static_slots\":24")
    assert str.contains(rep.stats_json(), "\"violations\":0")
}

test "gate combines worker and slot failures into one printable report" {
    var allowed = StrVec.new()
    allowed.push("g_routes")
    var policy = WorkerPolicy.new(MAX_SAFE_WORKERS, take allowed)
    var used = StrVec.new()
    used.push("g_routes")
    used.push("g_unowned_handle")
    let rep = policy.gate(3, used)
    assert !rep.ok
    assert rep.workers == 3
    assert rep.static_slots == 2
    assert rep.violations.len() == 2
    assert str.contains(rep.report(), "fatal|worker_count|3|max_safe_workers=1")
    assert str.contains(rep.report(), "fatal|unbounded_global|g_unowned_handle|")
    assert str.contains(rep.stats_json(), "\"violations\":2")
}
