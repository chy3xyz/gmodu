//! Offline tests for deterministic worker sharding and readiness gate (P3.1-2).

use std.str
use std.json.{validate as json_valid}
use core.error_codes
use runtime.guardrails.{default_gmodu_slots, enforce_single_worker}
use runtime.worker_sharding.{ERR_SHARD_POLICY, ERR_SHARD_OWNER, ERR_SHARD_GLOBAL,
    MIN_WORKERS, MAX_WORKERS, MAX_SHARDS_PER_WORKER, MAX_KEY_LEN,
    ShardPolicy, valid_policy, assign, check_ownership, assess_readiness, report_json}

fn empty_slots() -> StrVec {
    StrVec.new()
}

fn mk_policy(workers: i64, shards_per_worker: i64) -> ShardPolicy {
    ShardPolicy {
        workers: workers,
        shards_per_worker: shards_per_worker,
        unsharded_slots: empty_slots(),
    }
}

fn clone_slots(v: StrVec) -> StrVec {
    var out = StrVec.new()
    var i: i64 = 0
    while i < v.len() {
        out.push(v.get(i))
        i += 1
    }
    out
}

fn str_vec_has(v: StrVec, needle: str) -> bool {
    var i: i64 = 0
    while i < v.len() {
        if str.eq(v.get(i), needle) { return true }
        i += 1
    }
    false
}

test "policy bounds accept the documented extremes" {
    assert MIN_WORKERS == 1
    assert MAX_WORKERS == 16
    assert MAX_SHARDS_PER_WORKER == 64
    assert MAX_KEY_LEN == 128
    assert error_codes.valid_code(ERR_SHARD_POLICY)
    assert error_codes.valid_code(ERR_SHARD_OWNER)
    assert error_codes.valid_code(ERR_SHARD_GLOBAL)

    assert valid_policy(mk_policy(1, 1))
    assert valid_policy(mk_policy(16, 64))
    assert valid_policy(mk_policy(4, 8))

    var slots = StrVec.new()
    slots.push("g_routes_A-1")
    slots.push("g_db_2")
    let p = ShardPolicy { workers: 2, shards_per_worker: 4, unsharded_slots: slots }
    assert valid_policy(p)
}

test "policy bounds reject bad workers, shard counts, slot names and duplicates" {
    assert !valid_policy(mk_policy(0, 4))
    assert !valid_policy(mk_policy(-1, 4))
    assert !valid_policy(mk_policy(17, 4))
    assert !valid_policy(mk_policy(1, 0))
    assert !valid_policy(mk_policy(1, -2))
    assert !valid_policy(mk_policy(1, 65))

    var bad_names = StrVec.new()
    bad_names.push("")
    bad_names.push(str.repeat("a", 65))
    bad_names.push("has space")
    bad_names.push("has.dot")
    bad_names.push("has/slash")
    bad_names.push("ctrl\x01")
    bad_names.push("pipe|bad")
    var i: i64 = 0
    while i < bad_names.len() {
        let p = ShardPolicy { workers: 2, shards_per_worker: 2, unsharded_slots: clone_slots(bad_names) }
        assert !valid_policy(p)
        i += 1
    }

    var dup = StrVec.new()
    dup.push("g_routes")
    dup.push("g_routes")
    let dp = ShardPolicy { workers: 2, shards_per_worker: 2, unsharded_slots: dup }
    assert !valid_policy(dp)

    var too_many = StrVec.new()
    var j: i64 = 0
    while j < 257 {
        too_many.push("s" + str.from_i64(j))
        j += 1
    }
    let tp = ShardPolicy { workers: 2, shards_per_worker: 2, unsharded_slots: too_many }
    assert !valid_policy(tp)
}

test "assign is deterministic for the same key" {
    let p = mk_policy(4, 4)
    let a = assign(p, "tenant:order:42")
    let b = assign(p, "tenant:order:42")
    assert a.ok
    assert b.ok
    assert a.worker == b.worker
    assert a.shard == b.shard
    assert str.eq(a.key, "tenant:order:42")
    assert str.eq(a.code, "")
    assert a.shard == a.worker * 4 + (a.shard % 4)
}

test "assign distributes keys across many shards" {
    let p = mk_policy(4, 4)
    let total = 16
    var seen = StrVec.new()
    var i: i64 = 0
    while i < 240 {
        let a = assign(p, "key-" + str.from_i64(i))
        assert a.ok
        assert a.shard >= 0 && a.shard < total
        assert a.worker >= 0 && a.worker < 4
        assert a.worker == a.shard / 4
        if !str_vec_has(seen, str.from_i64(a.shard)) {
            seen.push(str.from_i64(a.shard))
        }
        i += 1
    }
    assert seen.len() >= 10
}

test "assign maintains worker and shard invariants across policy shapes" {
    var w: i64 = 1
    while w <= 16 {
        let spw = if w % 2 == 0 { 64 } else { 1 }
        let p = mk_policy(w, spw)
        let total = w * spw
        var i: i64 = 0
        while i < 32 {
            let a = assign(p, "tenant-" + str.from_i64(w) + "-" + str.from_i64(i))
            assert a.ok
            assert a.shard >= 0 && a.shard < total
            assert a.worker >= 0 && a.worker < w
            assert a.worker == a.shard / spw
            i += 1
        }
        w += 1
    }
}

test "assign fails closed on empty and overlong keys" {
    let p = mk_policy(4, 4)
    let empty = assign(p, "")
    assert !empty.ok
    assert empty.worker == -1
    assert empty.shard == -1
    assert str.eq(empty.key, "")
    assert str.eq(empty.code, ERR_SHARD_POLICY)

    let max_ok = assign(p, str.repeat("k", 128))
    assert max_ok.ok
    assert max_ok.worker >= 0
    assert str.len(max_ok.key) == 128

    let too_long = assign(p, str.repeat("k", 129))
    assert !too_long.ok
    assert too_long.worker == -1
    assert too_long.shard == -1
    assert str.eq(too_long.key, "")
    assert str.eq(too_long.code, ERR_SHARD_POLICY)
}

test "assign rejects control bytes in keys" {
    let p = mk_policy(2, 4)
    assert !assign(p, "abc\ndef").ok
    assert !assign(p, "abc\rdef").ok
    assert !assign(p, "abc\tdef").ok
    assert !assign(p, "abc\x01def").ok
    assert !assign(p, "abc\x1fdef").ok
    assert str.eq(assign(p, "abc\x01def").code, ERR_SHARD_POLICY)
    assert assign(p, "abc def").ok
}

test "assign fails closed on invalid policies" {
    let key = "valid-key"
    let zero_w = assign(mk_policy(0, 4), key)
    assert !zero_w.ok && zero_w.worker == -1 && zero_w.shard == -1
    assert str.eq(zero_w.code, ERR_SHARD_POLICY)
    assert str.eq(zero_w.key, "")

    assert !assign(mk_policy(17, 4), key).ok
    assert !assign(mk_policy(2, 0), key).ok
    assert !assign(mk_policy(2, 65), key).ok

    var dup = StrVec.new()
    dup.push("g_routes")
    dup.push("g_routes")
    let bad = ShardPolicy { workers: 2, shards_per_worker: 2, unsharded_slots: dup }
    assert !assign(bad, key).ok
}

test "check_ownership accepts the deterministic owner" {
    let p = mk_policy(4, 8)
    let a = assign(p, "tenant:alpha:item:7")
    assert a.ok
    let c = check_ownership(p, "tenant:alpha:item:7", a.worker, a.shard)
    assert c.ok
    assert c.worker == a.worker
    assert c.shard == a.shard
    assert str.eq(c.key, a.key)
    assert str.eq(c.code, "")
}

test "check_ownership rejects wrong worker and wrong shard" {
    let p = mk_policy(4, 8)
    let a = assign(p, "tenant:beta:item:9")
    let other_worker = if a.worker == 0 { 1 } else { 0 }
    let other_shard = a.shard + 1

    let cw = check_ownership(p, "tenant:beta:item:9", other_worker, a.shard)
    assert !cw.ok
    assert cw.worker == -1 && cw.shard == -1
    assert str.eq(cw.key, "")
    assert str.eq(cw.code, ERR_SHARD_OWNER)

    let cs = check_ownership(p, "tenant:beta:item:9", a.worker, other_shard)
    assert !cs.ok
    assert cs.worker == -1 && cs.shard == -1
    assert str.eq(cs.code, ERR_SHARD_OWNER)

    let cn = check_ownership(p, "tenant:beta:item:9", -1, -1)
    assert !cn.ok
    assert str.eq(cn.code, ERR_SHARD_OWNER)
}

test "check_ownership fails closed on invalid policy or key" {
    assert str.eq(check_ownership(mk_policy(0, 4), "k", -1, -1).code, ERR_SHARD_OWNER)
    assert str.eq(check_ownership(mk_policy(4, 4), "", -1, -1).code, ERR_SHARD_OWNER)
}

test "assess_readiness allows workers 1 as the current safe operating point" {
    assert enforce_single_worker(1)
    let used = default_gmodu_slots()
    assert used.len() == 27
    let p = mk_policy(1, 8)
    let rep = assess_readiness(p, used)
    assert rep.ready
    assert rep.workers == 1
    assert rep.shards == 8
    assert str.eq(rep.code, "")
    assert rep.findings.len() == 0
}

test "assess_readiness blocks multi-worker while static slots are used" {
    let used = default_gmodu_slots()
    let p = mk_policy(4, 8)
    let rep = assess_readiness(p, used)
    assert !rep.ready
    assert rep.workers == 4
    assert rep.shards == 32
    assert str.eq(rep.code, ERR_SHARD_GLOBAL)
    assert rep.findings.len() == 1
    assert str.eq(rep.findings.get(0), "fatal|shard_unsharded_global|27")
    assert !str.contains(rep.findings.get(0), "g_routes")
}

test "assess_readiness allows multi-worker only with zero globals" {
    let p = mk_policy(4, 8)
    let rep = assess_readiness(p, StrVec.new())
    assert rep.ready
    assert rep.workers == 4
    assert rep.shards == 32
    assert str.eq(rep.code, "")
    assert rep.findings.len() == 0
}

test "assess_readiness counts uncovered slots and blocks declared globals" {
    var declared = StrVec.new()
    declared.push("g_routes")
    let p = ShardPolicy { workers: 2, shards_per_worker: 4, unsharded_slots: declared }
    var used = StrVec.new()
    used.push("g_routes")
    used.push("g_db")
    used.push("g_bus")
    let rep = assess_readiness(p, used)
    assert !rep.ready
    assert str.eq(rep.code, ERR_SHARD_GLOBAL)
    assert str.eq(rep.findings.get(0), "fatal|shard_unsharded_global|2")

    let unused = assess_readiness(p, StrVec.new())
    assert !unused.ready
    assert str.eq(unused.code, ERR_SHARD_GLOBAL)
    assert str.eq(unused.findings.get(0), "fatal|shard_unsharded_global|0")
}

test "assess_readiness fails closed on an invalid policy" {
    let rep = assess_readiness(mk_policy(0, 0), StrVec.new())
    assert !rep.ready
    assert rep.shards == 0
    assert str.eq(rep.code, ERR_SHARD_POLICY)
    assert rep.findings.len() == 1
}

test "report_json is valid, redacted and count-only" {
    var declared = StrVec.new()
    declared.push("g_routes")
    let p = ShardPolicy { workers: 4, shards_per_worker: 8, unsharded_slots: declared }
    var used = StrVec.new()
    used.push("g_routes")
    used.push("g_secret_key")
    let rep = assess_readiness(p, used)
    let json = report_json(rep)
    assert json_valid(json)
    assert str.contains(json, "\"ready\":false")
    assert str.contains(json, "\"workers\":4")
    assert str.contains(json, "\"shards\":32")
    assert str.contains(json, "\"code\":\"shard_unsharded_global\"")
    assert str.contains(json, "\"findings\":1")
    assert !str.contains(json, "g_secret_key")
    assert !str.contains(json, "g_routes")
    assert !str.contains(json, "fatal|")

    let ready_rep = assess_readiness(mk_policy(1, 4), default_gmodu_slots())
    let ready_json = report_json(ready_rep)
    assert json_valid(ready_json)
    assert str.contains(ready_json, "\"ready\":true")
    assert str.contains(ready_json, "\"findings\":0")
}
