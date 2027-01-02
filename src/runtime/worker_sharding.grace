//! Deterministic key sharding and honest multi-worker readiness gate (P3.1-2).
//!
//! Prepares multi-worker routing without weakening `runtime.guardrails`
//! `enforce_single_worker(1)`: gmodu still owns unsynchronized `static mut`
//! slots, so `assess_readiness` never claims multi-worker readiness while
//! global slots are in use.
//!
//! Hash: bounded polynomial rolling hash over UTF-8 key bytes with
//! `h = ((h * 131) + byte) % 1000000007`, starting from `h = 17`. For
//! `h < 1000000007` and `byte < 256`, `(h * 131) + byte <= 131000001172`,
//! well below `i64::MAX`, so every step is safe under `--checked-arith`.
//! The hash is deterministic, never wraps unchecked, and maps uniformly into
//! `total_shards = workers * shards_per_worker <= 1024`.
//!
//! Pure value layer: no `static mut`, no I/O, bounded loops; every failure
//! returns a registered `core.error_codes` code and a redacted envelope.

use std.str
use std.json.{JsonBuilder, validate as json_valid}
use core.error_codes

pub const ERR_SHARD_POLICY: str = "shard_invalid_policy"
pub const ERR_SHARD_OWNER: str = "shard_owner_conflict"
pub const ERR_SHARD_GLOBAL: str = "shard_unsharded_global"
pub const MIN_WORKERS: i64 = 1
pub const MAX_WORKERS: i64 = 16
pub const MAX_SHARDS_PER_WORKER: i64 = 64
pub const MAX_KEY_LEN: i64 = 128

const MAX_UNSHARDED_SLOTS: i64 = 256
const MAX_SLOT_LEN: i64 = 64
const HASH_BASE: i64 = 131
const HASH_MOD: i64 = 1000000007
const HASH_SEED: i64 = 17
const FATAL_PREFIX: str = "fatal|"

pub struct ShardPolicy {
    pub workers: i64,
    pub shards_per_worker: i64,
    pub unsharded_slots: StrVec,
}

pub struct ShardAssignment {
    pub ok: bool,
    pub worker: i64,
    pub shard: i64,
    pub key: str,
    pub code: str,
}

pub struct ReadinessReport {
    pub ready: bool,
    pub workers: i64,
    pub shards: i64,
    pub code: str,
    pub findings: StrVec,
}

fn copy_str(s: str) -> str {
    str.concat(s, "")
}

fn valid_ident(s: str) -> bool {
    let n = str.len(s)
    if n < 1 || n > MAX_SLOT_LEN { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        let alnum = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
        if !alnum && c != 95 && c != 45 { return false }
        i += 1
    }
    true
}

fn contains_str(v: StrVec, needle: str) -> bool {
    var i: i64 = 0
    while i < v.len() {
        if str.eq(v.get(i), needle) { return true }
        i += 1
    }
    false
}

/// Validates worker/shard bounds and the ASCII unsharded-slot allowlist.
// @allowlist_ident
// @bounded(limit=200)
// @fail_closed
pub fn valid_policy(p: ShardPolicy) -> bool {
    if p.workers < MIN_WORKERS || p.workers > MAX_WORKERS { return false }
    if p.shards_per_worker < 1 || p.shards_per_worker > MAX_SHARDS_PER_WORKER { return false }
    let slots = p.unsharded_slots.len()
    if slots > MAX_UNSHARDED_SLOTS { return false }
    var i: i64 = 0
    while i < slots {
        let slot = p.unsharded_slots.get(i)
        if !valid_ident(slot) { return false }
        var j: i64 = 0
        while j < i {
            if str.eq(p.unsharded_slots.get(j), slot) { return false }
            j += 1
        }
        i += 1
    }
    true
}

/// Rejects empty keys, keys over 128 bytes and ASCII control bytes (< 32).
// @bounded(limit=128)
fn valid_key(key: str) -> bool {
    let n = str.len(key)
    if n < 1 || n > MAX_KEY_LEN { return false }
    var i: i64 = 0
    while i < n {
        if str.byte_at(key, i) < 32 { return false }
        i += 1
    }
    true
}

/// Bounded polynomial rolling hash; never overflows under `--checked-arith`.
// @bounded(limit=128)
fn hash_key(key: str) -> i64 {
    var h: i64 = HASH_SEED
    var i: i64 = 0
    let n = str.len(key)
    if n > MAX_KEY_LEN { return h }
    while i < n {
        h = ((h * HASH_BASE) + str.byte_at(key, i)) % HASH_MOD
        i += 1
    }
    h
}

fn redacted_assignment(code: str) -> ShardAssignment {
    ShardAssignment {
        ok: false,
        worker: -1,
        shard: -1,
        key: "",
        code: copy_str(code),
    }
}

/// Deterministically routes a bounded key to `(worker, shard)`.
// @bounded(limit=128)
// @fail_closed
pub fn assign(p: ShardPolicy, key: str) -> ShardAssignment {
    if str.len(key) > MAX_KEY_LEN || !valid_policy(p) || !valid_key(key) {
        return redacted_assignment(ERR_SHARD_POLICY)
    }
    let total_shards = p.workers * p.shards_per_worker
    let shard = hash_key(key) % total_shards
    let worker = shard / p.shards_per_worker
    ShardAssignment {
        ok: true,
        worker: worker,
        shard: shard,
        key: copy_str(key),
        code: "",
    }
}

/// Verifies the claimed owner against deterministic routing; mismatches fail
/// closed with `ERR_SHARD_OWNER` without echoing the key.
// @bounded(limit=128)
// @fail_closed
// @redact
pub fn check_ownership(p: ShardPolicy, key: str, worker: i64, shard: i64) -> ShardAssignment {
    // redact: on any mismatch the key is dropped and only a registered code remains.
    if str.len(key) > MAX_KEY_LEN {
        return redacted_assignment(ERR_SHARD_OWNER)
    }
    let a = assign(p, key)
    if !a.ok || a.worker != worker || a.shard != shard {
        return redacted_assignment(ERR_SHARD_OWNER)
    }
    a
}

/// Honest readiness gate: `workers == 1` is the current safe operating point;
/// multi-worker is ready only with zero used static slots and zero declared
/// unsharded globals.
// @bounded(limit=200)
// @fail_closed
// @redact
pub fn assess_readiness(p: ShardPolicy, take used_static_slots: StrVec) -> ReadinessReport {
    // bounded by MAX_UNSHARDED_SLOTS declared globals;
    // redact: findings emit only fatal|code|count, never slot names.
    var shards: i64 = 0
    if valid_policy(p) { shards = p.workers * p.shards_per_worker }
    var findings = StrVec.new()
    if shards == 0 {
        findings.push(FATAL_PREFIX + ERR_SHARD_POLICY + "|0")
        return ReadinessReport {
            ready: false,
            workers: p.workers,
            shards: 0,
            code: ERR_SHARD_POLICY,
            findings: findings,
        }
    }
    if p.workers == 1 {
        return ReadinessReport {
            ready: true,
            workers: p.workers,
            shards: shards,
            code: "",
            findings: findings,
        }
    }
    if used_static_slots.len() == 0 && p.unsharded_slots.len() == 0 {
        return ReadinessReport {
            ready: true,
            workers: p.workers,
            shards: shards,
            code: "",
            findings: findings,
        }
    }
    var uncovered: i64 = 0
    var i: i64 = 0
    while i < used_static_slots.len() {
        if !contains_str(p.unsharded_slots, used_static_slots.get(i)) {
            uncovered += 1
        }
        i += 1
    }
    findings.push(FATAL_PREFIX + ERR_SHARD_GLOBAL + "|" + str.from_i64(uncovered))
    ReadinessReport {
        ready: false,
        workers: p.workers,
        shards: shards,
        code: ERR_SHARD_GLOBAL,
        findings: findings,
    }
}

/// Redacted JSON: ready/workers/shards/code/findings count only; no key or
/// slot names ever appear.
// @redact
// @fail_closed
pub fn report_json(take r: ReadinessReport) -> str {
    // fail closed: unregistered codes and invalid JSON collapse to safe values.
    let code = if error_codes.valid_code(r.code) { r.code } else { "" }
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ready", r.ready)
    jb.kv_i64("workers", r.workers)
    jb.kv_i64("shards", r.shards)
    jb.kv_str("code", code)
    jb.kv_i64("findings", r.findings.len())
    jb.end_obj()
    let out = jb.finish()
    if !json_valid(out) { return "{}" }
    out
}
