//! Sharded bounded cache with deterministic TTL jitter and fail-closed writes.
//!
//! No background eviction thread and no unbounded growth: a full shard rejects
//! inserts (`rejected` counter) instead of silently dropping entries under
//! memory pressure. TTL jitter is derived from the key hash so expiry storms
//! are reproducible in deterministic replays.

use std.str
use std.collections.{Dict}
use std.json.{JsonBuilder}

pub struct CacheShard {
    pub values: Dict,
    pub expiries: Vec[i64],
    pub capacity: i64,
}

pub struct ShardedCache {
    pub shards: Vec[CacheShard],
    pub hits: i64,
    pub misses: i64,
    pub rejected: i64,
}

impl ShardedCache {
    pub fn new(shard_count: i64, per_shard_cap: i64) -> ShardedCache {
        var shards = Vec[CacheShard].new()
        var i: i64 = 0
        while i < shard_count {
            shards.push(CacheShard {
                values: Dict.new(),
                expiries: Vec[i64].zeroed(0),
                capacity: per_shard_cap,
            })
            i += 1
        }
        ShardedCache { shards: shards, hits: 0, misses: 0, rejected: 0 }
    }

    fn hash(self, key: str) -> i64 {
        var h: i64 = 2166136261
        var i: i64 = 0
        while i < str.len(key) {
            h = (h ^ str.byte_at(key, i)).wrapping_mul(16777619)
            i += 1
        }
        // Clear sign bit instead of negating, so INT64_MIN never traps under --checked-arith.
        h & 0x7FFFFFFFFFFFFFFF
    }

    fn shard_of(self, key: str) -> i64 {
        let n = self.shards.len()
        if n <= 0 { return 0 }
        self.hash(key) % n
    }

    pub fn get(mut self, key: str, now_ms: i64) -> str {
        if self.shards.len() == 0 { self.misses += 1; return "" }
        let si = self.shard_of(key)
        let shard = self.shards[si]
        if !shard.values.contains(key) {
            self.misses += 1
            return ""
        }
        // Expiry is stored alongside the insertion order in a fixed-size slot
        // vector: each distinct key occupies one slot until shard capacity.
        let idx = self.slot_of(si, key)
        if idx >= 0 && shard.expiries[idx] > 0 && shard.expiries[idx] <= now_ms {
            self.misses += 1
            return ""
        }
        self.hits += 1
        shard.values.get(key)
    }

    fn slot_of(self, si: i64, key: str) -> i64 {
        let shard = self.shards[si]
        var i: i64 = 0
        while i < shard.values.len() {
            if str.eq(shard.values.keys().get(i), key) { return i }
            i += 1
        }
        -1
    }

    /// Inserts `key -> value` with `ttl_ms` and deterministic bounded jitter.
    /// Returns `false` when the shard is at capacity.
    pub fn put(mut self, key: str, value: str, ttl_ms: i64, now_ms: i64) -> bool {
        if self.shards.len() == 0 { self.rejected += 1; return false }
        let si = self.shard_of(key)
        let existing = self.slot_of(si, key)
        let full = self.shards[si].values.len() >= self.shards[si].capacity
        if existing < 0 && full {
            self.rejected += 1
            return false
        }
        let jitter = self.hash(key) % 101
        let span = if ttl_ms > jitter { ttl_ms - jitter } else { ttl_ms }
        let expiry = now_ms + span
        var &shard = mut self.shards[si]
        if existing >= 0 {
            shard.expiries[existing] = expiry
            shard.values.set(key, value)
            return true
        }
        shard.values.set(key, value)
        shard.expiries.push(expiry)
        true
    }

    pub fn remove(mut self, key: str) -> bool {
        if self.shards.len() == 0 { return false }
        let si = self.shard_of(key)
        var &shard = mut self.shards[si]
        shard.values.remove(key)
    }

    pub fn stats_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_i64("hits", self.hits)
        jb.kv_i64("misses", self.misses)
        jb.kv_i64("rejected", self.rejected)
        jb.kv_i64("shards", self.shards.len())
        jb.end_obj()
        jb.finish()
    }
}
