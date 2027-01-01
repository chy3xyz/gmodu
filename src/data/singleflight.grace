//! In-memory singleflight coalescing for concurrent identical cache fills.
//!
//! The first caller for a key becomes the owner and computes the value; other
//! callers arriving while that flight is in progress coalesce onto the same
//! placeholder (`owner = false`). All state is bounded and deterministic: a
//! full in-flight table fails closed with `capacity_exceeded` instead of
//! growing without bound. No locks or background threads are involved, so
//! replays are reproducible.

use std.collections.{Dict}
use std.json.{JsonBuilder}
use std.str

pub struct FlightResult {
    pub value: str,
    pub err: str,
    pub owner: bool,
}

pub struct Singleflight {
    pub inflight: Dict,
    pub values: Dict,
    pub capacity: i64,
    pub coalesced: i64,
    pub rejected: i64,
}

impl Singleflight {
    pub fn new(capacity: i64) -> Singleflight {
        Singleflight {
            inflight: Dict.new(),
            values: Dict.new(),
            capacity: capacity,
            coalesced: 0,
            rejected: 0,
        }
    }

    /// Registers `key` as an in-flight computation, or joins an existing one.
    /// `owner = true` means the caller must compute and call `finish`.
    pub fn begin(mut self, key: str) -> FlightResult {
        if self.inflight.contains(key) {
            self.coalesced += 1
            return FlightResult { value: self.inflight.get(key), err: "", owner: false }
        }
        if self.capacity <= 0 || self.inflight.len() >= self.capacity {
            self.rejected += 1
            return FlightResult { value: "", err: "capacity_exceeded", owner: true }
        }
        let placeholder = self.values.get(key)
        self.inflight.set(key, placeholder)
        FlightResult { value: "", err: "", owner: true }
    }

    /// Completes an owned flight. Only error-free results are cached.
    pub fn finish(mut self, key: str, value: str, err: str) {
        self.inflight.remove(key)
        if str.len(err) == 0 && self.capacity > 0 {
            if self.values.contains(key) || self.values.len() < self.capacity {
                self.values.set(key, value)
            }
        }
    }

    /// Returns the cached value for `key`, or `""` when absent.
    pub fn get(self, key: str) -> str {
        self.values.get(key)
    }

    pub fn stats_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_i64("capacity", self.capacity)
        jb.kv_i64("inflight", self.inflight.len())
        jb.kv_i64("values", self.values.len())
        jb.kv_i64("coalesced", self.coalesced)
        jb.kv_i64("rejected", self.rejected)
        jb.end_obj()
        jb.finish()
    }
}
