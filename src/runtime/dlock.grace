//! Lease-based distributed table lock with monotonic fencing tokens.
//!
//! A lease grants a monotonically increasing `token` to exactly one holder
//! until `expires_at_ms`. Reentrant acquisition by the same holder keeps the
//! original token, conflicting holders are rejected, and an expired lease can
//! be taken over with a fresh token. Both `renew` and `release` require the
//! exact current token so a stale holder cannot extend or delete a newer
//! lease; `fence` lets downstream resources reject late writes from an older
//! token. Capacity is bounded: overflow increments `rejected` and fails closed.

use std.str
use std.json.{JsonBuilder}

fn copy_str(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s))
    sb.push_str(s)
    sb.finish()
}

pub struct LeaseLock {
    pub name: str,
    pub holder: str,
    pub token: i64,
    pub expires_at_ms: i64,
}

pub struct LockManager {
    pub locks: Vec[LeaseLock],
    pub capacity: i64,
    pub next_token: i64,
    pub rejected: i64,
}

impl LockManager {
    pub fn new(capacity: i64) -> LockManager {
        LockManager {
            locks: Vec[LeaseLock].new(),
            capacity: capacity,
            next_token: 1,
            rejected: 0,
        }
    }

    fn find(self, name: str) -> i64 {
        var i: i64 = 0
        while i < self.locks.len() {
            if str.eq(self.locks[i].name, name) { return i }
            i += 1
        }
        -1
    }

    fn active_count(self) -> i64 {
        var n: i64 = 0
        var i: i64 = 0
        while i < self.locks.len() {
            if self.locks[i].token > 0 { n += 1 }
            i += 1
        }
        n
    }

    fn activate(mut self, idx: i64, holder: str, ttl_ms: i64, now_ms: i64) -> i64 {
        let tok = self.next_token
        self.next_token += 1
        self.locks[idx].holder = copy_str(holder)
        self.locks[idx].token = tok
        self.locks[idx].expires_at_ms = now_ms + ttl_ms
        tok
    }

    /// Acquires or re-enters a lease; returns a fencing token > 0 on success,
    /// or 0 on conflict / capacity exhaustion.
    pub fn acquire(mut self, name: str, holder: str, ttl_ms: i64, now_ms: i64) -> i64 {
        let idx = self.find(name)
        if idx >= 0 {
            if self.locks[idx].token > 0 {
                if self.locks[idx].expires_at_ms > now_ms {
                    if str.eq(self.locks[idx].holder, holder) {
                        return self.locks[idx].token
                    }
                    return 0
                }
                // Expired lease: takeover with a fresh fencing token.
                return self.activate(idx, holder, ttl_ms, now_ms)
            }
            if self.capacity >= 0 && self.active_count() >= self.capacity {
                self.rejected += 1
                return 0
            }
            return self.activate(idx, holder, ttl_ms, now_ms)
        }
        if self.capacity >= 0 && self.active_count() >= self.capacity {
            self.rejected += 1
            return 0
        }
        self.locks.push(LeaseLock {
            name: copy_str(name),
            holder: "",
            token: 0,
            expires_at_ms: 0,
        })
        self.activate(self.locks.len() - 1, holder, ttl_ms, now_ms)
    }

    /// Extends an unexpired lease when `token` matches the current holder.
    pub fn renew(mut self, name: str, token: i64, ttl_ms: i64, now_ms: i64) -> bool {
        if token <= 0 { return false }
        let idx = self.find(name)
        if idx < 0 { return false }
        if self.locks[idx].token != token || self.locks[idx].expires_at_ms <= now_ms {
            return false
        }
        self.locks[idx].expires_at_ms = now_ms + ttl_ms
        true
    }

    /// Releases a lease only when `token` matches; frees the capacity slot.
    pub fn release(mut self, name: str, token: i64) -> bool {
        if token <= 0 { return false }
        let idx = self.find(name)
        if idx < 0 { return false }
        if self.locks[idx].token != token { return false }
        self.locks[idx].holder = ""
        self.locks[idx].token = 0
        self.locks[idx].expires_at_ms = 0
        true
    }

    /// Returns `true` when `token` is the current live lease for `name`.
    pub fn fence(self, name: str, token: i64) -> bool {
        if token <= 0 { return false }
        let idx = self.find(name)
        if idx < 0 { return false }
        self.locks[idx].token == token
    }

    pub fn stats_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_i64("capacity", self.capacity)
        jb.kv_i64("active", self.active_count())
        jb.kv_i64("next_token", self.next_token)
        jb.kv_i64("rejected", self.rejected)
        jb.end_obj()
        jb.finish()
    }
}
