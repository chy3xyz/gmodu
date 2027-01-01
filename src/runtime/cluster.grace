//! Deterministic read-side cluster view and health/quorum tracking.
//!
//! zmodu's `ClusterView` picks a read replica from the current healthy member
//! set without randomness or clock dependence: `select_read` hashes
//! `key + member.id` with FNV-1a and picks the smallest digest (ties break by
//! smallest `load`, then lexicographically smallest `id`). Membership and
//! health changes are explicit so the same key against the same member set
//! always resolves to the same node id.

use std.str
use std.json.{JsonBuilder}

fn copy_str(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s))
    sb.push_str(s)
    sb.finish()
}

/// 32-bit FNV-1a over `a` followed by `b` (equivalent to hashing `a + b`).
fn fnv1a_pair(a: str, b: str) -> i64 {
    var h: i64 = 2166136261
    var i: i64 = 0
    while i < str.len(a) {
        h = ((h ^ str.byte_at(a, i)) * 16777619) & 4294967295
        i += 1
    }
    i = 0
    while i < str.len(b) {
        h = ((h ^ str.byte_at(b, i)) * 16777619) & 4294967295
        i += 1
    }
    h
}

pub struct Member {
    pub id: str,
    pub addr: str,
    pub healthy: bool,
    pub load: i64,
    pub version: i64,
}

impl Member {
    pub fn new(id: str, addr: str, load: i64) -> Member {
        Member {
            id: copy_str(id),
            addr: copy_str(addr),
            healthy: true,
            load: load,
            version: 1,
        }
    }
}

pub struct ClusterView {
    pub members: Vec[Member],
    pub local_id: str,
    pub epoch: i64,
    pub routing: str,
}

impl ClusterView {
    pub fn new(local_id: str) -> ClusterView {
        ClusterView {
            members: Vec[Member].new(),
            local_id: copy_str(local_id),
            epoch: 0,
            routing: "fnv1a_least",
        }
    }

    /// Appends a member to the view. Call `bump_epoch` after a view refresh.
    pub fn add(mut self, m: Member) {
        self.members.push(m)
    }

    /// Removes the member named `id`; returns `false` when unknown.
    pub fn remove(mut self, id: str) -> bool {
        let idx = self.find(id)
        if idx < 0 { return false }
        var i: i64 = idx
        while i + 1 < self.members.len() {
            self.members[i] = self.members[i + 1]
            i += 1
        }
        let _ = self.members.pop()
        true
    }

    /// Flips the health flag of `id`; returns `false` when unknown.
    pub fn mark_healthy(mut self, id: str, healthy: bool) -> bool {
        let idx = self.find(id)
        if idx < 0 { return false }
        self.members[idx].healthy = healthy
        self.members[idx].version += 1
        true
    }

    /// Updates the reported load of `id`; returns `false` when unknown.
    pub fn set_load(mut self, id: str, load: i64) -> bool {
        let idx = self.find(id)
        if idx < 0 { return false }
        self.members[idx].load = load
        self.members[idx].version += 1
        true
    }

    pub fn bump_epoch(mut self) {
        self.epoch += 1
    }

    /// Returns the index of `id`, or -1 when absent.
    pub fn find(self, id: str) -> i64 {
        var i: i64 = 0
        while i < self.members.len() {
            if str.eq(self.members[i].id, id) { return i }
            i += 1
        }
        -1
    }

    /// Deterministic read-side route: returns the selected member `id`
    /// (resolve its address with `find` + `members[idx].addr`), or `""` when
    /// no healthy member exists.
    pub fn select_read(self, key: str) -> str {
        var best_hash: i64 = 0
        var best_load: i64 = 0
        var best_id: str = ""
        var found: bool = false
        var i: i64 = 0
        while i < self.members.len() {
            let m = self.members[i]
            if m.healthy {
                let h = fnv1a_pair(key, m.id)
                let better = !found || h < best_hash ||
                    (h == best_hash && (m.load < best_load ||
                        (m.load == best_load && str.cmp(m.id, best_id) < 0)))
                if better {
                    best_hash = h
                    best_load = m.load
                    best_id = m.id
                    found = true
                }
            }
            i += 1
        }
        if !found { return "" }
        best_id
    }

    pub fn healthy_count(self) -> i64 {
        var n: i64 = 0
        var i: i64 = 0
        while i < self.members.len() {
            if self.members[i].healthy { n += 1 }
            i += 1
        }
        n
    }

    pub fn quorum(self) -> i64 {
        self.healthy_count() / 2 + 1
    }

    pub fn has_quorum(self) -> bool {
        self.healthy_count() >= self.quorum()
    }

    pub fn stats_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_str("local_id", self.local_id)
        jb.kv_i64("epoch", self.epoch)
        jb.kv_str("routing", self.routing)
        jb.kv_i64("members", self.members.len())
        jb.kv_i64("healthy", self.healthy_count())
        jb.kv_i64("quorum", self.quorum())
        jb.kv_bool("has_quorum", self.has_quorum())
        jb.end_obj()
        jb.finish()
    }
}
