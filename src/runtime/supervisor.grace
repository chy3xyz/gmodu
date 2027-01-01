//! Worker supervision tree with restart policies and a bounded restart budget.
//!
//! zmodu's supervisor restarts workers according to `one_for_one`, `one_for_all`
//! or `rest_for_one`. Each child records its own restart count while the
//! supervisor enforces a global budget: once a failure would exceed that budget
//! the tree stops fail-closed (`stopped = true`) and refuses further restarts.

use std.str
use std.json.{JsonBuilder}

pub const POLICY_ONE_FOR_ONE: str = "one_for_one"
pub const POLICY_ONE_FOR_ALL: str = "one_for_all"
pub const POLICY_REST_FOR_ONE: str = "rest_for_one"

pub struct WorkerSpec {
    pub name: str,
    pub restarts: i64,
}

pub struct Supervisor {
    pub children: Vec[WorkerSpec],
    pub policy: str,
    pub max_restarts: i64,
    pub total_restarts: i64,
    pub stopped: bool,
}

impl Supervisor {
    pub fn new(take policy: str, max_restarts: i64) -> Supervisor {
        Supervisor {
            children: Vec[WorkerSpec].new(),
            policy: policy,
            max_restarts: max_restarts,
            total_restarts: 0,
            stopped: false,
        }
    }

    /// Registers a child in supervision order.
    pub fn add(mut self, name: str) {
        self.children.push(WorkerSpec { name: name, restarts: 0 })
    }

    /// Returns the registration index of `name`, or -1 when unknown.
    pub fn find(self, name: str) -> i64 {
        var i: i64 = 0
        while i < self.children.len() {
            if str.eq(self.children[i].name, name) { return i }
            i += 1
        }
        -1
    }

    /// Handles a child failure according to `policy`.
    /// Returns `false` and sets `stopped` when the restart budget would be exceeded.
    pub fn on_failure(mut self, name: str) -> bool {
        if self.stopped { return false }
        let idx = self.find(name)
        if idx < 0 { return false }
        var start: i64 = idx
        var end: i64 = idx + 1
        if str.eq(self.policy, POLICY_ONE_FOR_ALL) {
            start = 0
            end = self.children.len()
        } else if str.eq(self.policy, POLICY_REST_FOR_ONE) {
            end = self.children.len()
        } else if !str.eq(self.policy, POLICY_ONE_FOR_ONE) {
            self.stopped = true
            return false
        }
        let need = end - start
        if self.total_restarts + need > self.max_restarts {
            self.stopped = true
            return false
        }
        var i: i64 = start
        while i < end {
            self.children[i].restarts += 1
            self.total_restarts += 1
            i += 1
        }
        true
    }

    pub fn stats_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_str("policy", self.policy)
        jb.kv_i64("children", self.children.len())
        jb.kv_i64("max_restarts", self.max_restarts)
        jb.kv_i64("total_restarts", self.total_restarts)
        jb.kv_bool("stopped", self.stopped)
        jb.end_obj()
        jb.finish()
    }
}
