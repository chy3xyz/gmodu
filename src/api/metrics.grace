//! Bounded in-memory Prometheus text exposition registry.
//!
//! gmodu keeps telemetry fail-closed and bounded like every other runtime
//! structure: a full `Registry` rejects new series and increments `rejected`
//! instead of growing without limit. Existing series can always be updated,
//! so saturation never breaks counters that are already registered.
//! `render` emits the Prometheus text exposition 0.0.4 HELP/TYPE/sample lines
//! in insertion order.

use std.str

pub const KIND_COUNTER: str = "counter"
pub const KIND_GAUGE: str = "gauge"

pub struct Metric {
    pub name: str,
    pub help: str,
    pub kind: str,
    pub value: i64,
}

impl Metric {
    pub fn new(take name: str, take help: str, take kind: str, value: i64) -> Metric {
        Metric { name: name, help: help, kind: kind, value: value }
    }
}

pub struct Registry {
    pub metrics: Vec[Metric],
    pub capacity: i64,
    pub rejected: i64,
}

impl Registry {
    pub fn new(capacity: i64) -> Registry {
        Registry { metrics: Vec[Metric].new(), capacity: capacity, rejected: 0 }
    }

    fn find(self, name: str) -> i64 {
        var i: i64 = 0
        while i < self.metrics.len() {
            if str.eq(self.metrics[i].name, name) { return i }
            i += 1
        }
        -1
    }

    /// Adds `delta` to an existing counter or registers a new one.
    pub fn counter(mut self, take name: str, take help: str, delta: i64) -> bool {
        let idx = self.find(name)
        if idx >= 0 {
            var &m = mut self.metrics[idx]
            m.value += delta
            return true
        }
        if self.capacity >= 0 && self.metrics.len() >= self.capacity {
            self.rejected += 1
            return false
        }
        self.metrics.push(Metric.new(take name, take help, KIND_COUNTER, delta))
        true
    }

    /// Sets an existing gauge or registers a new one with `value`.
    pub fn gauge(mut self, take name: str, take help: str, value: i64) -> bool {
        let idx = self.find(name)
        if idx >= 0 {
            var &m = mut self.metrics[idx]
            m.value = value
            return true
        }
        if self.capacity >= 0 && self.metrics.len() >= self.capacity {
            self.rejected += 1
            return false
        }
        self.metrics.push(Metric.new(take name, take help, KIND_GAUGE, value))
        true
    }

    /// Convenience counter increment by one with empty help text.
    pub fn inc(mut self, take name: str) -> bool {
        self.counter(take name, "", 1)
    }

    /// Returns the current value of `name`, or `0` when unregistered.
    pub fn get(self, name: str) -> i64 {
        let idx = self.find(name)
        if idx < 0 { return 0 }
        self.metrics[idx].value
    }

    /// Renders Prometheus text exposition format for all registered series.
    pub fn render(self) -> str {
        var sb = StringBuilder.new()
        var i: i64 = 0
        while i < self.metrics.len() {
            let m = self.metrics[i]
            sb.push_str("# HELP " + m.name + " " + m.help + "\n")
            sb.push_str("# TYPE " + m.name + " " + m.kind + "\n")
            sb.push_str(m.name + " " + str.from_i64(m.value) + "\n")
            i += 1
        }
        sb.finish()
    }
}
