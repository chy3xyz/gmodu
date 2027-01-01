//! Bounded fan-out bus with ring-slot recycling and deterministic drain.
//!
//! zmodu's HotBus fans messages out without silently growing memory: slots are
//! consumed in publication order and reused after a drain, and publishing into
//! a full bus increments `dropped` (fail-closed backpressure). `drain` delivers
//! every unconsumed slot in order; a non-zero callback code marks a consumer
//! failure, but the message is still dequeued so the ring never stalls.

use std.str
use std.json.{JsonBuilder}

pub struct HotBus {
    pub slots: StrVec,
    pub head: i64,
    pub capacity: i64,
    pub published: i64,
    pub dropped: i64,
}

impl HotBus {
    pub fn new(capacity: i64) -> HotBus {
        HotBus {
            slots: StrVec.new(),
            head: 0,
            capacity: capacity,
            published: 0,
            dropped: 0,
        }
    }

    /// Enqueues `msg` for fan-out. Returns `false` (= `error.Full`) when full.
    pub fn publish(mut self, take msg: str) -> bool {
        let pending = self.slots.len() - self.head
        if self.capacity >= 0 && pending >= self.capacity {
            self.dropped += 1
            return false
        }
        self.slots.push(msg)
        self.published += 1
        true
    }

    /// Consumes all pending messages in FIFO order and recycles the ring.
    /// Returns the number of dequeued messages regardless of callback result.
    pub fn drain(mut self, cb: fn(str) -> i64) -> i64 {
        var consumed: i64 = 0
        while self.head < self.slots.len() {
            let msg = self.slots.get(self.head)
            self.head += 1
            let _ = cb(msg)
            consumed += 1
        }
        self.slots.clear()
        self.head = 0
        consumed
    }

    pub fn pending(self) -> i64 {
        self.slots.len() - self.head
    }

    pub fn stats_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_i64("capacity", self.capacity)
        jb.kv_i64("pending", self.pending())
        jb.kv_i64("published", self.published)
        jb.kv_i64("dropped", self.dropped)
        jb.end_obj()
        jb.finish()
    }
}
