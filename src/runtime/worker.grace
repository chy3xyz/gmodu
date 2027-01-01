//! Actor-style worker with an explicitly bounded mailbox.
//!
//! zmodu's worker returns `error.Full` when its mailbox is saturated so that
//! backpressure surfaces to the caller rather than growing memory. Here `send`
//! returns `false` and increments `rejected`; `supervise` enforces a restart
//! budget. Worker state is owned exclusively by one consumer.

use std.str
use std.json.{JsonBuilder}

pub struct WorkerMailbox {
    pub queue: StrVec,
    pub head: i64,
    pub capacity: i64,
    pub processed: i64,
    pub rejected: i64,
    pub restarts: i64,
}

impl WorkerMailbox {
    pub fn new(capacity: i64) -> WorkerMailbox {
        WorkerMailbox {
            queue: StrVec.new(),
            head: 0,
            capacity: capacity,
            processed: 0,
            rejected: 0,
            restarts: 0,
        }
    }

    /// Enqueues a message. Returns `false` (= `error.Full`) when at capacity.
    pub fn send(mut self, msg: str) -> bool {
        let pending = self.queue.len() - self.head
        if self.capacity >= 0 && pending >= self.capacity {
            self.rejected += 1
            return false
        }
        self.queue.push(msg)
        true
    }

    /// FIFO dequeue. Returns `""` when empty.
    pub fn recv(mut self) -> str {
        if self.head >= self.queue.len() { return "" }
        let msg = self.queue.get(self.head)
        self.head += 1
        self.processed += 1
        if self.head == self.queue.len() {
            self.queue.clear()
            self.head = 0
        }
        msg
    }

    pub fn step(mut self, cb: fn(str) -> i64) -> bool {
        let msg = self.recv()
        if str.len(msg) == 0 { return false }
        let _ = cb(msg)
        true
    }

    /// One-for-one supervision: returns `false` when the restart budget is spent.
    pub fn supervise(mut self, max_restarts: i64, failed: bool) -> bool {
        if !failed { return true }
        if self.restarts >= max_restarts { return false }
        self.restarts += 1
        self.queue.clear()
        self.head = 0
        true
    }

    pub fn pending(self) -> i64 {
        self.queue.len() - self.head
    }

    pub fn stats_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_i64("capacity", self.capacity)
        jb.kv_i64("pending", self.pending())
        jb.kv_i64("processed", self.processed)
        jb.kv_i64("rejected", self.rejected)
        jb.kv_i64("restarts", self.restarts)
        jb.end_obj()
        jb.finish()
    }
}
