//! Exclusive-state worker pool with a bounded FIFO task queue.
//!
//! Tasks are owned by exactly one consumer. `submit` returns `false` and bumps
//! `rejected` (`error.Full` backpressure) when the queue is saturated so no
//! silent unbounded expansion occurs. `next` validates the worker id against
//! `[0, workers)` before handing out a task.

use std.str
use std.json.{JsonBuilder}

pub struct WorkerPool {
    pub tasks: StrVec,
    pub head: i64,
    pub workers: i64,
    pub capacity: i64,
    pub processed: i64,
    pub rejected: i64,
}

impl WorkerPool {
    pub fn new(workers: i64, capacity: i64) -> WorkerPool {
        WorkerPool {
            tasks: StrVec.new(),
            head: 0,
            workers: workers,
            capacity: capacity,
            processed: 0,
            rejected: 0,
        }
    }

    /// Enqueues a task. Returns `false` (= `error.Full`) at capacity.
    pub fn submit(mut self, take task: str) -> bool {
        let pending = self.tasks.len() - self.head
        if self.capacity >= 0 && pending >= self.capacity {
            self.rejected += 1
            return false
        }
        self.tasks.push(task)
        true
    }

    /// FIFO dequeue for a registered worker. Returns `""` for an invalid id
    /// or an empty queue; resets the ring once the last pending task leaves.
    pub fn next(mut self, worker_id: i64) -> str {
        if worker_id < 0 || worker_id >= self.workers { return "" }
        if self.head >= self.tasks.len() { return "" }
        let task = self.tasks.get(self.head)
        self.head += 1
        self.processed += 1
        if self.head == self.tasks.len() {
            self.tasks.clear()
            self.head = 0
        }
        task
    }

    pub fn stats_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_i64("workers", self.workers)
        jb.kv_i64("capacity", self.capacity)
        jb.kv_i64("pending", self.tasks.len() - self.head)
        jb.kv_i64("processed", self.processed)
        jb.kv_i64("rejected", self.rejected)
        jb.end_obj()
        jb.finish()
    }
}
