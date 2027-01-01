//! Typed topic-based event bus with a fail-closed bounded journal.
//!
//! zmodu pairs `EventBus` with an `EventStore`; here the journal is an explicit
//! bounded buffer: when capacity is reached new events are **rejected** and
//! counted, never silently dropped or allowed to grow memory without bound.
//! Replay walks the journal in sequence order so offline evaluation is
//! deterministic.

use std.str
use std.json.{JsonBuilder}

pub struct Event {
    pub topic: str,
    pub key: str,
    pub payload: str,
}

impl Event {
    pub fn new(take topic: str, take key: str, take payload: str) -> Event {
        Event { topic: topic, key: key, payload: payload }
    }
}

pub struct EventRecord {
    pub seq: i64,
    pub topic: str,
    pub key: str,
    pub payload: str,
}

pub struct HandlerSlot {
    pub topic: str,
    pub cb: fn(Event),
}

pub struct EventBus {
    pub handlers: Vec[HandlerSlot],
    pub journal: Vec[EventRecord],
    pub capacity: i64,
    pub published: i64,
    pub rejected: i64,
}

impl EventBus {
    pub fn new(capacity: i64) -> EventBus {
        EventBus {
            handlers: Vec[HandlerSlot].new(),
            journal: Vec[EventRecord].new(),
            capacity: capacity,
            published: 0,
            rejected: 0,
        }
    }

    pub fn on(mut self, take topic: str, cb: fn(Event)) {
        self.handlers.push(HandlerSlot { topic: topic, cb: cb })
    }

    /// Publishes to all matching handlers and appends to the bounded journal.
    /// Returns the number of handlers invoked; returns -1 if the journal is full.
    pub fn publish(mut self, take ev: Event) -> i64 {
        if self.capacity >= 0 && self.journal.len() >= self.capacity {
            self.rejected += 1
            return -1
        }
        let seq = self.published
        self.journal.push(EventRecord {
            seq: seq,
            topic: ev.topic,
            key: ev.key,
            payload: ev.payload,
        })
        self.published += 1
        var delivered: i64 = 0
        var i: i64 = 0
        while i < self.handlers.len() {
            let slot = self.handlers[i]
            if str.eq(slot.topic, ev.topic) {
                slot.cb(Event { topic: ev.topic, key: ev.key, payload: ev.payload })
                delivered += 1
            }
            i += 1
        }
        delivered
    }

    /// Replays journal entries with `seq >= start_seq` to handlers, in order.
    pub fn replay(mut self, start_seq: i64) -> i64 {
        var count: i64 = 0
        var i: i64 = 0
        while i < self.journal.len() {
            let rec = self.journal[i]
            if rec.seq >= start_seq {
                var j: i64 = 0
                while j < self.handlers.len() {
                    let slot = self.handlers[j]
                    if str.eq(slot.topic, rec.topic) {
                        slot.cb(Event { topic: rec.topic, key: rec.key, payload: rec.payload })
                        count += 1
                    }
                    j += 1
                }
            }
            i += 1
        }
        count
    }

    pub fn stats_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_i64("published", self.published)
        jb.kv_i64("rejected", self.rejected)
        jb.kv_i64("journal_len", self.journal.len())
        jb.kv_i64("handlers", self.handlers.len())
        jb.end_obj()
        jb.finish()
    }
}
