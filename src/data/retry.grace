//! Outbox retry policy, deterministic exponential backoff and dead-lettering.
//!
//! `RetryPolicy` bounds the number of delivery attempts and the backoff delay
//! returned to the caller's scheduler. `drain_with_policy` consumes pending
//! `gmodu_outbox` rows in id order: successful publishes delete the row,
//! failed publishes increment `attempts` while retries remain, and exhausted
//! rows are moved atomically in spirit to `gmodu_dead_letter` before deletion.
//! Delays stay pure so tests can schedule them without wall-clock dependence.

use std.sqlite.{Sqlite}
use std.str
use core.eventbus.{EventBus, Event}
use data.migrate.{sql_quote}

pub struct RetryPolicy {
    pub max_attempts: i64,
    pub base_backoff_ms: i64,
    pub max_backoff_ms: i64,
}

impl RetryPolicy {
    pub fn new(max_attempts: i64, base_backoff_ms: i64, max_backoff_ms: i64) -> RetryPolicy {
        RetryPolicy {
            max_attempts: max_attempts,
            base_backoff_ms: base_backoff_ms,
            max_backoff_ms: max_backoff_ms,
        }
    }
}

pub struct RetryReport {
    pub delivered: i64,
    pub retried: i64,
    pub dead_lettered: i64,
}

/// Returns true while another delivery attempt is allowed after `attempts` failures.
pub fn should_retry(policy: RetryPolicy, attempts: i64) -> bool {
    attempts < policy.max_attempts
}

/// Deterministic `2^min(max(attempts, 0), 20) * base_backoff_ms`, clamped to
/// `max_backoff_ms`. The division guard prevents i64 multiplication overflow.
pub fn backoff_ms(policy: RetryPolicy, attempts: i64) -> i64 {
    if policy.base_backoff_ms <= 0 || policy.max_backoff_ms <= 0 { return 0 }
    var shift: i64 = attempts
    if shift < 0 { shift = 0 }
    if shift > 20 { shift = 20 }
    var factor: i64 = 1
    var i: i64 = 0
    while i < shift {
        factor *= 2
        i += 1
    }
    if factor > policy.max_backoff_ms / policy.base_backoff_ms {
        return policy.max_backoff_ms
    }
    let delay = factor * policy.base_backoff_ms
    if delay > policy.max_backoff_ms { policy.max_backoff_ms } else { delay }
}

fn ensure_dead_letter(mut db: Sqlite) -> bool {
    db.exec("CREATE TABLE IF NOT EXISTS gmodu_dead_letter(id INTEGER PRIMARY KEY, topic TEXT, event_key TEXT, payload TEXT, attempts INTEGER, dead_at INTEGER)")
}

/// Publishes up to `limit` outbox rows through `bus`, applying `policy` to failures.
/// Only `attempts` is updated on retry; `backoff_ms` is returned for scheduling.
pub fn drain_with_policy(mut db: Sqlite, mut bus: EventBus, limit: i64, policy: RetryPolicy, now_ms: i64) -> RetryReport {
    var report = RetryReport { delivered: 0, retried: 0, dead_lettered: 0 }
    if !db.has_table("gmodu_outbox") || limit <= 0 { return report }
    let select = "SELECT id,topic,event_key,payload,attempts,created_at FROM gmodu_outbox ORDER BY id LIMIT " + str.from_i64(limit)
    let rows = db.query(select)
    var i: i64 = 0
    while i < rows.len() {
        let id = rows.i64(i, 0)
        let topic = rows.str(i, 1)
        let key = rows.str(i, 2)
        let payload = rows.str(i, 3)
        let prev_attempts = rows.i64(i, 4)
        let res = bus.publish(Event.new(topic, key, payload))
        let del = "DELETE FROM gmodu_outbox WHERE id = " + str.from_i64(id)
        if res >= 0 {
            let _ = db.exec(del)
            report.delivered += 1
        } else {
            let attempts = prev_attempts + 1
            if should_retry(policy, attempts) {
                let bump = "UPDATE gmodu_outbox SET attempts = " + str.from_i64(attempts) + " WHERE id = " + str.from_i64(id)
                let _ = db.exec(bump)
                report.retried += 1
            } else {
                if ensure_dead_letter(db) {
                    var sb = StringBuilder.new()
                    sb.push_str("INSERT INTO gmodu_dead_letter(topic,event_key,payload,attempts,dead_at) VALUES(")
                    sb.push_str(sql_quote(rows.str(i, 1)))
                    sb.push_str(",")
                    sb.push_str(sql_quote(rows.str(i, 2)))
                    sb.push_str(",")
                    sb.push_str(sql_quote(rows.str(i, 3)))
                    sb.push_str(",")
                    sb.push_i64(attempts)
                    sb.push_str(",")
                    sb.push_i64(now_ms)
                    sb.push_str(")")
                    if db.exec(sb.finish()) {
                        let _ = db.exec(del)
                        report.dead_lettered += 1
                    }
                }
            }
        }
        i += 1
    }
    report
}
