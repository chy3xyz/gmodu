//! Transactional Outbox — business rows and event rows commit atomically.
//!
//! Call `enqueue` inside the caller's SQLite transaction (`begin_immediate`
//! ... `commit`). A dispatcher later calls `drain_to_bus`; if the bounded
//! event bus journal is full, the outbox row is kept with an incremented
//! attempt counter instead of being silently dropped.

use std.sqlite
use std.str
use std.time
use std.json.{JsonBuilder}
use core.eventbus.{EventBus, Event}
use data.migrate.{sql_quote}

pub fn ensure_outbox(mut db: sqlite.Sqlite) -> bool {
    db.exec("CREATE TABLE IF NOT EXISTS gmodu_outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, topic TEXT NOT NULL, event_key TEXT NOT NULL, payload TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)")
}

pub fn enqueue(mut db: sqlite.Sqlite, topic: str, key: str, payload: str) -> bool {
    if !ensure_outbox(db) { return false }
    var sb = StringBuilder.new()
    sb.push_str("INSERT INTO gmodu_outbox(topic,event_key,payload,attempts,created_at) VALUES(")
    sb.push_str(sql_quote(topic))
    sb.push_str(",")
    sb.push_str(sql_quote(key))
    sb.push_str(",")
    sb.push_str(sql_quote(payload))
    sb.push_str(",0,")
    sb.push_i64(time.unix_sec())
    sb.push_str(")")
    db.exec(sb.finish())
}

pub fn pending_count(mut db: sqlite.Sqlite) -> i64 {
    if !db.has_table("gmodu_outbox") { return 0 }
    db.query_i64_or("SELECT COUNT(*) FROM gmodu_outbox", 0)
}

/// Publishes at most `limit` pending rows to `bus` in id order.
/// Returns the number of rows successfully delivered and removed.
pub fn drain_to_bus(mut db: sqlite.Sqlite, mut bus: EventBus, limit: i64) -> i64 {
    if !db.has_table("gmodu_outbox") || limit <= 0 { return 0 }
    let sql = "SELECT id,topic,event_key,payload FROM gmodu_outbox ORDER BY id LIMIT " + str.from_i64(limit)
    let rows = db.query(sql)
    var delivered: i64 = 0
    var i: i64 = 0
    while i < rows.len() {
        let id = rows.i64(i, 0)
        let topic = rows.str(i, 1)
        let key = rows.str(i, 2)
        let payload = rows.str(i, 3)
        let res = bus.publish(Event.new(topic, key, payload))
        if res >= 0 {
            let del = "DELETE FROM gmodu_outbox WHERE id = " + str.from_i64(id)
            let _ = db.exec(del)
            delivered += 1
        } else {
            let bump = "UPDATE gmodu_outbox SET attempts = attempts + 1 WHERE id = " + str.from_i64(id)
            let _ = db.exec(bump)
        }
        i += 1
    }
    delivered
}

pub fn stats_json(mut db: sqlite.Sqlite) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("pending", pending_count(db))
    jb.end_obj()
    jb.finish()
}
