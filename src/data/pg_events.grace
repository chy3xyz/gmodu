//! PostgreSQL LISTEN/NOTIFY cross-process event bus.
//!
//! Provides the transport zim uses for multi-replica WebSocket fanout and
//! singleton cron leases. Channel names are restricted to a strict identifier
//! whitelist and payloads are bounded to PostgreSQL's 8000-byte NOTIFY limit.

use std.postgres
use std.str
use std.json.{JsonBuilder}

pub const MAX_CHANNEL_BYTES: i64 = 64
pub const MAX_PAYLOAD_BYTES: i64 = 8000
pub const CHANNEL_PREFIX: str = "gmodu_"

pub const ERR_INVALID_CHANNEL: str = "invalid_channel"
pub const ERR_PAYLOAD_TOO_LARGE: str = "payload_too_large"

pub fn valid_channel(channel: str) -> bool {
    let n = str.len(channel)
    if n <= 0 || n > MAX_CHANNEL_BYTES { return false }
    let first = str.byte_at(channel, 0)
    if !((first >= 65 && first <= 90) || (first >= 97 && first <= 122) || first == 95) {
        return false
    }
    var i: i64 = 1
    while i < n {
        let c = str.byte_at(channel, i)
        if !((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95) {
            return false
        }
        i += 1
    }
    true
}

/// Publishes a JSON/text payload on a whitelisted channel via `pg_notify($1,$2)`.
pub fn publish(mut conn: postgres.PgConn, channel: str, payload: str) -> bool with net.Tcp {
    if !conn.is_valid() || !valid_channel(channel) { return false }
    if str.len(payload) > MAX_PAYLOAD_BYTES { return false }
    var stmt = conn.prepare("SELECT pg_notify($$1, $$2)")
    if !stmt.is_valid() { return false }
    let _ = stmt.bind_str(1, channel).bind_str(2, payload)
    let rows = stmt.query()
    conn.ok() && rows.len() == 1
}

/// Subscribes the connection to a channel; returns false on invalid channel.
pub fn listen(mut conn: postgres.PgConn, channel: str) -> bool with net.Tcp {
    if !conn.is_valid() || !valid_channel(channel) { return false }
    conn.listen(channel)
}

/// Waits up to `timeout_ms` for an asynchronous notification.
pub fn poll_notify(mut conn: postgres.PgConn, timeout_ms: i64) -> postgres.PgNotify with net.Tcp {
    if !conn.is_valid() || timeout_ms < 0 {
        return postgres.PgNotify { valid: false, backend_pid: 0, chan: "", data: "" }
    }
    conn.poll_notify(timeout_ms)
}

/// Non-blocking read of the next queued notification.
pub fn pop_notify(mut conn: postgres.PgConn) -> postgres.PgNotify {
    if !conn.is_valid() {
        return postgres.PgNotify { valid: false, backend_pid: 0, chan: "", data: "" }
    }
    conn.pop_notify()
}

pub fn notify_json(n: postgres.PgNotify) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("valid", n.valid)
    jb.kv_i64("backend_pid", n.backend_pid)
    jb.kv_str("channel", n.chan)
    jb.kv_str("data", n.data)
    jb.end_obj()
    jb.finish()
}
