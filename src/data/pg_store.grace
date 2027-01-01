//! PostgreSQL connection pool and transaction boundary over `std.postgres`.
//!
//! Fail-closed by construction: an invalid DSN produces a closed `PgPool`
//! whose `acquire()` never dials. Connection handles are borrowed functionally
//! (`mut pool: PgPool`, `mut conn: PgConn`) instead of embedded in RAII structs,
//! matching `data.repository` / `data.durable_state` ownership discipline.

use std.postgres
use std.str
use std.json.{JsonBuilder}

pub const DEFAULT_MAX_CONNS: i64 = 8
pub const DEFAULT_WAIT_MS: i64 = 3000
pub const MAX_DSN_BYTES: i64 = 1024

pub const ERR_INVALID_DSN: str = "pg_invalid_dsn"
pub const ERR_POOL_CLOSED: str = "pg_pool_closed"
pub const ERR_TX_FAILED: str = "pg_tx_failed"

pub struct PgStoreConfig {
    pub dsn: str,
    pub max_conns: i64,
    pub wait_ms: i64,
}

/// Normalizes pool bounds; callers must still check `valid_dsn` / `pool.is_valid`.
pub fn config(take dsn: str, max_conns: i64, wait_ms: i64) -> PgStoreConfig {
    let mc = if max_conns < 1 { DEFAULT_MAX_CONNS } else { max_conns }
    let w = if wait_ms < 0 { DEFAULT_WAIT_MS } else { wait_ms }
    PgStoreConfig { dsn: dsn, max_conns: mc, wait_ms: w }
}

/// Accepts `postgres://`, `postgresql://` or libpq keyword/value conninfo.
/// Rejects empty, oversized and control-character DSNs.
pub fn valid_dsn(dsn: str) -> bool {
    let n = str.len(dsn)
    if n <= 0 || n > MAX_DSN_BYTES { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(dsn, i)
        if c < 32 || c == 127 { return false }
        i += 1
    }
    let s = str.trim(dsn)
    if str.starts_with(s, "postgres://") || str.starts_with(s, "postgresql://") {
        return str.len(s) > 11
    }
    str.contains(s, "host=") || str.contains(s, "dbname=")
}

/// Opens a lazy, thread-safe pool. Invalid DSNs yield a closed pool that
/// refuses every `acquire()` with `pg_pool_closed` (no network dial).
pub fn open(cfg: PgStoreConfig) -> postgres.PgPool {
    var pool = postgres.PgPool.connect(cfg.dsn, cfg.max_conns)
    if !valid_dsn(cfg.dsn) {
        pool.closed = true
        return pool
    }
    pool.with_max_idle_ms(30000).with_reset_on_release(true)
}

pub fn closed_pool() -> postgres.PgPool {
    var pool = postgres.PgPool.connect("", 1)
    pool.closed = true
    pool
}

/// Acquires a connection with an explicit wait bound (milliseconds).
pub fn acquire(mut pool: postgres.PgPool, wait_ms: i64) -> postgres.PgConn {
    if !pool.is_valid() { return pool.acquire_timeout(0) }
    let w = if wait_ms < 0 { DEFAULT_WAIT_MS } else { wait_ms }
    pool.acquire_timeout(w)
}

/// Rolls back any open transaction before returning the connection to the pool.
pub fn release(mut pool: postgres.PgPool, mut conn: postgres.PgConn) -> bool {
    if conn.in_transaction() {
        let _ = conn.rollback()
    }
    if !conn.is_valid() { return false }
    pool.release(conn)
    true
}

pub fn begin(mut conn: postgres.PgConn) -> bool {
    conn.is_valid() && conn.begin()
}

pub fn commit(mut conn: postgres.PgConn) -> bool {
    conn.is_valid() && conn.commit()
}

pub fn rollback(mut conn: postgres.PgConn) -> bool {
    conn.is_valid() && conn.rollback()
}

pub fn stats_json(mut pool: postgres.PgPool) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("valid", pool.is_valid())
    jb.kv_i64("max_conns", pool.max_conns)
    jb.kv_i64("active", pool.active_count())
    jb.kv_i64("idle", pool.idle_count())
    jb.end_obj()
    jb.finish()
}
