//! Durable SQLite-backed lease locks and AI approvals.
//!
//! `runtime.dlock.LockManager` and `ai.guard.Guard.approvals` are in-memory
//! only, so multiple instances can hold the same lease and approvals vanish on
//! restart. This module stores leases and approvals in SQLite and exposes a
//! functional API taking a borrowed `std.sqlite.Sqlite` handle; no RAII handle
//! is embedded in a struct, avoiding shallow-copy double-free. Lease tokens are
//! monotonic fencing tokens, so an expired holder cannot release or fence a
//! newer lease, and approvals remain valid across process restarts.

use std.sqlite.{Sqlite}
use std.str
use std.json.{JsonBuilder}
use data.migrate.{sql_quote}

/// Creates both durable state tables if they do not already exist.
pub fn ensure_tables(mut db: Sqlite) -> bool {
    let leases = db.exec("CREATE TABLE IF NOT EXISTS gmodu_leases(name TEXT PRIMARY KEY, holder TEXT NOT NULL, token INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL)")
    let approvals = db.exec("CREATE TABLE IF NOT EXISTS gmodu_approvals(id TEXT PRIMARY KEY, tool TEXT NOT NULL, risk TEXT NOT NULL, target TEXT NOT NULL, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL)")
    leases && approvals
}

fn lease_select_sql(name: str) -> str {
    "SELECT holder,token,expires_at_ms FROM gmodu_leases WHERE name = " + sql_quote(name)
}

fn next_token_sql() -> str {
    "SELECT COALESCE(MAX(token), 0) + 1 FROM gmodu_leases" // gmodu:harden-ignore: static SQL arithmetic
}

fn lease_upsert_sql(name: str, holder: str, token: i64, expires_at_ms: i64) -> str {
    var sb = StringBuilder.new()
    sb.push_str("INSERT INTO gmodu_leases(name,holder,token,expires_at_ms) VALUES(")
    sb.push_str(sql_quote(name))
    sb.push_str(",")
    sb.push_str(sql_quote(holder))
    sb.push_str(",")
    sb.push_str(str.from_i64(token))
    sb.push_str(",")
    sb.push_str(str.from_i64(expires_at_ms))
    sb.push_str(") ON CONFLICT(name) DO UPDATE SET holder=excluded.holder,token=excluded.token,expires_at_ms=excluded.expires_at_ms")
    sb.finish()
}

/// Atomically acquires `name` for `holder` until `now_ms + ttl_ms`.
/// Returns a positive fencing token on success (reentrant same-holder calls
/// keep the existing token), or 0 on conflict or any SQL/transaction error.
pub fn acquire_lease(mut db: Sqlite, name: str, holder: str, ttl_ms: i64, now_ms: i64) -> i64 {
    if !db.begin_immediate() { return 0 }
    let old = db.query(lease_select_sql(name))
    if !db.ok() {
        let _ = db.rollback()
        return 0
    }
    var token: i64 = 0
    var write = false
    if old.len() == 0 {
        token = db.query_i64_or(next_token_sql(), 1)
        if !db.ok() {
            let _ = db.rollback()
            return 0
        }
        write = true
    } else {
        let old_holder = old.str(0, 0)
        let old_token = old.i64(0, 1)
        let old_expires = old.i64(0, 2)
        if old_expires <= now_ms {
            token = db.query_i64_or(next_token_sql(), old_token + 1)
            if !db.ok() {
                let _ = db.rollback()
                return 0
            }
            write = true
        } else if str.eq(old_holder, holder) {
            token = old_token
        } else {
            let _ = db.rollback()
            return 0
        }
    }
    if write {
        let expires_at_ms = now_ms + ttl_ms
        if !db.exec(lease_upsert_sql(name, holder, token, expires_at_ms)) {
            let _ = db.rollback()
            return 0
        }
    }
    if !db.commit() { return 0 }
    if token <= 0 { return 0 }
    token
}

/// Returns true iff `token` is the live, unexpired lease for `name`.
pub fn fence_lease(mut db: Sqlite, name: str, token: i64, now_ms: i64) -> bool {
    if token <= 0 { return false }
    let sql = "SELECT token FROM gmodu_leases WHERE name = " + sql_quote(name) + " AND token = " + str.from_i64(token) + " AND expires_at_ms > " + str.from_i64(now_ms)
    let rows = db.query(sql)
    if !db.ok() { return false }
    rows.len() == 1
}

/// Deletes the lease only when `token` matches the stored token.
pub fn release_lease(mut db: Sqlite, name: str, token: i64) -> bool {
    if token <= 0 { return false }
    if !db.begin_immediate() { return false }
    let sql = "DELETE FROM gmodu_leases WHERE name = " + sql_quote(name) + " AND token = " + str.from_i64(token)
    let ok = db.exec(sql)
    let changed = db.changes()
    if !ok {
        let _ = db.rollback()
        return false
    }
    if !db.commit() { return false }
    changed > 0
}

/// UPSERTs an approval for `id` with metadata and unix-second expiration.
pub fn grant_approval(mut db: Sqlite, id: str, tool: str, risk: str, target: str, expires_at: i64, now_sec: i64) -> bool {
    if !db.begin_immediate() { return false }
    var sb = StringBuilder.new()
    sb.push_str("INSERT INTO gmodu_approvals(id,tool,risk,target,expires_at,created_at) VALUES(")
    sb.push_str(sql_quote(id))
    sb.push_str(",")
    sb.push_str(sql_quote(tool))
    sb.push_str(",")
    sb.push_str(sql_quote(risk))
    sb.push_str(",")
    sb.push_str(sql_quote(target))
    sb.push_str(",")
    sb.push_str(str.from_i64(expires_at))
    sb.push_str(",")
    sb.push_str(str.from_i64(now_sec))
    sb.push_str(") ON CONFLICT(id) DO UPDATE SET tool=excluded.tool,risk=excluded.risk,target=excluded.target,expires_at=excluded.expires_at")
    if !db.exec(sb.finish()) {
        let _ = db.rollback()
        return false
    }
    db.commit()
}

/// Returns true iff approval `id` exists and has not expired at `now_sec`.
pub fn approval_valid(mut db: Sqlite, id: str, now_sec: i64) -> bool {
    let sql = "SELECT expires_at FROM gmodu_approvals WHERE id = " + sql_quote(id)
    let rows = db.query(sql)
    if !db.ok() || rows.len() != 1 { return false }
    rows.i64(0, 0) > now_sec
}

/// Deletes approval `id`; returns false if it was absent.
pub fn revoke_approval(mut db: Sqlite, id: str) -> bool {
    if !db.begin_immediate() { return false }
    let sql = "DELETE FROM gmodu_approvals WHERE id = " + sql_quote(id)
    let ok = db.exec(sql)
    let changed = db.changes()
    if !ok {
        let _ = db.rollback()
        return false
    }
    if !db.commit() { return false }
    changed > 0
}

/// Returns `{"leases":N,"approvals":M}` from the live row counts.
pub fn stats_json(mut db: Sqlite) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("leases", db.row_count("gmodu_leases"))
    jb.kv_i64("approvals", db.row_count("gmodu_approvals"))
    jb.end_obj()
    jb.finish()
}
