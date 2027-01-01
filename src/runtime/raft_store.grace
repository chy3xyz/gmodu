//! Durable SQLite log, metadata and snapshot store for `runtime.raft.RaftNode`.
//!
//! `runtime.raft.RaftNode` is a pure in-memory state machine, so a process
//! restart discards its term, vote, commit index and log. This module keeps
//! those values in SQLite using a functional API that borrows a `Sqlite`
//! handle (`mut db: Sqlite`) instead of embedding an RAII handle in a struct,
//! avoiding shallow-copy double-free. Three tables hold the log
//! (`gmodu_raft_log`), the scalar metadata (`gmodu_raft_meta`) and a single
//! compacted state snapshot (`gmodu_raft_snapshot`). All writes are atomic
//! `begin_immediate`/`commit` transactions that roll back on any SQL error.
//!
//! All SQL literals are escaped by a local `sql_quote` helper: `runtime` may
//! only import `core`, `runtime` and `std`, so `data.migrate.sql_quote` is
//! reimplemented here byte-for-byte. Integer values use `str.from_i64`.

use std.sqlite.{Sqlite}
use std.str
use std.json.{JsonBuilder}
use runtime.raft
use runtime.raft.{RaftNode, LogEntry, ROLE_FOLLOWER, ROLE_LEADER}

/// Escapes a string for single-quoted SQL literals (doubles `'`).
/// Equivalent to `data.migrate.sql_quote`, kept local for the `runtime` layer.
fn sql_quote(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s) + 2)
    sb.push_byte(39)
    var i: i64 = 0
    while i < str.len(s) {
        let c = str.byte_at(s, i)
        if c == 39 { sb.push_str("''") } else { sb.push_slice(s, i, i + 1) }
        i += 1
    }
    sb.push_byte(39)
    sb.finish()
}

fn copy_str(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s))
    sb.push_str(s)
    sb.finish()
}

/// Creates the log, meta and single-row snapshot tables if absent.
pub fn ensure_raft_tables(mut db: Sqlite) -> bool {
    if !db.begin_immediate() { return false }
    let log = db.exec("CREATE TABLE IF NOT EXISTS gmodu_raft_log(term INTEGER NOT NULL, idx INTEGER PRIMARY KEY, cmd TEXT NOT NULL)")
    let meta = db.exec("CREATE TABLE IF NOT EXISTS gmodu_raft_meta(k TEXT PRIMARY KEY, v TEXT NOT NULL)")
    let snap = db.exec("CREATE TABLE IF NOT EXISTS gmodu_raft_snapshot(id INTEGER PRIMARY KEY CHECK(id=1), upto_idx INTEGER NOT NULL, state TEXT NOT NULL, created_at INTEGER NOT NULL)")
    if !log || !meta || !snap {
        let _ = db.rollback()
        return false
    }
    db.commit()
}

fn meta_upsert_sql(k: str, v: str) -> str {
    var sb = StringBuilder.new()
    sb.push_str("INSERT INTO gmodu_raft_meta(k,v) VALUES(")
    sb.push_str(sql_quote(k))
    sb.push_str(",")
    sb.push_str(sql_quote(v))
    sb.push_str(") ON CONFLICT(k) DO UPDATE SET v=excluded.v")
    sb.finish()
}

/// Atomically UPSERTs `term`, `voted_for`, `commit_index` and `snapshot_idx`.
pub fn persist_meta(mut db: Sqlite, term: i64, voted_for: str, commit_index: i64, snapshot_idx: i64) -> bool {
    if !db.begin_immediate() { return false }
    let a = db.exec(meta_upsert_sql("term", str.from_i64(term)))
    let b = db.exec(meta_upsert_sql("voted_for", voted_for))
    let c = db.exec(meta_upsert_sql("commit_index", str.from_i64(commit_index)))
    let d = db.exec(meta_upsert_sql("snapshot_idx", str.from_i64(snapshot_idx)))
    if !a || !b || !c || !d {
        let _ = db.rollback()
        return false
    }
    db.commit()
}

fn meta_get(mut db: Sqlite, k: str) -> str {
    let sql = "SELECT v FROM gmodu_raft_meta WHERE k = " + sql_quote(k)
    let rows = db.query(sql)
    if !db.ok() || rows.len() == 0 { return "" }
    rows.str(0, 0)
}

fn meta_i64(mut db: Sqlite, k: str) -> i64 {
    str.parse_i64_or(meta_get(db, k), 0)
}

/// Returns the persisted current term, or 0 when unset.
pub fn load_term(mut db: Sqlite) -> i64 {
    meta_i64(db, "term")
}

/// Returns the persisted vote for the current term, or "" when unset.
pub fn load_voted_for(mut db: Sqlite) -> str {
    meta_get(db, "voted_for")
}

/// Returns the persisted commit index, or 0 when unset.
pub fn load_commit_index(mut db: Sqlite) -> i64 {
    meta_i64(db, "commit_index")
}

/// Returns the index up to which the log has been snapshotted and compacted.
pub fn load_snapshot_idx(mut db: Sqlite) -> i64 {
    meta_i64(db, "snapshot_idx")
}

/// Appends one log entry at `idx`, rejecting stale indices already covered by
/// a snapshot, non-positive indices, and duplicate indices.
pub fn persist_entry(mut db: Sqlite, term: i64, idx: i64, cmd: str) -> bool {
    if idx <= 0 || term < 0 { return false }
    if !db.begin_immediate() { return false }
    if idx <= load_snapshot_idx(db) {
        let _ = db.rollback()
        return false
    }
    var sb = StringBuilder.new()
    sb.push_str("INSERT INTO gmodu_raft_log(term,idx,cmd) VALUES(")
    sb.push_str(str.from_i64(term))
    sb.push_str(",")
    sb.push_str(str.from_i64(idx))
    sb.push_str(",")
    sb.push_str(sql_quote(cmd))
    sb.push_str(")")
    if !db.exec(sb.finish()) {
        let _ = db.rollback()
        return false
    }
    db.commit()
}

/// Number of live (not yet compacted) log entries.
pub fn log_len(mut db: Sqlite) -> i64 {
    if !db.has_table("gmodu_raft_log") { return 0 }
    db.row_count("gmodu_raft_log")
}

/// Highest log index still stored, or 0 when no entries remain.
pub fn last_log_index(mut db: Sqlite) -> i64 {
    if !db.has_table("gmodu_raft_log") { return 0 }
    db.query_i64_or("SELECT COALESCE(MAX(idx), 0) FROM gmodu_raft_log", 0)
}

/// Returns up to `limit` entries with `idx >= from_idx` in ascending index order.
pub fn load_entries(mut db: Sqlite, from_idx: i64, limit: i64) -> Vec[LogEntry] {
    var out = Vec[LogEntry].new()
    if limit <= 0 || !db.has_table("gmodu_raft_log") { return out }
    var sb = StringBuilder.new()
    sb.push_str("SELECT term,idx,cmd FROM gmodu_raft_log WHERE idx >= ")
    sb.push_str(str.from_i64(from_idx))
    sb.push_str(" ORDER BY idx ASC LIMIT ")
    sb.push_str(str.from_i64(limit))
    let rows = db.query(sb.finish())
    if !db.ok() { return out }
    var i: i64 = 0
    while i < rows.len() {
        out.push(LogEntry {
            term: rows.i64(i, 0),
            index: rows.i64(i, 1),
            cmd: rows.str(i, 2),
        })
        i += 1
    }
    out
}

/// Rebuilds a `RaftNode` from persisted meta and log entries.
///
/// Recovery boundary under a real network: SQLite stores only term, voted_for,
/// commit_index, snapshot_idx, uncompacted log entries and the snapshot state.
/// Peers, joint-consensus membership, leader_id and peer match indices are not
/// persisted here. A multi-node caller must reload peers from cluster config,
/// keep the restored node as a follower, and let RequestVote/AppendEntries
/// resolve higher terms and log consistency before any new election; a lagging
/// follower must install `load_snapshot` from the leader before serving.
/// For a single-node cluster (quorum <= 1) no peer handshake is needed, so the
/// restored node becomes leader directly with its persisted term (equivalent
/// to `start_election()` without incrementing or rolling back the term).
pub fn restore_node(mut db: Sqlite, id: str) -> raft.RaftNode {
    let peers = StrVec.new()
    var node = RaftNode.new(id, peers)
    node.term = load_term(db)
    node.voted_for = load_voted_for(db)
    node.commit_index = load_commit_index(db)
    node.last_applied = node.commit_index
    let snap_idx = load_snapshot_idx(db)
    let last_idx = last_log_index(db)
    if last_idx > snap_idx {
        node.log = load_entries(db, snap_idx + 1, last_idx - snap_idx)
    }
    if node.quorum() <= 1 {
        node.role = ROLE_LEADER
        node.leader_id = copy_str(node.id)
        if str.len(node.voted_for) == 0 {
            node.voted_for = copy_str(node.id)
        }
    } else {
        node.role = ROLE_FOLLOWER
        node.leader_id = ""
    }
    node
}

/// Atomically stores the state snapshot as of `upto_idx`, advances
/// `snapshot_idx` and deletes all log entries at or before `upto_idx`.
pub fn write_snapshot(mut db: Sqlite, upto_idx: i64, state: str, now_sec: i64) -> bool {
    if upto_idx < 0 { return false }
    if !db.begin_immediate() { return false }
    if upto_idx < load_snapshot_idx(db) {
        let _ = db.rollback()
        return false
    }
    var sb = StringBuilder.new()
    sb.push_str("INSERT INTO gmodu_raft_snapshot(id,upto_idx,state,created_at) VALUES(1,")
    sb.push_str(str.from_i64(upto_idx))
    sb.push_str(",")
    sb.push_str(sql_quote(state))
    sb.push_str(",")
    sb.push_str(str.from_i64(now_sec))
    sb.push_str(") ON CONFLICT(id) DO UPDATE SET upto_idx=excluded.upto_idx,state=excluded.state,created_at=excluded.created_at")
    if !db.exec(sb.finish()) {
        let _ = db.rollback()
        return false
    }
    if !db.exec(meta_upsert_sql("snapshot_idx", str.from_i64(upto_idx))) {
        let _ = db.rollback()
        return false
    }
    let del = "DELETE FROM gmodu_raft_log WHERE idx <= " + str.from_i64(upto_idx)
    if !db.exec(del) {
        let _ = db.rollback()
        return false
    }
    db.commit()
}

/// Returns the stored snapshot state text, or "" when no snapshot exists.
pub fn load_snapshot(mut db: Sqlite) -> str {
    if !db.has_table("gmodu_raft_snapshot") { return "" }
    let rows = db.query("SELECT state FROM gmodu_raft_snapshot WHERE id = 1")
    if !db.ok() || rows.len() == 0 { return "" }
    rows.str(0, 0)
}

/// Summarizes persisted Raft storage as compact JSON.
pub fn stats_json(mut db: Sqlite) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("term", load_term(db))
    jb.kv_i64("commit_index", load_commit_index(db))
    jb.kv_i64("snapshot_idx", load_snapshot_idx(db))
    jb.kv_i64("log_entries", log_len(db))
    jb.end_obj()
    jb.finish()
}
