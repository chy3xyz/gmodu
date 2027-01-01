//! Regression tests for the durable SQLite Raft log, metadata and snapshot store.
//!
//! Covers atomic meta UPSERTs and literal escaping, ordered log append/read,
//! snapshot compaction with stale-entry rejection, `restore_node` state
//! reconstruction including `to_bytes`/`from_bytes` process-restart simulation,
//! and `stats_json` reporting.

use std.str
use std.sqlite.{Sqlite}
use runtime.raft.{ROLE_LEADER}
use runtime.raft_store.{ensure_raft_tables, persist_meta, load_term, load_voted_for, load_commit_index, load_snapshot_idx, persist_entry, log_len, last_log_index, load_entries, restore_node, write_snapshot, load_snapshot, stats_json}

test "raft meta persists atomically and quotes hostile literals" {
    var db = Sqlite.open_memory()
    assert ensure_raft_tables(db)
    assert ensure_raft_tables(db)
    assert db.has_table("gmodu_raft_log")
    assert db.has_table("gmodu_raft_meta")
    assert db.has_table("gmodu_raft_snapshot")
    assert load_term(db) == 0
    assert str.eq(load_voted_for(db), "")
    assert load_commit_index(db) == 0
    assert load_snapshot_idx(db) == 0

    let hostile = "n'o'de'); DROP TABLE gmodu_raft_meta; --"
    assert persist_meta(db, 3, hostile, 11, 2)
    assert load_term(db) == 3
    assert str.eq(load_voted_for(db), hostile)
    assert load_commit_index(db) == 11
    assert load_snapshot_idx(db) == 2
    assert db.has_table("gmodu_raft_meta")
    assert db.row_count("gmodu_raft_meta") == 4

    assert persist_meta(db, 9, "solo", 20, 4)
    assert load_term(db) == 9
    assert str.eq(load_voted_for(db), "solo")
    assert load_commit_index(db) == 20
    assert load_snapshot_idx(db) == 4
    assert db.row_count("gmodu_raft_meta") == 4
}

test "raft log append preserves ascending order and respects bounds" {
    var db = Sqlite.open_memory()
    assert !persist_entry(db, 1, 1, "before_tables")
    assert ensure_raft_tables(db)

    assert persist_entry(db, 1, 1, "set:a=1")
    assert persist_entry(db, 1, 2, "set:b=o'brien")
    assert persist_entry(db, 2, 3, "x'); DROP TABLE gmodu_raft_log; --")
    assert persist_entry(db, 2, 4, "set:d=4")
    assert log_len(db) == 4
    assert last_log_index(db) == 4

    // Duplicate and invalid indices are refused by PK / precondition.
    assert !persist_entry(db, 2, 3, "duplicate")
    assert !persist_entry(db, 1, 0, "zero_idx")
    assert !persist_entry(db, 1, -1, "negative_idx")
    assert log_len(db) == 4

    let all = load_entries(db, 1, 10)
    assert all.len() == 4
    assert all[0].term == 1
    assert all[0].index == 1
    assert str.eq(all[0].cmd, "set:a=1")
    assert all[1].index == 2
    assert str.eq(all[1].cmd, "set:b=o'brien")
    assert all[2].term == 2
    assert all[2].index == 3
    assert str.contains(all[2].cmd, "DROP TABLE gmodu_raft_log")
    assert all[3].index == 4
    assert str.eq(all[3].cmd, "set:d=4")

    let tail = load_entries(db, 3, 2)
    assert tail.len() == 2
    assert tail[0].index == 3
    assert tail[1].index == 4
    assert load_entries(db, 1, 2).len() == 2
    assert load_entries(db, 1, 0).len() == 0
    assert load_entries(db, 99, 10).len() == 0
    assert db.has_table("gmodu_raft_log")
}

test "snapshot compacts log and rejects stale entries" {
    var db = Sqlite.open_memory()
    assert ensure_raft_tables(db)
    assert str.eq(load_snapshot(db), "")
    assert persist_meta(db, 4, "n1", 6, 0)
    var i: i64 = 1
    while i <= 6 {
        assert persist_entry(db, 4, i, "cmd:" + str.from_i64(i))
        i += 1
    }
    assert log_len(db) == 6

    let state = "balance:o'brien=42"
    assert write_snapshot(db, 4, state, 1700000000)
    assert str.eq(load_snapshot(db), state)
    assert load_snapshot_idx(db) == 4
    assert log_len(db) == 2
    assert last_log_index(db) == 6
    assert db.row_count("gmodu_raft_snapshot") == 1
    let rows = db.query("SELECT upto_idx,created_at FROM gmodu_raft_snapshot WHERE id = 1")
    assert rows.len() == 1
    assert rows.i64(0, 0) == 4
    assert rows.i64(0, 1) == 1700000000

    let remaining = load_entries(db, 1, 20)
    assert remaining.len() == 2
    assert remaining[0].index == 5
    assert str.eq(remaining[0].cmd, "cmd:5")
    assert remaining[1].index == 6

    // Stale indices at or below snapshot_idx must never re-enter the log.
    assert !persist_entry(db, 4, 4, "stale_snapshot_idx")
    assert !persist_entry(db, 4, 1, "stale_old_idx")
    assert log_len(db) == 2
    assert persist_entry(db, 5, 7, "cmd:7")
    assert log_len(db) == 3
    assert load_entries(db, 5, 10).len() == 3

    // Snapshot cannot regress; advancing replaces the single snapshot row.
    assert !write_snapshot(db, 3, "old", 1700000001)
    assert str.eq(load_snapshot(db), state)
    assert write_snapshot(db, 7, "advanced", 1700000002)
    assert str.eq(load_snapshot(db), "advanced")
    assert load_snapshot_idx(db) == 7
    assert log_len(db) == 0
    assert db.row_count("gmodu_raft_snapshot") == 1
    assert !write_snapshot(db, -1, "bad", 0)
}

test "restore_node reconstructs term log and commit across restart" {
    var db = Sqlite.open_memory()
    assert ensure_raft_tables(db)
    assert persist_meta(db, 7, "solo", 5, 0)
    assert persist_entry(db, 5, 1, "k1:v1")
    assert persist_entry(db, 6, 2, "k2:v2")
    assert persist_entry(db, 7, 3, "k3:v3")
    assert persist_entry(db, 7, 4, "k4:v4")
    assert persist_entry(db, 7, 5, "k5:v5")
    assert persist_entry(db, 7, 6, "k6:o'brien")

    var before = restore_node(db, "solo")
    assert before.term == 7
    assert str.eq(before.voted_for, "solo")
    assert str.eq(before.role, ROLE_LEADER)
    assert str.eq(before.leader_id, "solo")
    assert before.commit_index == 5
    assert before.last_applied == 5
    assert before.log.len() == 6
    assert before.log[0].index == 1
    assert before.log[0].term == 5
    assert str.eq(before.log[0].cmd, "k1:v1")
    assert before.log[5].index == 6
    assert str.eq(before.log[5].cmd, "k6:o'brien")

    // Byte-image transfer simulates a fresh process reopening the DB file.
    let image = db.to_bytes()
    assert image.len() > 0
    var restarted = Sqlite.from_bytes(image)
    assert restarted.is_valid()
    var recovered = restore_node(restarted, "solo")
    assert recovered.term == 7
    assert str.eq(recovered.voted_for, "solo")
    assert str.eq(recovered.role, ROLE_LEADER)
    assert recovered.commit_index == 5
    assert recovered.last_applied == 5
    assert recovered.log.len() == 6
    assert str.eq(recovered.log[2].cmd, "k3:v3")
    assert recovered.append_entry(7, "after_restart")
    assert recovered.log.len() == 7
    assert recovered.log[6].index == 7

    // Snapshot + compaction also survives a second restart.
    assert write_snapshot(restarted, 4, "state@4", 12345)
    assert persist_entry(restarted, 7, 7, "k7:v7")
    var second = Sqlite.from_bytes(restarted.to_bytes())
    var after_snap = restore_node(second, "solo")
    assert after_snap.term == 7
    assert after_snap.commit_index == 5
    assert str.eq(load_snapshot(second), "state@4")
    assert after_snap.log.len() == 3
    assert after_snap.log[0].index == 5
    assert after_snap.log[2].index == 7
}

test "restore_node on empty store starts at term zero and stats_json tracks writes" {
    var db = Sqlite.open_memory()
    let s0 = stats_json(db)
    assert str.contains(s0, "\"term\":0")
    assert str.contains(s0, "\"commit_index\":0")
    assert str.contains(s0, "\"snapshot_idx\":0")
    assert str.contains(s0, "\"log_entries\":0")

    var fresh = restore_node(db, "solo")
    assert fresh.term == 0
    assert fresh.commit_index == 0
    assert fresh.log.len() == 0
    assert str.eq(fresh.role, ROLE_LEADER)

    assert ensure_raft_tables(db)
    assert persist_meta(db, 5, "n1", 3, 0)
    assert persist_entry(db, 4, 1, "a")
    assert persist_entry(db, 5, 2, "b")
    assert persist_entry(db, 5, 3, "c")
    let s1 = stats_json(db)
    assert str.contains(s1, "\"term\":5")
    assert str.contains(s1, "\"commit_index\":3")
    assert str.contains(s1, "\"snapshot_idx\":0")
    assert str.contains(s1, "\"log_entries\":3")

    assert write_snapshot(db, 2, "a,b", 999)
    let s2 = stats_json(db)
    assert str.contains(s2, "\"snapshot_idx\":2")
    assert str.contains(s2, "\"log_entries\":1")
    assert str.eq(load_voted_for(db), "n1")
    assert load_snapshot_idx(db) == 2
}
