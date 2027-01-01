//! Regression tests for durable SQLite lease locks and AI approvals.
//!
//! Covers acquire/conflict/reentrancy, expiry takeover, fencing, token-checked
//! release, approval grant/expiry/revoke, SQL literal escaping, and byte-image
//! restart persistence proving state survives a new `Sqlite` instance.

use std.str
use std.sqlite.{Sqlite}
use data.durable_state.{ensure_tables, acquire_lease, fence_lease, release_lease, grant_approval, approval_valid, revoke_approval, stats_json}

test "durable lease acquire conflict and same holder reentry" {
    var db = Sqlite.open_memory()
    assert ensure_tables(db)
    assert ensure_tables(db)

    let tok = acquire_lease(db, "worker", "node-a", 1000, 100)
    assert tok > 0
    assert acquire_lease(db, "worker", "node-a", 1000, 200) == tok
    assert acquire_lease(db, "worker", "node-b", 1000, 200) == 0
    assert str.eq(db.query("SELECT holder FROM gmodu_leases WHERE name = 'worker'").str(0, 0), "node-a")
    assert str.contains(stats_json(db), "\"leases\":1")
    assert str.contains(stats_json(db), "\"approvals\":0")
}

test "durable lease expiry takeover bumps fencing token" {
    var db = Sqlite.open_memory()
    assert ensure_tables(db)

    let first = acquire_lease(db, "job", "node-a", 100, 1000)
    assert first == 1
    assert fence_lease(db, "job", first, 1099)
    assert !fence_lease(db, "job", first, 1100)
    assert !fence_lease(db, "job", first + 1, 1050)

    let second = acquire_lease(db, "job", "node-b", 100, 1100)
    assert second > first
    assert !fence_lease(db, "job", first, 1100)
    assert fence_lease(db, "job", second, 1100)
    assert acquire_lease(db, "job", "node-a", 100, 1101) == 0
    assert db.row_count("gmodu_leases") == 1
}

test "durable lease release validates fencing token" {
    var db = Sqlite.open_memory()
    assert ensure_tables(db)

    let tok = acquire_lease(db, "lock-a", "node-a", 500, 10)
    assert tok > 0
    assert !release_lease(db, "lock-a", 0)
    assert !release_lease(db, "lock-a", tok + 1)
    assert !release_lease(db, "lock-b", tok)
    assert fence_lease(db, "lock-a", tok, 20)

    assert release_lease(db, "lock-a", tok)
    assert !release_lease(db, "lock-a", tok)
    assert !fence_lease(db, "lock-a", tok, 20)
    assert db.row_count("gmodu_leases") == 0

    let fresh = acquire_lease(db, "lock-a", "node-b", 500, 20)
    assert fresh > 0
    assert fence_lease(db, "lock-a", fresh, 30)
}

test "durable approvals grant validity expiry and revoke" {
    var db = Sqlite.open_memory()
    assert ensure_tables(db)

    assert !approval_valid(db, "missing", 100)
    assert grant_approval(db, "p1", "shell.exec", "destructive", "o'brien", 2000, 1000)
    assert approval_valid(db, "p1", 1999)
    assert !approval_valid(db, "p1", 2000)
    let rows = db.query("SELECT tool,risk,target,expires_at,created_at FROM gmodu_approvals WHERE id = 'p1'")
    assert rows.len() == 1
    assert str.eq(rows.str(0, 0), "shell.exec")
    assert str.eq(rows.str(0, 1), "destructive")
    assert str.eq(rows.str(0, 2), "o'brien")
    assert rows.i64(0, 3) == 2000
    assert rows.i64(0, 4) == 1000
    assert str.contains(stats_json(db), "\"approvals\":1")

    assert grant_approval(db, "p1", "db.drop", "write", "main", 5000, 1500)
    assert db.row_count("gmodu_approvals") == 1
    assert approval_valid(db, "p1", 4999)
    assert !approval_valid(db, "p1", 5000)

    assert revoke_approval(db, "p1")
    assert !revoke_approval(db, "p1")
    assert !approval_valid(db, "p1", 2000)
    assert str.contains(stats_json(db), "\"approvals\":0")
}

test "restart via to_bytes and from_bytes preserves leases and approvals" {
    var first = Sqlite.open_memory()
    assert ensure_tables(first)
    let tok = acquire_lease(first, "critical", "instance-1", 60000, 10000)
    assert tok > 0
    assert grant_approval(first, "p-restart", "shell.exec", "destructive", "prod", 90000, 10000)

    let image = first.to_bytes()
    assert image.len() > 0
    var restarted = Sqlite.from_bytes(image)
    assert restarted.is_valid()

    assert fence_lease(restarted, "critical", tok, 10001)
    assert acquire_lease(restarted, "critical", "instance-2", 60000, 10001) == 0
    assert approval_valid(restarted, "p-restart", 10001)
    assert !approval_valid(restarted, "p-restart", 90000)
    assert str.contains(stats_json(restarted), "\"leases\":1")
    assert str.contains(stats_json(restarted), "\"approvals\":1")

    // Mutations on the restarted instance persist through another restart.
    let taken = acquire_lease(restarted, "critical", "instance-2", 60000, 70000)
    assert taken > tok
    assert !fence_lease(restarted, "critical", tok, 70001)
    assert fence_lease(restarted, "critical", taken, 70001)
    assert !release_lease(restarted, "critical", tok)
    assert release_lease(restarted, "critical", taken)
    assert !fence_lease(restarted, "critical", taken, 70002)
    assert revoke_approval(restarted, "p-restart")
    assert !approval_valid(restarted, "p-restart", 70002)
    // The original instance keeps its own independent snapshot of the same state.
    assert fence_lease(first, "critical", tok, 10001)
    assert approval_valid(first, "p-restart", 10001)
    var again = Sqlite.from_bytes(restarted.to_bytes())
    assert !fence_lease(again, "critical", taken, 70002)
    assert !approval_valid(again, "p-restart", 70002)
    assert str.contains(stats_json(again), "\"leases\":0")
    assert str.contains(stats_json(again), "\"approvals\":0")
}

test "durable state quotes literals and fails closed without tables" {
    var db = Sqlite.open_memory()
    assert acquire_lease(db, "x", "node", 100, 0) == 0
    assert !fence_lease(db, "x", 1, 0)
    assert !release_lease(db, "x", 1)
    assert !grant_approval(db, "p", "tool", "write", "target", 10, 0)
    assert !approval_valid(db, "p", 0)
    assert !revoke_approval(db, "p")
    assert str.contains(stats_json(db), "\"leases\":0")
    assert str.contains(stats_json(db), "\"approvals\":0")

    assert ensure_tables(db)
    let hostile = "x'); DROP TABLE gmodu_leases; --"
    let tok = acquire_lease(db, hostile, "o'brien", 100, 1)
    assert tok > 0
    assert db.has_table("gmodu_leases")
    assert fence_lease(db, hostile, tok, 2)
    assert acquire_lease(db, hostile, "other", 100, 2) == 0
    assert release_lease(db, hostile, tok)
    assert db.row_count("gmodu_leases") == 0
}
