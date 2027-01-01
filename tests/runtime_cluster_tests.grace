// ClusterView read-side routing, quorum, membership and lease distributed locks.

use std.str
use runtime.cluster.{ClusterView, Member}
use runtime.dlock.{LockManager}

test "select_read is deterministic FNV-1a minimum and follows health changes" {
    var cv = ClusterView.new("n1")
    cv.add(Member.new("n1", "10.0.0.1:9000", 2))
    cv.add(Member.new("n2", "10.0.0.2:9000", 1))
    cv.add(Member.new("n3", "10.0.0.3:9000", 5))
    assert str.eq(cv.select_read("order:42"), "n1")
    assert str.eq(cv.select_read("order:42"), cv.select_read("order:42"))
    assert str.eq(cv.select_read("user:7"), "n1")

    // Load does not override the hash preference.
    assert cv.set_load("n1", 999)
    assert str.eq(cv.select_read("order:42"), "n1")

    // Unhealthy nodes are excluded from routing.
    assert cv.mark_healthy("n1", false)
    assert str.eq(cv.select_read("order:42"), "n3")
    assert !cv.mark_healthy("missing", false)
    assert !cv.set_load("missing", 1)
    assert cv.mark_healthy("n2", false)
    assert cv.mark_healthy("n3", false)
    assert str.eq(cv.select_read("order:42"), "")
}

test "quorum and healthy_count track health and empty view fails closed" {
    var cv = ClusterView.new("local")
    assert cv.healthy_count() == 0
    assert cv.quorum() == 1
    assert !cv.has_quorum()
    assert str.eq(cv.select_read("k"), "")

    cv.add(Member.new("a", "a:1", 0))
    assert cv.healthy_count() == 1
    assert cv.quorum() == 1
    assert cv.has_quorum()

    cv.add(Member.new("b", "b:1", 0))
    cv.add(Member.new("c", "c:1", 0))
    assert cv.healthy_count() == 3
    assert cv.quorum() == 2
    assert cv.has_quorum()

    assert cv.mark_healthy("b", false)
    assert cv.healthy_count() == 2
    assert cv.quorum() == 2
    assert cv.has_quorum()
    assert cv.mark_healthy("c", false)
    assert cv.healthy_count() == 1
    assert cv.quorum() == 1
    assert cv.has_quorum()
    assert cv.mark_healthy("a", false)
    assert cv.healthy_count() == 0
    assert !cv.has_quorum()
    assert str.contains(cv.stats_json(), "\"has_quorum\":false")
}

test "member add, find, remove and epoch metadata" {
    var cv = ClusterView.new("node-a")
    cv.add(Member.new("node-a", "127.0.0.1:9000", 10))
    cv.add(Member.new("node-b", "127.0.0.1:9001", 20))
    cv.add(Member.new("node-c", "127.0.0.1:9002", 30))
    assert cv.members.len() == 3
    assert cv.find("node-a") == 0
    assert cv.find("node-b") == 1
    assert cv.find("node-c") == 2
    assert cv.find("node-z") == -1
    assert cv.epoch == 0
    cv.bump_epoch()
    cv.bump_epoch()
    assert cv.epoch == 2

    assert cv.remove("node-b")
    assert !cv.remove("node-b")
    assert cv.members.len() == 2
    assert cv.find("node-b") == -1
    assert cv.find("node-c") == 1
    assert str.eq(cv.members[1].id, "node-c")
    assert str.eq(cv.members[1].addr, "127.0.0.1:9002")
    assert str.contains(cv.stats_json(), "\"epoch\":2")
    assert str.contains(cv.stats_json(), "\"members\":2")
    assert str.contains(cv.stats_json(), "\"routing\":\"fnv1a_least\"")
}

test "acquire handles reentrancy, conflict and expired takeover with fencing" {
    var lm = LockManager.new(4)
    let t1 = lm.acquire("orders", "worker-a", 100, 1000)
    assert t1 == 1
    assert lm.fence("orders", t1)
    assert !lm.fence("orders", 0)
    assert !lm.fence("other", t1)

    // Same holder re-enters and keeps the original token.
    assert lm.acquire("orders", "worker-a", 100, 1050) == t1
    // Another holder is rejected while the lease is live.
    assert lm.acquire("orders", "worker-b", 100, 1050) == 0
    assert lm.fence("orders", t1)

    // At 1100ms the lease has expired; takeover mints a fresh token.
    let t2 = lm.acquire("orders", "worker-b", 100, 1100)
    assert t2 > t1
    assert !lm.fence("orders", t1)
    assert lm.fence("orders", t2)
    assert lm.acquire("orders", "worker-a", 100, 1150) == 0
    assert str.contains(lm.stats_json(), "\"next_token\":3")
}

test "renew and release enforce exact token ownership" {
    var lm = LockManager.new(2)
    let t1 = lm.acquire("ledger", "holder-1", 100, 500)
    assert t1 == 1
    assert !lm.renew("ledger", t1 + 1, 100, 550)
    assert !lm.renew("ledger", 0, 100, 550)
    assert !lm.renew("missing", t1, 100, 550)
    assert lm.renew("ledger", t1, 100, 550)

    // Stale token cannot renew or release after takeover.
    let t2 = lm.acquire("ledger", "holder-2", 100, 651)
    assert t2 == 2
    assert !lm.renew("ledger", t1, 100, 651)
    assert !lm.release("ledger", t1)
    assert lm.fence("ledger", t2)
    assert lm.release("ledger", t2)
    assert !lm.release("ledger", t2)
    assert !lm.fence("ledger", t2)

    let t3 = lm.acquire("ledger", "holder-3", 100, 700)
    assert t3 > t2
    assert lm.renew("ledger", t3, 100, 750)
    assert lm.release("ledger", t3)
}

test "capacity bound rejects overflow and reclaims released slots" {
    var lm = LockManager.new(2)
    assert lm.acquire("t1", "h1", 100, 0) == 1
    assert lm.acquire("t2", "h2", 100, 0) == 2
    assert lm.acquire("t3", "h3", 100, 0) == 0
    assert lm.rejected == 1
    assert str.contains(lm.stats_json(), "\"active\":2")
    assert str.contains(lm.stats_json(), "\"rejected\":1")

    // Expired takeover replaces an existing slot, so capacity is not consumed.
    assert lm.acquire("t1", "h9", 100, 100) == 3
    assert lm.rejected == 1
    assert lm.fence("t1", 3)
    assert !lm.fence("t1", 1)

    assert lm.release("t2", 2)
    assert lm.acquire("t3", "h3", 100, 100) == 4
    assert lm.rejected == 1
    assert str.contains(lm.stats_json(), "\"active\":2")
}
