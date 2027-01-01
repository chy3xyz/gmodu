// Supervisor restart policies, bounded HotBus and exclusive WorkerPool.

use std.str
use runtime.supervisor.{Supervisor, POLICY_ONE_FOR_ONE, POLICY_ONE_FOR_ALL, POLICY_REST_FOR_ONE}
use runtime.hotbus.{HotBus}
use runtime.pool.{WorkerPool}

static mut g_drained: StrVec = 0

fn drain_ok(msg: str) -> i64 {
    g_drained.push(msg)
    0
}

fn drain_fail(msg: str) -> i64 {
    g_drained.push(msg)
    -1
}

test "one_for_one restarts only the failed child" {
    var sup = Supervisor.new(POLICY_ONE_FOR_ONE, 3)
    sup.add("api")
    sup.add("auth")
    sup.add("db")
    assert sup.children.len() == 3
    assert sup.find("auth") == 1
    assert sup.find("ghost") == -1
    assert sup.on_failure("auth")
    assert sup.children[0].restarts == 0
    assert sup.children[1].restarts == 1
    assert sup.children[2].restarts == 0
    assert sup.total_restarts == 1
    assert !sup.stopped
    assert str.contains(sup.stats_json(), "\"total_restarts\":1")
}

test "one_for_all restarts every registered child" {
    var sup = Supervisor.new(POLICY_ONE_FOR_ALL, 9)
    sup.add("a")
    sup.add("b")
    sup.add("c")
    assert sup.on_failure("b")
    assert sup.children[0].restarts == 1
    assert sup.children[1].restarts == 1
    assert sup.children[2].restarts == 1
    assert sup.total_restarts == 3
    assert str.contains(sup.stats_json(), "\"policy\":\"one_for_all\"")
}

test "rest_for_one restarts the failed child and its successors" {
    var sup = Supervisor.new(POLICY_REST_FOR_ONE, 9)
    sup.add("a")
    sup.add("b")
    sup.add("c")
    assert sup.on_failure("b")
    assert sup.children[0].restarts == 0
    assert sup.children[1].restarts == 1
    assert sup.children[2].restarts == 1
    assert sup.total_restarts == 2
    assert sup.on_failure("c")
    assert sup.children[0].restarts == 0
    assert sup.children[1].restarts == 1
    assert sup.children[2].restarts == 2
    assert sup.total_restarts == 3
}

test "supervisor stops fail-closed when restart budget is exhausted" {
    var sup = Supervisor.new(POLICY_ONE_FOR_ONE, 2)
    sup.add("a")
    sup.add("b")
    assert !sup.on_failure("ghost")
    assert sup.total_restarts == 0
    assert sup.on_failure("a")
    assert sup.on_failure("b")
    assert !sup.on_failure("a")
    assert sup.stopped
    assert sup.total_restarts == 2
    assert !sup.on_failure("b")
    assert str.contains(sup.stats_json(), "\"stopped\":true")

    var all = Supervisor.new(POLICY_ONE_FOR_ALL, 1)
    all.add("x")
    all.add("y")
    assert !all.on_failure("x")
    assert all.stopped
    assert all.total_restarts == 0
    assert all.children[0].restarts == 0
    assert all.children[1].restarts == 0
}

test "hotbus is bounded and drains messages in order" {
    g_drained = StrVec.new()
    var bus = HotBus.new(3)
    assert bus.publish("m1")
    assert bus.publish("m2")
    assert bus.publish("m3")
    assert !bus.publish("m4")
    assert bus.dropped == 1
    assert bus.pending() == 3
    assert bus.drain(drain_ok) == 3
    assert g_drained.len() == 3
    assert str.eq(g_drained.get(0), "m1")
    assert str.eq(g_drained.get(1), "m2")
    assert str.eq(g_drained.get(2), "m3")
    assert bus.pending() == 0
    assert str.contains(bus.stats_json(), "\"dropped\":1")
    assert bus.publish("m5")
    assert bus.pending() == 1

    g_drained.clear()
    assert bus.drain(drain_fail) == 1
    assert g_drained.len() == 1
    assert bus.pending() == 0
}

test "worker pool dispatches FIFO across workers and rejects when full" {
    var pool = WorkerPool.new(2, 3)
    assert str.eq(pool.next(0), "")
    assert str.eq(pool.next(-1), "")
    assert str.eq(pool.next(2), "")
    assert pool.processed == 0
    assert pool.submit("t1")
    assert pool.submit("t2")
    assert pool.submit("t3")
    assert !pool.submit("t4")
    assert pool.rejected == 1
    assert str.eq(pool.next(0), "t1")
    assert str.eq(pool.next(1), "t2")
    assert pool.submit("t4")
    assert str.eq(pool.next(0), "t3")
    assert str.eq(pool.next(1), "t4")
    assert str.eq(pool.next(1), "")
    assert pool.processed == 4
    assert str.contains(pool.stats_json(), "\"rejected\":1")
}
