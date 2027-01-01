// Bounded mailbox worker and supervision budget.

use std.str
use runtime.worker.{WorkerMailbox}

static mut g_handled: StrVec = 0

fn consume_msg(msg: str) -> i64 {
    g_handled.push(msg)
    0
}

test "mailbox is FIFO and rejects when full" {
    var mb = WorkerMailbox.new(2)
    assert mb.send("a")
    assert mb.send("b")
    assert !mb.send("c")
    assert mb.rejected == 1
    assert mb.pending() == 2
    assert str.eq(mb.recv(), "a")
    assert str.eq(mb.recv(), "b")
    assert str.eq(mb.recv(), "")
    assert mb.processed == 2
    assert mb.pending() == 0
}

test "mailbox step dispatches to handler" {
    g_handled = StrVec.new()
    var mb = WorkerMailbox.new(4)
    assert mb.send("m1")
    assert mb.send("m2")
    assert mb.step(consume_msg)
    assert mb.step(consume_msg)
    assert !mb.step(consume_msg)
    assert g_handled.len() == 2
    assert str.eq(g_handled.get(0), "m1")
}

test "supervision enforces restart budget and drains queue" {
    var mb = WorkerMailbox.new(2)
    assert mb.send("poison")
    assert mb.supervise(1, false)
    assert mb.restarts == 0
    assert mb.supervise(1, true)
    assert mb.restarts == 1
    assert mb.pending() == 0
    assert !mb.supervise(1, true)
    assert str.contains(mb.stats_json(), "\"restarts\":1")
}
