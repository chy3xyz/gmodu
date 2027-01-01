// Singleflight coalescing, retry backoff, bounded retries and dead-lettering.

use std.str
use std.sqlite.{Sqlite}
use core.eventbus.{EventBus, Event}
use data.singleflight.{Singleflight}
use data.retry.{RetryPolicy, RetryReport, should_retry, backoff_ms, drain_with_policy}
use data.outbox

static mut g_events: StrVec = 0

fn on_event(ev: Event) {
    g_events.push(ev.key + "=" + ev.payload)
}

test "singleflight coalesces in-flight callers and caches success only" {
    var sf = Singleflight.new(4)
    let owner = sf.begin("k")
    assert owner.owner
    assert str.len(owner.err) == 0

    let joined = sf.begin("k")
    assert !joined.owner
    assert str.len(joined.err) == 0
    assert str.len(joined.value) == 0

    sf.finish("k", "v1", "")
    assert str.eq(sf.get("k"), "v1")
    assert str.contains(sf.stats_json(), "\"coalesced\":1")
    assert str.contains(sf.stats_json(), "\"inflight\":0")

    let again = sf.begin("k")
    assert again.owner
    sf.finish("k", "", "compute_failed")
    assert str.eq(sf.get("k"), "v1")
    assert str.contains(sf.stats_json(), "\"inflight\":0")
}

test "singleflight rejects overflow and releases capacity on finish" {
    var sf = Singleflight.new(2)
    assert sf.begin("a").owner
    assert sf.begin("b").owner
    let overflow = sf.begin("c")
    assert overflow.owner
    assert str.eq(overflow.err, "capacity_exceeded")
    assert str.contains(sf.stats_json(), "\"rejected\":1")

    sf.finish("a", "va", "")
    assert str.eq(sf.get("a"), "va")
    let admitted = sf.begin("c")
    assert admitted.owner
    assert str.len(admitted.err) == 0
    assert str.contains(sf.stats_json(), "\"inflight\":2")
    sf.finish("c", "vc", "")
    sf.finish("b", "vb", "")
    assert str.eq(sf.get("c"), "vc")
    // Bounded value cache: with capacity 2, a third distinct value is not cached.
    assert str.len(sf.get("b")) == 0
}

test "retry backoff is exponential deterministic clamped and overflow-safe" {
    let policy = RetryPolicy.new(3, 100, 1000)
    assert should_retry(policy, 1)
    assert should_retry(policy, 2)
    assert !should_retry(policy, 3)
    assert backoff_ms(policy, 0) == 100
    assert backoff_ms(policy, 1) == 200
    assert backoff_ms(policy, 2) == 400
    assert backoff_ms(policy, 3) == 800
    assert backoff_ms(policy, 4) == 1000
    assert backoff_ms(policy, 25) == 1000
    assert backoff_ms(policy, -5) == 100
    let huge = RetryPolicy.new(5, 4000000000000000000, 8000000000000000000)
    assert backoff_ms(huge, 20) == 8000000000000000000
}

test "drain_with_policy delivers and retains retryable rows" {
    var db = Sqlite.open_memory()
    assert outbox.enqueue(db, "item.created", "1", "alpha")
    assert outbox.enqueue(db, "item.created", "2", "beta")
    assert outbox.enqueue(db, "item.created", "3", "gamma")
    g_events = StrVec.new()
    var bus = EventBus.new(1)
    bus.on("item.created", on_event)

    let policy = RetryPolicy.new(3, 10, 100)
    let first = drain_with_policy(db, bus, 10, policy, 1000)
    assert first.delivered == 1
    assert first.retried == 2
    assert first.dead_lettered == 0
    assert outbox.pending_count(db) == 2
    assert db.query_i64_or("SELECT attempts FROM gmodu_outbox WHERE event_key = '2'", -1) == 1

    var bus2 = EventBus.new(2)
    bus2.on("item.created", on_event)
    let second = drain_with_policy(db, bus2, 10, policy, 2000)
    assert second.delivered == 2
    assert second.retried == 0
    assert second.dead_lettered == 0
    assert outbox.pending_count(db) == 0
    assert g_events.len() == 3
}

test "drain_with_policy moves exhausted rows to dead letter" {
    var db = Sqlite.open_memory()
    assert outbox.enqueue(db, "item.created", "9", "o'brien")
    var bus = EventBus.new(0)
    let policy = RetryPolicy.new(2, 10, 100)

    let first = drain_with_policy(db, bus, 10, policy, 12345)
    assert first.delivered == 0
    assert first.retried == 1
    assert first.dead_lettered == 0
    assert outbox.pending_count(db) == 1

    let second = drain_with_policy(db, bus, 10, policy, 12346)
    assert second.delivered == 0
    assert second.retried == 0
    assert second.dead_lettered == 1
    assert outbox.pending_count(db) == 0
    assert db.has_table("gmodu_dead_letter")
    assert db.row_count("gmodu_dead_letter") == 1
    assert db.query_i64_or("SELECT attempts FROM gmodu_dead_letter", -1) == 2
    assert db.query_i64_or("SELECT dead_at FROM gmodu_dead_letter", -1) == 12346
    let dead_rows = db.query("SELECT id,topic,event_key,payload,attempts,dead_at FROM gmodu_dead_letter")
    assert dead_rows.len() == 1
    assert str.eq(dead_rows.str(0, 3), "o'brien")
    assert str.eq(dead_rows.str(0, 1), "item.created")
    assert str.eq(dead_rows.str(0, 2), "9")
}
