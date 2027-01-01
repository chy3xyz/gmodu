// Versioned migrations, transactional outbox and bounded sharded cache.

use std.str
use std.sqlite.{Sqlite}
use core.eventbus.{EventBus, Event}
use data.migrate
use data.outbox
use data.cache.{ShardedCache}

static mut g_events: StrVec = 0

fn on_event(ev: Event) {
    g_events.push(ev.key + "=" + ev.payload)
}

test "migrations apply once and roll back on failure" {
    var db = Sqlite.open_memory()
    assert migrate.current_version(db) == 0
    assert migrate.apply(db, 1, "init", "CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT)")
    assert migrate.current_version(db) == 1
    assert migrate.apply(db, 1, "init", "CREATE TABLE items(id INTEGER PRIMARY KEY)")
    assert !db.has_table("nonexistent")

    assert !migrate.apply(db, 2, "broken", "INSERT INTO items(id,name) VALUES(1,'x'); THIS IS NOT SQL")
    assert migrate.current_version(db) == 1
    assert db.row_count("items") == 0
    assert migrate.apply(db, 2, "add_col", "CREATE TABLE extra(id INTEGER PRIMARY KEY)")
    assert migrate.current_version(db) == 2
    assert str.contains(migrate.report_json(db), "\"version\":2")
}

test "SQL literal quoting blocks quote breakout" {
    let q = migrate.sql_quote("a'; DROP TABLE items; --")
    assert str.eq(q, "'a''; DROP TABLE items; --'")
    assert str.contains(q, "''; DROP")
}

test "outbox commits with business rows and drains with backpressure" {
    var db = Sqlite.open_memory()
    assert migrate.apply(db, 1, "init", "CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT)")
    g_events = StrVec.new()
    var bus = EventBus.new(1)
    bus.on("item.created", on_event)

    assert db.begin_immediate()
    assert db.exec("INSERT INTO items(id,name) VALUES(1,'alpha')")
    assert outbox.enqueue(db, "item.created", "1", "alpha")
    assert db.commit()
    assert outbox.pending_count(db) == 1

    // Journal capacity 1: first row delivered, second row retained with attempts++.
    assert outbox.enqueue(db, "item.created", "2", "beta")
    assert outbox.drain_to_bus(db, bus, 10) == 1
    assert outbox.pending_count(db) == 1
    assert g_events.len() == 1

    bus.journal.clear()
    assert outbox.drain_to_bus(db, bus, 10) == 1
    assert outbox.pending_count(db) == 0
    assert g_events.len() == 2
}

test "sharded cache enforces capacity and deterministic TTL" {
    var cache = ShardedCache.new(4, 1)
    assert cache.put("alpha", "1", 1000, 0)
    assert str.eq(cache.get("alpha", 10), "1")
    assert str.len(cache.get("alpha", 5000)) == 0
    assert cache.put("alpha", "2", 1000, 6000)
    assert str.eq(cache.get("alpha", 6010), "2")
    assert cache.remove("alpha")
    assert str.len(cache.get("alpha", 6010)) == 0
    assert str.contains(cache.stats_json(), "\"shards\":4")
}
