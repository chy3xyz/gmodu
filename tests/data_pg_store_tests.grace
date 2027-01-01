// Offline PostgreSQL adapter boundary tests (no live server required).

use std.str
use std.json.{JsonDoc, validate as json_valid}
use data.pg_store
use data.pg_events
use data.pg_repository

test "valid_dsn accepts URI and conninfo but fails closed on junk" {
    assert pg_store.valid_dsn("postgres://nx3@127.0.0.1:5432/postgres?sslmode=disable")
    assert pg_store.valid_dsn("postgresql://localhost/mydb")
    assert pg_store.valid_dsn("host=127.0.0.1 port=5432 dbname=postgres")
    assert !pg_store.valid_dsn("")
    assert !pg_store.valid_dsn("   ")
    assert !pg_store.valid_dsn("mysql://127.0.0.1/db")
    assert !pg_store.valid_dsn("postgres://nx3@127.0.0.1:5432/db\nDROP TABLE x")
    var big = "postgres://"
    var i: i64 = 0
    while i < 1100 {
        big += "a"
        i += 1
    }
    assert !pg_store.valid_dsn(big)
}

test "config normalizes pool bounds and closed pool refuses acquire" {
    let cfg = pg_store.config("postgres://127.0.0.1:5432/postgres", 0, -1)
    assert cfg.max_conns == pg_store.DEFAULT_MAX_CONNS
    assert cfg.wait_ms == pg_store.DEFAULT_WAIT_MS
    let custom = pg_store.config("postgres://127.0.0.1:5432/postgres", 4, 250)
    assert custom.max_conns == 4 && custom.wait_ms == 250

    var pool = pg_store.open(cfg)
    let _ = pool.close_all()
    assert !pg_store.acquire(pool, 0).is_valid()
    var bad = pg_store.open(pg_store.config("", 2, 0))
    assert !bad.is_valid()
    assert !pg_store.acquire(bad, 0).is_valid()
    assert json_valid(pg_store.stats_json(bad))
}

test "pg_events channel whitelist and notification envelope" {
    assert pg_events.valid_channel("gmodu_im_fanout")
    assert pg_events.valid_channel("Channel_9")
    assert !pg_events.valid_channel("")
    assert !pg_events.valid_channel("9bad")
    assert !pg_events.valid_channel("bad-channel")
    assert !pg_events.valid_channel("bad;DROP")
    var long = "a"
    var i: i64 = 0
    while i < 80 {
        long += "a"
        i += 1
    }
    assert !pg_events.valid_channel(long)

    let note = pg_events.notify_json(pg_events.pop_notify(pg_store.closed_pool().acquire_timeout(0)))
    let doc = JsonDoc.parse(note)
    assert str.contains(note, "\"valid\":false")
}

test "pg_repository report json is stable and fail-closed" {
    let res = pg_repository.PgRepoResult { ok: false, rows: 0, code: pg_repository.ERR_INVALID_IDENT }
    let raw = pg_repository.report_json(res)
    assert json_valid(raw)
    assert str.contains(raw, "\"ok\":false")
    assert str.contains(raw, "invalid_identifier")
}
