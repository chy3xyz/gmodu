// examples/pg_ws_matrix.grace — PostgreSQL repository + WebSocket hub acceptance.
//
// Offline self-test (loopback WS, no external services):
//   grace run --checked-arith examples/pg_ws_matrix.grace -- --self-test
// With local PostgreSQL integration:
//   GMODU_PG_DSN='postgres://nx3@127.0.0.1:5432/postgres?sslmode=disable' \
//     grace run --checked-arith examples/pg_ws_matrix.grace -- --self-test --pg

use std.str
use std.sys
use std.time
use std.thread
use std.ws.{connect as ws_connect, WsConn as StdWsConn}
use std.cli.{Cli}
use std.json.{JsonBuilder}
use std.sync.{Shared, Channel}
use std.postgres.{PgConn}
use core.module.{ModuleGraph, ModuleSpec}
use api.ws
use api.ws_hub
use api.ws_hub.{WsServeStats}
use runtime.guardrails
use api.jwt
use data.pg_store
use data.pg_migrate
use data.pg_repository
use data.pg_events

fn build_graph() -> ModuleGraph {
    var g = ModuleGraph.new()
    g.add(ModuleSpec.new("core", "module graph and problem details"))
    g.add(ModuleSpec.new("data", "PostgreSQL store, repository, migrations, LISTEN/NOTIFY").depends("core"))
    g.add(ModuleSpec.new("api", "WebSocket upgrade, JWT auth, session hub").depends("core").depends("data"))
    g
}

fn wait_connect(url: str) -> StdWsConn with net.Tcp {
    var i: i64 = 0
    while i < 25 {
        var c = ws_connect(url)
        if c.is_open() { return c }
        thread.sleep_ns(20000000)
        i += 1
    }
    ws_connect(url)
}

fn ws_loopback_check() -> i64 with net.Tcp {
    let secret = "gmodu-pg-ws-matrix-secret-0123456789"
    let now: i64 = time.unix_sec()
    let port: i64 = 18731
    var hub = ws_hub.hub_new(8)

    let tok = jwt.sign(secret, "u-im-1", "t-im-1", "member", "", "im", 120, now)
    let url = "ws://127.0.0.1:" + str.from_i64(port) + "/ws?v=3&token=" + tok
    let bad_url = "ws://127.0.0.1:" + str.from_i64(port) + "/ws?v=3"

    // Ownership-moving closure + Shared[Channel] avoids any cross-thread static mut.
    let results = Shared.new(Channel[WsServeStats].new(1))
    let out = results.clone()
    var worker = thread.spawn(move || {
        let cfg = ws.config(2000, 8, 65536, true)
        let stats = ws_hub.serve_bounded("127.0.0.1", port, cfg, secret, "im", 2, now, take hub)
        let _ = out.get().send(stats)
        0
    })
    assert worker.is_valid()

    // Authenticated JSON text frame -> ack; broadcast op -> fanout counter.
    var client = wait_connect(url)
    assert client.is_open()
    assert client.send_text("{\"op\":1,\"payload\":\"ping\"}")
    let ack = client.recv()
    assert ack.is_text() && str.contains(ack.text, "\"payload\":\"ack\"")
    assert client.send_text("{\"op\":1001,\"payload\":\"fanout\"}")
    let ack2 = client.recv()
    assert ack2.is_text() && str.contains(ack2.text, "\"op\":1001")

    // Binary echo frame.
    assert client.send_binary(Bytes.from_str("binary-ping"))
    let echo = client.recv()
    assert echo.is_binary() && echo.data.to_str() == "binary-ping"

    assert client.send_text("bye")
    client.close()

    // Unauthenticated connection is rejected at HTTP upgrade.
    let bad = wait_connect(bad_url)
    assert !bad.is_open()

    assert worker.join() == 0
    let fallback = WsServeStats { served: 0, rejected: 0, frames: 0, ok: false }
    let stats = results.get().recv_or(fallback)
    assert stats.ok
    assert stats.served == 1 && stats.rejected == 1
    assert stats.frames >= 3
    println("gmodu WS loopback check passed: served=" + str.from_i64(stats.served) +
        " rejected=" + str.from_i64(stats.rejected) + " frames=" + str.from_i64(stats.frames))
    0
}

fn pg_check(take dsn: str) -> i64 with net.Tcp {
    if str.len(dsn) == 0 {
        eprintln("gmodu pg-ws-matrix: --pg requires GMODU_PG_DSN or --pg-dsn")
        return 1
    }
    var pool = pg_store.open(pg_store.config(dsn, 4, 1000))
    assert pool.is_valid()
    var conn = pg_store.acquire(pool, 1000)
    assert conn.is_valid()
    println("gmodu PG version=" + conn.server_version())

    assert pg_migrate.apply(conn, 1, "pg_ws_matrix_items",
        "CREATE TABLE IF NOT EXISTS gmodu_pgws_items (tenant TEXT NOT NULL, id BIGINT NOT NULL, title TEXT NOT NULL, secret_hash TEXT NOT NULL)")
    let _ = conn.exec(sql"TRUNCATE TABLE gmodu_pgws_items")

    var cols = StrVec.new()
    cols.push("tenant"); cols.push("id"); cols.push("title"); cols.push("secret_hash")
    var vals = StrVec.new()
    vals.push("t1"); vals.push("101"); vals.push("Widget"); vals.push("hidden-hash")
    let ins = pg_repository.insert(conn, "gmodu_pgws_items", cols, vals)
    assert ins.ok && ins.rows == 1

    let found = pg_repository.find_tenant(conn, "gmodu_pgws_items", 101, "tenant", "t1")
    assert found.len() == 1 && found.str_eq(0, 2, "Widget")
    let cross = pg_repository.find_tenant(conn, "gmodu_pgws_items", 101, "tenant", "t2")
    assert cross.len() == 0

    let upd = pg_repository.update_tenant(conn, "gmodu_pgws_items", 101, "tenant", "t1", "title", "Updated")
    assert upd.ok && upd.rows == 1
    let del = pg_repository.delete_tenant(conn, "gmodu_pgws_items", 101, "tenant", "t2")
    assert del.ok && del.rows == 0
    let del2 = pg_repository.delete_tenant(conn, "gmodu_pgws_items", 101, "tenant", "t1")
    assert del2.ok && del2.rows == 1

    // LISTEN/NOTIFY round trip on the same connection.
    assert pg_events.listen(conn, "gmodu_pgws_events")
    assert pg_events.publish(conn, "gmodu_pgws_events", "{\"op\":1,\"tenant\":\"t1\"}")
    let note = pg_events.poll_notify(conn, 500)
    assert note.valid && str.eq(note.chan, "gmodu_pgws_events")
    assert str.contains(note.data, "\"tenant\":\"t1\"")

    let migrated = pg_migrate.report_json(conn)
    assert str.contains(migrated, "\"version\":1")
    let stats = pg_store.stats_json(pool)
    assert str.contains(stats, "\"max_conns\":4")
    assert pg_store.release(pool, conn)
    let _ = conn.exec(sql"DROP TABLE IF EXISTS gmodu_schema_pg")
    pool.close_all()
    println("gmodu PG repository + migration + LISTEN/NOTIFY check passed")
    0
}

fn main() -> i64 with net.Tcp {
    if !guardrails.enforce_single_worker(1) { return 1 }
    var graph = build_graph()
    if !graph.validate() {
        eprintln(graph.report())
        return 1
    }

    var cmd = Cli.new("gmodu-pg-ws-matrix", "0.8.0", "PostgreSQL repository + WebSocket hub acceptance")
    cmd.opt("pg-dsn", "d", "", "PostgreSQL DSN for --pg integration")
    cmd.flag("self-test", "t", "Run loopback self-test and exit")
    cmd.flag("pg", "g", "Require local PostgreSQL integration")
    let _ = cmd.parse()
    let opt_dsn = cmd.get("pg-dsn")
    let dsn = if str.len(opt_dsn) > 0 { opt_dsn } else { sys.env("GMODU_PG_DSN") ?? "" }

    if cmd.has("self-test") {
        let _ = ws_loopback_check()
        if cmd.has("pg") { return pg_check(dsn) }
        println("gmodu pg-ws-matrix self-test passed (offline; use --pg for live PostgreSQL)")
        return 0
    }

    println("gmodu pg-ws-matrix: run with -- --self-test [--pg]")
    0
}
