// Bounded Prometheus metrics, OTLP span export and SQL scaffold regressions.

use std.str
use std.json.{validate}
use api.metrics
use api.tracing
use cli.scaffold

test "metrics counters, gauges, get and Prometheus exposition" {
    var reg = metrics.Registry.new(4)
    assert reg.counter("http_requests_total", "Total HTTP requests", 2)
    assert reg.inc("http_requests_total")
    assert reg.gauge("inflight_requests", "Active requests", 7)
    assert reg.get("http_requests_total") == 3
    assert reg.get("inflight_requests") == 7
    assert reg.get("missing_series") == 0
    assert reg.metrics.len() == 2
    assert reg.rejected == 0

    let out = reg.render()
    assert str.contains(out, "# HELP http_requests_total Total HTTP requests\n# TYPE http_requests_total counter\nhttp_requests_total 3\n")
    assert str.contains(out, "# HELP inflight_requests Active requests\n# TYPE inflight_requests gauge\ninflight_requests 7\n")
}

test "metrics registry enforces capacity and still updates existing series" {
    var reg = metrics.Registry.new(2)
    assert reg.counter("hits", "hit count", 1)
    assert reg.gauge("queue_depth", "pending work", 5)
    assert !reg.counter("rejects", "rejected series", 1)
    assert !reg.gauge("overflow", "rejected gauge", 3)
    assert reg.rejected == 2
    assert reg.metrics.len() == 2
    assert !str.contains(reg.render(), "rejects")

    assert reg.inc("hits")
    assert reg.get("hits") == 2
    assert reg.counter("hits", "ignored help", 3)
    assert reg.get("hits") == 5
    assert reg.gauge("queue_depth", "pending work", 9)
    assert reg.get("queue_depth") == 9
    assert reg.rejected == 2
}

test "tracing commits spans, sheds load and exports OTLP JSON" {
    var log = tracing.TraceLog.new(2)
    let s1 = tracing.TraceLog.begin("t1", "s1", "http.get", 1000)
    assert log.finish(s1, 1010, "ok")
    let s2 = tracing.TraceLog.begin("t1", "s2", "db.query", 1002)
    assert log.finish(s2, 1008, "ok")
    let s3 = tracing.TraceLog.begin("t2", "s3", "auth.verify", 1011)
    assert !log.finish(s3, 1015, "error")

    assert log.spans.len() == 2
    assert log.dropped == 1
    assert str.contains(log.stats_json(), "\"spans\":2")
    assert str.contains(log.stats_json(), "\"capacity\":2")
    assert str.contains(log.stats_json(), "\"dropped\":1")

    let otlp = log.otlp_json()
    assert validate(otlp)
    assert str.starts_with(otlp, "{\"resourceSpans\":[{\"scopeSpans\":[{\"spans\":[")
    assert str.contains(otlp, "\"traceId\":\"t1\"")
    assert str.contains(otlp, "\"spanId\":\"s2\"")
    assert str.contains(otlp, "\"name\":\"db.query\"")
    assert str.contains(otlp, "\"startTimeUnixNano\":1002000000")
    assert str.contains(otlp, "\"endTimeUnixNano\":1008000000")
    assert str.contains(otlp, "\"status\":\"ok\"")
    assert !str.contains(otlp, "auth.verify")
}

test "scaffold parses CREATE TABLE and renders module plus AGENTS.md" {
    let sql = "CREATE TABLE orders (id INTEGER PRIMARY KEY, title TEXT NOT NULL, total INTEGER); CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT);"
    let specs = scaffold.parse_tables(sql)
    assert specs.len() == 2
    assert str.eq(specs[0].name, "orders")
    assert specs[0].cols.len() == 3
    assert str.eq(specs[0].cols.get(0), "id")
    assert str.eq(specs[0].cols.get(2), "total")
    assert str.eq(specs[1].name, "users")
    assert specs[1].cols.len() == 2
    assert str.eq(specs[1].cols.get(1), "email")

    var plan = scaffold.ScaffoldPlan.new("shop", scaffold.parse_tables(sql))
    let module_text = scaffold.render_module(take plan)
    assert str.contains(module_text, "// module: orders")
    assert str.contains(module_text, "pub struct OrdersModel")
    assert str.contains(module_text, "pub fn sql_quote")
    assert str.contains(module_text, "// persistence: src/data/orders.grace")
    assert str.contains(module_text, "// service: src/core/orders.grace")
    assert str.contains(module_text, "// api: src/api/orders.grace")
    assert str.contains(module_text, "gmodu layering: use std.str")
    assert str.contains(module_text, "// module: users")
    assert str.contains(module_text, "pub struct UsersModel")

    var plan2 = scaffold.ScaffoldPlan.new("shop", scaffold.parse_tables(sql))
    let md = scaffold.render_agents_md(take plan2)
    assert str.contains(md, "# shop — AGENTS.md")
    assert str.contains(md, "`orders`: 3 columns (id, title, total)")
    assert str.contains(md, "`users`: 2 columns (id, email)")
    assert str.contains(md, "data.migrate.sql_quote")
    assert str.contains(md, "gmodu ci .")
}

test "zero-capacity and empty telemetry stay bounded and well-formed" {
    var reg = metrics.Registry.new(0)
    assert !reg.inc("blocked")
    assert reg.rejected == 1
    assert str.eq(reg.render(), "")

    var log = tracing.TraceLog.new(0)
    let s = tracing.TraceLog.begin("t", "s", "noop", 0)
    assert !log.finish(s, 1, "ok")
    assert log.dropped == 1
    let otlp = log.otlp_json()
    assert validate(otlp)
    assert str.contains(otlp, "\"spans\":[]")

    var empty = scaffold.ScaffoldPlan.new("blank", scaffold.parse_tables(""))
    assert str.len(scaffold.render_module(take empty)) > 0
    var empty2 = scaffold.ScaffoldPlan.new("blank", scaffold.parse_tables("SELECT 1"))
    assert str.contains(scaffold.render_agents_md(take empty2), "# blank — AGENTS.md")
}
