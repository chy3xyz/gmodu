// Declarative request/DTO extraction and FieldRule validation regression tests.

use std.str
use std.http
use std.http.{HttpServer, Request, Response}
use std.json.{JsonDoc, validate as json_valid}
use api.extract
use api.validator

fn rejection(code: str) -> Response {
    Response.json(400, "{\"code\":\"" + code + "\"}")
}

test "param_i64 enforces range and canonical integer syntax" {
    var srv = HttpServer.new()
    srv.get("/items/:id", |req: Request| -> Response {
        let r = extract.param_i64(req, "id", 1, 100)
        if !r.ok { return rejection(r.code) }
        Response.json(200, "{\"id\":" + r.value + "}")
    })
    srv.get("/users/:name", |req: Request| -> Response {
        let r = extract.param_str(req, "name")
        if !r.ok { return rejection(r.code) }
        Response.json(200, "{\"name\":\"" + r.value + "\"}")
    })
    let port = srv.start_bg(0)
    defer { srv.stop() }
    let base = "http://127.0.0.1:" + str.from_i64(port)

    assert str.contains(http.get(base + "/items/42").body(), "\"id\":42")
    assert str.contains(http.get(base + "/users/ada").body(), "\"name\":\"ada\"")
    assert str.contains(http.get(base + "/items/0").body(), "invalid_parameter")
    assert str.contains(http.get(base + "/items/101").body(), "invalid_parameter")
    assert str.contains(http.get(base + "/items/abc").body(), "invalid_parameter")
    assert http.get(base + "/items/0").status() == 400
    assert str.eq(extract.ERR_INVALID, "invalid_parameter")
}

test "query_i64 default and query_str/header_str required flags" {
    var srv = HttpServer.new()
    srv.get("/search", |req: Request| -> Response {
        let limit = extract.query_i64(req, "limit", 10, 1, 50)
        let q = extract.query_str(req, "q", true)
        let tenant = extract.header_str(req, "X-Tenant", true)
        let trace = extract.header_str(req, "X-Trace", false)
        if !limit.ok || !q.ok || !tenant.ok || !trace.ok { return rejection(limit.code) }
        Response.json(200, "{\"limit\":" + limit.value + ",\"q\":\"" + q.value + "\",\"tenant\":\"" + tenant.value + "\"}")
    })
    let port = srv.start_bg(0)
    defer { srv.stop() }
    let base = "http://127.0.0.1:" + str.from_i64(port)
    let hdr = "X-Tenant: acme\r\n"

    let dflt = http.request("GET", base + "/search?q=book", "", "", hdr)
    assert dflt.status() == 200
    assert str.contains(dflt.body(), "\"limit\":10")
    assert str.contains(dflt.body(), "\"tenant\":\"acme\"")

    let custom = http.request("GET", base + "/search?q=book&limit=25", "", "", hdr)
    assert str.contains(custom.body(), "\"limit\":25")
    assert http.request("GET", base + "/search?q=book&limit=99", "", "", hdr).status() == 400
    assert http.request("GET", base + "/search?limit=5", "", "", hdr).status() == 400
    assert http.request("GET", base + "/search?q=book", "", "", "").status() == 400
}

test "json_str and json_i64 extract typed top-level fields" {
    var srv = HttpServer.new()
    srv.post("/dto", |req: Request| -> Response {
        let doc = req.json()
        let name = extract.json_str(doc, "name", true)
        let qty = extract.json_i64(doc, "qty", 1, 100)
        let note = extract.json_str(doc, "note", false)
        if !name.ok || !qty.ok || !note.ok { return rejection(name.code) }
        Response.json(200, "{\"ok\":true,\"name\":\"" + name.value + "\",\"qty\":" + qty.value + "}")
    })
    let port = srv.start_bg(0)
    defer { srv.stop() }
    let base = "http://127.0.0.1:" + str.from_i64(port)

    let good = http.post_json(base + "/dto", "{\"name\":\"book\",\"qty\":3}")
    assert good.status() == 200
    assert str.contains(good.body(), "\"qty\":3")
    assert http.post_json(base + "/dto", "{\"name\":\"book\",\"qty\":0}").status() == 400
    assert http.post_json(base + "/dto", "{\"name\":\"book\",\"qty\":\"3\"}").status() == 400
    assert http.post_json(base + "/dto", "{\"name\":\"book\",\"qty\":1.5}").status() == 400
    assert http.post_json(base + "/dto", "{\"name\":123,\"qty\":3}").status() == 400
    assert http.post_json(base + "/dto", "{\"qty\":3}").status() == 400
}

test "FieldRule validators check required, string length, integer range and type" {
    var rules = Vec[validator.FieldRule].new()
    rules.push(validator.rule_string("title", true, 2, 10))
    rules.push(validator.rule_integer("qty", true, 1, 99))
    rules.push(validator.rule_boolean("gift", false))

    let r0 = rules[0]
    let r1 = rules[1]
    let r2 = rules[2]
    assert str.eq(r0.kind, "string")
    assert str.eq(r1.kind, "integer")
    assert str.eq(r2.kind, "boolean")

    let good = JsonDoc.parse("{\"title\":\"book\",\"qty\":3,\"gift\":true}")
    let ok_rep = validator.validate(good, rules)
    assert ok_rep.ok
    assert ok_rep.errors.len() == 0

    let empty = JsonDoc.parse("{}")
    let missing = validator.validate(empty, rules)
    assert !missing.ok
    assert missing.errors.len() == 2
    assert str.eq(missing.errors.get(0), "title:required")
    assert str.eq(missing.errors.get(1), "qty:required")

    let bad = JsonDoc.parse("{\"title\":\"a\",\"qty\":100,\"gift\":\"yes\"}")
    let bad_rep = validator.validate(bad, rules)
    assert !bad_rep.ok
    assert bad_rep.errors.len() == 3
    assert str.eq(bad_rep.errors.get(0), "title:length_out_of_range")
    assert str.eq(bad_rep.errors.get(1), "qty:out_of_range")
    assert str.eq(bad_rep.errors.get(2), "gift:expected_boolean")

    let wrong_int = JsonDoc.parse("{\"title\":\"ok\",\"qty\":2.5}")
    assert str.eq(validator.validate(wrong_int, rules).errors.get(0), "qty:expected_integer")
}

test "ValidationReport JSON serializes ok flag and field errors" {
    var rules = Vec[validator.FieldRule].new()
    rules.push(validator.rule_string("title", true, 1, 8))
    rules.push(validator.rule_integer("qty", true, 1, 10))

    let ok_rep = validator.validate(JsonDoc.parse("{\"title\":\"a\",\"qty\":1}"), rules)
    let ok_json = validator.report_json(ok_rep)
    assert json_valid(ok_json)
    assert str.contains(ok_json, "\"ok\":true")
    assert str.contains(ok_json, "\"errors\":[]")

    let bad_rep = validator.validate(JsonDoc.parse("{\"title\":\"\",\"qty\":99}"), rules)
    let bad_json = validator.report_json(bad_rep)
    assert json_valid(bad_json)
    assert str.contains(bad_json, "\"ok\":false")
    assert str.contains(bad_json, "title:length_out_of_range")
    assert str.contains(bad_json, "qty:out_of_range")
}

test "validate rejects invalid or non-object JSON documents" {
    var rules = Vec[validator.FieldRule].new()
    rules.push(validator.rule_string("a", true, 0, 4))
    let arr = validator.validate(JsonDoc.parse("[1,2]"), rules)
    assert !arr.ok
    assert str.eq(arr.errors.get(0), "$:invalid_json_object")
    let broken = validator.validate(JsonDoc.parse("{bad"), rules)
    assert !broken.ok
    assert str.eq(broken.errors.get(0), "$:invalid_json_object")
}
