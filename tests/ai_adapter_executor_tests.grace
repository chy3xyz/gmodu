//! Offline unit tests for the fail-closed external adapter HTTP executor.
//! All transport tests use a local loopback TCP listener; no external network.

use std.str
use std.json.{validate as json_valid}
use std.net.{TcpListener, TcpStream}
use ai.external_adapter as ax
use ai.adapter_executor as ex

fn mk_plan(method: str, path: str, port: i64, headers: str, body: str) -> ax.AdapterPlan {
    ax.AdapterPlan {
        ok: true,
        method: str.concat(method, ""),
        path: str.concat(path, ""),
        target: str.concat("stripe://127.0.0.1:", str.from_i64(port)),
        headers_json: str.concat(headers, ""),
        body: str.concat(body, ""),
        code: "",
    }
}

fn loop_policy(port: i64, attempts: i64, insecure: bool) -> ex.ExecPolicy {
    let _ = port
    var hosts = StrVec.new()
    hosts.push("127.0.0.1")
    ex.ExecPolicy {
        timeout_ms: 500,
        max_attempts: attempts,
        allowed_hosts: hosts,
        allow_insecure_http: insecure,
    }
}

test "valid_policy enforces timeout, attempts and allowed_hosts entries" {
    var hosts = StrVec.new()
    hosts.push("127.0.0.1")
    hosts.push("api.stripe.com")
    hosts.push("s3.us-east-1.amazonaws.com:443")
    let base = ex.ExecPolicy {
        timeout_ms: 100, max_attempts: 1, allowed_hosts: hosts.clone(),
        allow_insecure_http: false,
    }
    assert ex.valid_policy(base)
    var edge = ex.ExecPolicy {
        timeout_ms: 30000, max_attempts: 3, allowed_hosts: hosts.clone(),
        allow_insecure_http: true,
    }
    assert ex.valid_policy(edge)

    edge.timeout_ms = 99
    assert !ex.valid_policy(edge)
    edge.timeout_ms = 30001
    assert !ex.valid_policy(edge)
    edge.timeout_ms = 1000
    edge.max_attempts = 0
    assert !ex.valid_policy(edge)
    edge.max_attempts = 4
    assert !ex.valid_policy(edge)
    edge.max_attempts = 2

    var empty = StrVec.new()
    edge.allowed_hosts = empty.clone()
    assert !ex.valid_policy(edge)
    var bad = StrVec.new()
    bad.push("")
    bad.push("bad host")
    bad.push("127.0.0.1:0")
    bad.push("127.0.0.1:65536")
    bad.push("127.0.0.1:abc")
    bad.push("127.0.0.1:")
    bad.push("user@api.stripe.com")
    bad.push("api.stripe.com/path")
    bad.push("bad..example.com")
    bad.push("-bad.example.com")
    bad.push("bad-.example.com")
    bad.push(str.repeat("a", 254))
    var i: i64 = 0
    while i < bad.len() {
        edge.allowed_hosts = StrVec.new()
        edge.allowed_hosts.push(bad.get(i))
        assert !ex.valid_policy(edge)
        i += 1
    }
}

test "parse_target normalizes ports and infers 443 for known adapters" {
    assert str.eq(ex.parse_target("s3://s3.us-east-1.amazonaws.com"),
        "s3.us-east-1.amazonaws.com:443")
    assert str.eq(ex.parse_target("ses://email.us-east-1.amazonaws.com"),
        "email.us-east-1.amazonaws.com:443")
    assert str.eq(ex.parse_target("stripe://api.stripe.com"),
        "api.stripe.com:443")
    assert str.eq(ex.parse_target("wechat://qyapi.weixin.qq.com"),
        "qyapi.weixin.qq.com:443")
    assert str.eq(ex.parse_target("stripe://127.0.0.1:18080"), "127.0.0.1:18080")
    assert str.eq(ex.parse_target("wechat://127.0.0.1:1"), "127.0.0.1:1")
    assert str.eq(ex.parse_target("s3://127.0.0.1:65535"), "127.0.0.1:65535")

    var bad_targets = StrVec.new()
    bad_targets.push("")
    bad_targets.push("api.stripe.com:8080")
    bad_targets.push("http://127.0.0.1:8080")
    bad_targets.push("https://api.stripe.com")
    bad_targets.push("sftp_fin://127.0.0.1:22")
    bad_targets.push("s3://")
    bad_targets.push("s3://:8080")
    bad_targets.push("s3://127.0.0.1:0")
    bad_targets.push("s3://127.0.0.1:65536")
    bad_targets.push("s3://127.0.0.1:123456")
    bad_targets.push("s3://127.0.0.1:80x")
    bad_targets.push("s3://127.0.0.1:")
    bad_targets.push("s3://user@127.0.0.1:8080")
    bad_targets.push("s3://127.0.0.1:8080/path")
    bad_targets.push("s3://[::1]:8080")
    bad_targets.push("s3://127.0.0.1:80:90")
    bad_targets.push("s3://bad..example.com")
    bad_targets.push("s3://-bad.example.com")
    bad_targets.push("s3://127.0.0.1\r\nX-Evil: 1")
    var i: i64 = 0
    while i < bad_targets.len() {
        assert str.eq(ex.parse_target(bad_targets.get(i)), "")
        i += 1
    }
}

test "preflight rejects bad plan, policy, host and TLS targets without sending bytes" {
    var ln = TcpListener.bind("127.0.0.1", 0)
    assert ln.is_valid()
    var client = TcpStream.connect("127.0.0.1", ln.port)
    var peer = ln.accept()
    let ok_hdr = "{\"Content-Type\":\"application/json\"}"

    var bad_policy = loop_policy(ln.port, 2, true)
    bad_policy.timeout_ms = 50
    let r1 = ex.execute_plan(mut client, take mk_plan("POST", "/v1/charges", ln.port, ok_hdr, "{}"), bad_policy)
    assert !r1.ok && str.eq(r1.code, ex.ERR_PLAN) && r1.attempts == 0

    let r2 = ex.execute_plan(mut client,
        take mk_plan("DELETE", "/v1/charges", ln.port, ok_hdr, "{}"), loop_policy(ln.port, 2, true))
    assert !r2.ok && str.eq(r2.code, ex.ERR_PLAN) && r2.attempts == 0

    let r3 = ex.execute_plan(mut client,
        take mk_plan("POST", "relative/path", ln.port, ok_hdr, "{}"), loop_policy(ln.port, 2, true))
    assert !r3.ok && str.eq(r3.code, ex.ERR_PLAN) && r3.attempts == 0

    let crlf = "{\"Authorization\":\"Bearer a\\r\\nX-Evil: 1\"}"
    let r4 = ex.execute_plan(mut client,
        take mk_plan("POST", "/v1/charges", ln.port, crlf, "{}"), loop_policy(ln.port, 2, true))
    assert !r4.ok && str.eq(r4.code, ex.ERR_PLAN) && r4.attempts == 0

    let r5 = ex.execute_plan(mut client,
        take mk_plan("POST", "/v1/charges", ln.port, "{broken", "{}"), loop_policy(ln.port, 2, true))
    assert !r5.ok && str.eq(r5.code, ex.ERR_PLAN) && r5.attempts == 0

    var other_hosts = StrVec.new()
    other_hosts.push("api.stripe.com")
    let other = ex.ExecPolicy {
        timeout_ms: 500, max_attempts: 2,
        allowed_hosts: other_hosts, allow_insecure_http: true,
    }
    let r6 = ex.execute_plan(mut client,
        take mk_plan("POST", "/v1/charges", ln.port, "{}", "{}"), other)
    assert !r6.ok && str.eq(r6.code, ex.ERR_TARGET) && r6.attempts == 0

    // Port 443 (implicit) is rejected: std has no TLS client.
    let implicit_443 = ax.AdapterPlan {
        ok: true, method: "GET", path: "/v1/charges",
        target: "stripe://127.0.0.1", headers_json: "{}", body: "", code: "",
    }
    let r7 = ex.execute_plan(mut client, take implicit_443, loop_policy(443, 2, true))
    assert !r7.ok && str.eq(r7.code, ex.ERR_TARGET) && r7.attempts == 0

    let explicit_443 = mk_plan("GET", "/v1/charges", 443, "{}", "")
    let r8 = ex.execute_plan(mut client, take explicit_443, loop_policy(443, 2, true))
    assert !r8.ok && str.eq(r8.code, ex.ERR_TARGET) && r8.attempts == 0

    // Loopback without plaintext authorization is rejected.
    let r9 = ex.execute_plan(mut client,
        take mk_plan("POST", "/v1/charges", ln.port, ok_hdr, "{}"), loop_policy(ln.port, 2, false))
    assert !r9.ok && str.eq(r9.code, ex.ERR_TARGET) && r9.attempts == 0

    // Non-loopback host is rejected even with allow_insecure_http=true.
    let nonloop = ax.AdapterPlan {
        ok: true, method: "GET", path: "/v1/charges",
        target: "stripe://api.stripe.com:8080", headers_json: "{}", body: "", code: "",
    }
    let r10 = ex.execute_plan(mut client, take nonloop, other)
    assert !r10.ok && str.eq(r10.code, ex.ERR_TARGET) && r10.attempts == 0

    assert !peer.poll_readable(0)
    peer.close()
    client.close()
    ln.close()
}

test "execute_plan sends whitelisted HTTP/1.1 request and parses 200 body" {
    var ln = TcpListener.bind("127.0.0.1", 0)
    assert ln.is_valid()
    var client = TcpStream.connect("127.0.0.1", ln.port)
    var peer = ln.accept()

    let body = "{\"ok\":true,\"note\":\"adapter-response-secret\"}"
    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
        str.from_i64(str.len(body)) + "\r\nConnection: close\r\n\r\n" + body
    assert peer.write_all(Bytes.from_str(resp))

    let secret = "sk-live-SUPERSECRET-987654"
    let headers = "{\"Host\":\"127.0.0.1:" + str.from_i64(ln.port) +
        "\",\"Content-Type\":\"application/json\",\"Authorization\":\"Bearer " + secret +
        "\",\"Idempotency-Key\":\"idem-001\",\"X-Evil\":\"must-not-forward\"}"
    let plan = mk_plan("POST", "/v1/charges", ln.port, headers, "{\"amount\":100}")
    let res = ex.execute_plan(mut client, take plan, loop_policy(ln.port, 2, true))
    assert res.ok && res.status == 200 && str.eq(res.code, "") && res.attempts == 1
    assert str.eq(res.body, body)

    var rx = Bytes.new()
    assert peer.read_into(mut rx, 8192) > 0
    let wire = rx.to_str()
    assert str.starts_with(wire, "POST /v1/charges HTTP/1.1\r\n")
    assert str.contains(wire, "Host: 127.0.0.1:" + str.from_i64(ln.port) + "\r\n")
    assert str.contains(wire, "Content-Type: application/json\r\n")
    assert str.contains(wire, "Authorization: Bearer " + secret + "\r\n")
    assert str.contains(wire, "Idempotency-Key: idem-001\r\n")
    assert str.contains(wire, "Connection: close\r\n")
    assert str.contains(wire, "Content-Length: 14\r\n\r\n{\"amount\":100}")
    assert !str.contains(wire, "X-Evil")
    assert !str.contains(wire, "must-not-forward")

    let rep = ex.report_json(res)
    assert json_valid(rep)
    assert str.contains(rep, "\"body_bytes\":" + str.from_i64(str.len(body)))
    assert !str.contains(rep, "adapter-response-secret")
    assert !str.contains(rep, secret)
    assert !str.contains(rep, "Authorization")
    peer.close()
    client.close()
    ln.close()
}

test "execute_plan rejects redirects and HTTP error statuses without following" {
    var ln = TcpListener.bind("127.0.0.1", 0)
    var client = TcpStream.connect("127.0.0.1", ln.port)
    var peer = ln.accept()
    let redirect = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:" +
        str.from_i64(ln.port) + "/elsewhere\r\nContent-Length: 2\r\n\r\nok"
    assert peer.write_all(Bytes.from_str(redirect))
    let p1 = mk_plan("GET", "/v1/charges", ln.port, "{}", "")
    let r1 = ex.execute_plan(mut client, take p1, loop_policy(ln.port, 3, true))
    assert !r1.ok && str.eq(r1.code, ex.ERR_STATUS) && r1.status == 302
    assert str.eq(r1.body, "") && r1.attempts == 1
    var rx = Bytes.new()
    assert peer.read_into(mut rx, 8192) > 0
    assert str.starts_with(rx.to_str(), "GET /v1/charges HTTP/1.1\r\n")
    assert !str.contains(rx.to_str(), "/elsewhere")
    peer.close()
    client.close()
    ln.close()

    var ln2 = TcpListener.bind("127.0.0.1", 0)
    var c2 = TcpStream.connect("127.0.0.1", ln2.port)
    var p2 = ln2.accept()
    assert p2.write_all(Bytes.from_str(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 9\r\n\r\ntry later"))
    let pl2 = mk_plan("PUT", "/v1/charges/id", ln2.port, "{}", "{}")
    let r2 = ex.execute_plan(mut c2, take pl2, loop_policy(ln2.port, 3, true))
    assert !r2.ok && str.eq(r2.code, ex.ERR_STATUS) && r2.status == 503
    assert str.eq(r2.body, "") && r2.attempts == 1
    p2.close()
    c2.close()
    ln2.close()
}

test "execute_plan returns ERR_TRUNCATED when response exceeds MAX_RESPONSE_BYTES" {
    var ln = TcpListener.bind("127.0.0.1", 0)
    var client = TcpStream.connect("127.0.0.1", ln.port)
    var peer = ln.accept()
    let cl = "HTTP/1.1 200 OK\r\nContent-Length: " +
        str.from_i64(ex.MAX_RESPONSE_BYTES + 1) + "\r\n\r\n" + str.repeat("x", 128)
    assert peer.write_all(Bytes.from_str(cl))
    let p1 = mk_plan("GET", "/big", ln.port, "{}", "")
    let r1 = ex.execute_plan(mut client, take p1, loop_policy(ln.port, 1, true))
    assert !r1.ok && str.eq(r1.code, ex.ERR_TRUNCATED) && r1.status == 200
    assert str.eq(r1.body, "") && r1.attempts == 1
    assert str.contains(ex.report_json(r1), "\"body_bytes\":0")
    peer.close()
    client.close()
    ln.close()

    var ln2 = TcpListener.bind("127.0.0.1", 0)
    var c2 = TcpStream.connect("127.0.0.1", ln2.port)
    var p2 = ln2.accept()
    let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10001\r\nabc"
    assert p2.write_all(Bytes.from_str(chunked))
    let p_2 = mk_plan("GET", "/big-chunk", ln2.port, "{}", "")
    let r2 = ex.execute_plan(mut c2, take p_2, loop_policy(ln2.port, 1, true))
    assert !r2.ok && str.eq(r2.code, ex.ERR_TRUNCATED) && str.eq(r2.body, "")
    p2.close()
    c2.close()
    ln2.close()
}

test "execute_plan accepts chunked response within limit and returns ERR_IO on failed I/O" {
    var ln = TcpListener.bind("127.0.0.1", 0)
    var client = TcpStream.connect("127.0.0.1", ln.port)
    var peer = ln.accept()
    let chunk = "ok-adapter-12345" // 16 bytes = 0x10 hex chunk size
    assert str.len(chunk) == 16
    let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
        "10\r\n" + chunk + "\r\n0\r\n\r\n"
    assert peer.write_all(Bytes.from_str(chunked))
    let p1 = mk_plan("GET", "/chunk", ln.port, "{}", "")
    let r1 = ex.execute_plan(mut client, take p1, loop_policy(ln.port, 2, true))
    assert r1.ok && r1.status == 200 && str.eq(r1.body, chunk) && r1.attempts == 1
    peer.close()
    client.close()
    ln.close()

    var dead = TcpStream.from_fd(-1)
    let p2 = mk_plan("POST", "/v1/charges", 18080, "{}", "{}")
    let r2 = ex.execute_plan(mut dead, take p2, loop_policy(18080, 3, true))
    assert !r2.ok && str.eq(r2.code, ex.ERR_IO) && r2.attempts == 0

    var ln2 = TcpListener.bind("127.0.0.1", 0)
    var c3 = TcpStream.connect("127.0.0.1", ln2.port)
    var p3 = ln2.accept()
    p3.close()
    let p_io = mk_plan("POST", "/v1/charges", ln2.port, "{}", "{}")
    let r3 = ex.execute_plan(mut c3, take p_io, loop_policy(ln2.port, 2, true))
    assert !r3.ok && str.eq(r3.code, ex.ERR_IO)
    assert r3.attempts >= 1 && r3.attempts <= 2
    assert str.eq(r3.body, "")
    c3.close()
    ln2.close()
}

test "report_json emits valid redacted metadata without body or secrets" {
    let ok = ex.ExecResult {
        ok: true, status: 200, body: "SECRET-BODY-DO-NOT-LEAK Bearer sk-live-KEY",
        code: "", attempts: 1,
    }
    let rep = ex.report_json(ok)
    assert json_valid(rep)
    assert str.contains(rep, "\"ok\":true")
    assert str.contains(rep, "\"status\":200")
    assert str.contains(rep, "\"code\":\"\"")
    assert str.contains(rep, "\"attempts\":1")
    assert str.contains(rep, "\"body_bytes\":42")
    assert !str.contains(rep, "SECRET-BODY")
    assert !str.contains(rep, "Bearer")
    assert !str.contains(rep, "sk-live")

    let failed = ex.ExecResult {
        ok: false, status: 503, body: "upstream Authorization: Bearer SECRET",
        code: ex.ERR_STATUS, attempts: 3,
    }
    let rep2 = ex.report_json(failed)
    assert json_valid(rep2)
    assert str.contains(rep2, "\"ok\":false")
    assert str.contains(rep2, "\"code\":\"adapter_http_status\"")
    assert str.contains(rep2, "\"attempts\":3")
    assert !str.contains(rep2, "upstream")
    assert !str.contains(rep2, "Authorization")
    assert !str.contains(rep2, "SECRET")
}
