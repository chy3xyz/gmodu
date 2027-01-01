//! Offline tests for the RESP2 encoder, frame decoder, fail-closed client,
//! and bounded pipeline. No external Redis server is required.

use std.str
use std.net.{TcpListener}
use data.redis

test "encode_command emits RESP2 array frames" {
    var args = StrVec.new()
    assert str.eq(redis.encode_command(args), "")

    args.push("GET")
    args.push("k")
    assert str.eq(redis.encode_command(args), "*2\r\n$3\r\nGET\r\n$1\r\nk\r\n")

    args.clear()
    args.push("SET")
    args.push("k")
    args.push("hello world")
    assert str.eq(redis.encode_command(args), "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$11\r\nhello world\r\n")
}

test "decode_frame parses all five RESP2 kinds" {
    let simple = redis.decode_frame("+PONG\r\n")
    assert simple.valid && str.eq(simple.kind, "simple") && str.eq(simple.value, "PONG")

    let err = redis.decode_frame("-ERR unknown command\r\n")
    assert err.valid && str.eq(err.kind, "error") && str.eq(err.value, "ERR unknown command")

    let integer = redis.decode_frame(":42\r\n")
    assert integer.valid && str.eq(integer.kind, "integer") && str.eq(integer.value, "42")

    let neg = redis.decode_frame(":-7\r\n")
    assert neg.valid && str.eq(neg.kind, "integer") && str.eq(neg.value, "-7")

    let bulk = redis.decode_frame("$5\r\nhello\r\n")
    assert bulk.valid && str.eq(bulk.kind, "bulk") && str.eq(bulk.value, "hello")

    let empty = redis.decode_frame("$0\r\n\r\n")
    assert empty.valid && str.eq(empty.kind, "bulk") && str.eq(empty.value, "")

    let null_bulk = redis.decode_frame("$-1\r\n")
    assert null_bulk.valid && str.eq(null_bulk.kind, "bulk") && str.eq(null_bulk.value, "")

    let array = redis.decode_frame("*2\r\n")
    assert array.valid && str.eq(array.kind, "array") && str.eq(array.value, "2")
}

test "decode_frame rejects malformed or truncated frames" {
    var cases = StrVec.new()
    cases.push("")
    cases.push("PONG\r\n")
    cases.push("+PONG")
    cases.push("?bad\r\n")
    cases.push(":abc\r\n")
    cases.push("$" + "abc\r\n")
    cases.push("$" + "3\r\nab")
    cases.push("$" + "3\r\nabcXX")
    cases.push("*x\r\n")
    cases.push("*-2\r\n")
    var i: i64 = 0
    while i < cases.len() {
        let frame = redis.decode_frame(cases.get(i))
        assert !frame.valid
        assert str.eq(frame.kind, "")
        assert str.eq(frame.value, "")
        i += 1
    }
}

test "pipeline enforces capacity bound with zero socket I/O" {
    var c = redis.RedisClient {
        fd: 0, addr: "", timeout_ms: 100,
        pipeline_cap: 2, requests: 0, errors: 0,
    }
    var cmds = Vec[StrVec].new()
    var args = StrVec.new()
    var i: i64 = 0
    while i < 3 {
        args.clear()
        args.push("PING")
        cmds.push(args.clone())
        i += 1
    }
    let res = c.pipeline(cmds)
    assert res.len() == 0
    assert c.errors == 1
    assert c.requests == 0

    var zero = redis.RedisClient {
        fd: 0, addr: "", timeout_ms: 100,
        pipeline_cap: 0, requests: 0, errors: 0,
    }
    var empty = Vec[StrVec].new()
    assert zero.pipeline(empty).len() == 0
    assert zero.errors == 1
}

test "connect fails gracefully on refused loopback port" {
    var c = redis.connect("127.0.0.1:1", 200)
    assert c.fd == -1
    assert !c.is_connected()
    assert c.errors == 1
    assert c.pipeline_cap == redis.DEFAULT_PIPELINE_CAP
    assert c.requests == 0

    var args = StrVec.new()
    args.push("PING")
    assert str.eq(c.command(args), "")
    assert !c.ping()
    assert str.eq(c.get("k"), "")
    assert !c.set("k", "v")
    assert !c.del("k")
    assert c.incr("n") == 0
    var cmds = Vec[StrVec].new()
    cmds.push(args)
    assert c.pipeline(cmds).len() == 0
    assert c.errors == 8
    c.close()
    assert c.fd == -1
}

test "connect rejects malformed addresses without network access" {
    var bad = StrVec.new()
    bad.push("127.0.0.1")
    bad.push(":6379")
    bad.push("127.0.0.1:")
    bad.push("127.0.0.1:0")
    bad.push("127.0.0.1:99999")
    var i: i64 = 0
    while i < bad.len() {
        let c = redis.connect(bad.get(i), 100)
        assert c.fd == -1
        assert !c.is_connected()
        assert c.errors == 1
        i += 1
    }
}

test "client and pipeline exchange RESP frames with a local peer" {
    var ln = TcpListener.bind("127.0.0.1", 0)
    assert ln.is_valid()
    let addr = "127.0.0.1:" + str.from_i64(ln.port)
    var c = redis.connect(addr, 1000)
    assert c.is_connected()
    assert c.errors == 0
    var peer = ln.accept()

    assert peer.write_all(Bytes.from_str("+PONG\r\n"))
    assert c.ping()
    assert c.requests == 1

    assert peer.write_all(Bytes.from_str("$3\r\nfoo\r\n"))
    assert str.eq(c.get("k"), "foo")

    assert peer.write_all(Bytes.from_str("+OK\r\n"))
    assert c.set("k", "v")

    assert peer.write_all(Bytes.from_str(":1\r\n"))
    assert c.del("k")

    assert peer.write_all(Bytes.from_str(":7\r\n"))
    assert c.incr("n") == 7

    assert peer.write_all(Bytes.from_str("-ERR no auth\r\n"))
    assert str.eq(c.get("bad"), "")
    assert c.errors == 1

    var cmds = Vec[StrVec].new()
    var a = StrVec.new()
    a.push("GET")
    a.push("a")
    cmds.push(a)
    var b = StrVec.new()
    b.push("INCR")
    b.push("n")
    cmds.push(b)
    assert peer.write_all(Bytes.from_str("$2\r\nhi\r\n:9\r\n"))
    let replies = c.pipeline(cmds)
    assert replies.len() == 2
    assert str.eq(replies.get(0), "hi")
    assert str.eq(replies.get(1), "9")

    c.close()
    assert !c.is_connected()
    peer.close()
    ln.close()
}
