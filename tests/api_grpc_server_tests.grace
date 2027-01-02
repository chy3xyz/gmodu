//! HTTP/2 gRPC server transport: method registration, unary dispatch round-trip,
//! validation failures, error statuses and bounded invalid-socket handling.

use std.str
use std.bytes
use std.h2
use std.net
use api.grpc
use api.grpc_server

fn make_req(take method: str, take path: str, take hdrs: str, take body: Bytes, ok: bool) -> h2.H2ServerReq {
    h2.H2ServerReq {
        stream_id: 1,
        method: method,
        path: path,
        authority: "localhost",
        headers_raw: hdrs,
        body: body,
        ok: ok,
        reject_status: 0,
        end_stream: true,
    }
}

fn echo_reply(payload: Bytes) -> grpc_server.GrpcReply {
    grpc_server.GrpcReply { status: 0, body: payload.slice_copy(0, payload.len()) }
}

fn prefix_reply(payload: Bytes) -> grpc_server.GrpcReply {
    var out = Bytes.new()
    out.push_str("ok:")
    out.push_bytes(payload)
    grpc_server.GrpcReply { status: 0, body: out }
}

fn internal_reply(payload: Bytes) -> grpc_server.GrpcReply {
    grpc_server.GrpcReply { status: 13, body: payload.slice_copy(0, payload.len()) }
}

fn sample_service() -> grpc_server.GrpcService {
    var svc = grpc_server.GrpcService.new()
    svc.register("/gmodu.health/Check", echo_reply)
    svc.register("/gmodu.echo/Prefix", prefix_reply)
    svc.register("/gmodu.fail/Internal", internal_reply)
    svc
}

test "register and find resolve method indexes with zero initial counters" {
    var svc = grpc_server.GrpcService.new()
    assert svc.methods.len() == 0
    assert svc.served == 0
    assert svc.errors == 0
    assert svc.find("/gmodu.health/Check") == -1

    svc.register("/gmodu.health/Check", echo_reply)
    svc.register("/gmodu.echo/Prefix", prefix_reply)
    assert svc.methods.len() == 2
    assert svc.find("/gmodu.health/Check") == 0
    assert svc.find("/gmodu.echo/Prefix") == 1
    assert svc.find("/gmodu.health/Missing") == -1
    assert str.eq(svc.methods[0].path, "/gmodu.health/Check")
    assert svc.served == 0
    assert svc.errors == 0
}

test "dispatch unary round-trip frames payload and reports grpc-status 0" {
    var svc = sample_service()
    var payload = Bytes.new()
    payload.push_str("ping-42")
    let req = make_req(
        "POST",
        "/gmodu.echo/Prefix",
        "content-type: application/grpc\r\n",
        grpc.frame_message(payload),
        true,
    )
    let resp = grpc_server.dispatch(mut svc, req)
    assert resp.valid
    assert resp.http_status == 200
    assert resp.grpc_status == 0
    assert str.eq(resp.content_type, grpc.GRPC_CONTENT_TYPE)
    assert str.contains(resp.headers, "grpc-status: 0")
    assert str.contains(resp.headers, "x-gmodu-grpc: 1")

    let frame = grpc.parse_frame(resp.body)
    assert frame.valid
    assert frame.consumed == resp.body.len()
    assert frame.payload.to_str() == "ok:ping-42"
    assert svc.served == 1
    assert svc.errors == 0
}

test "dispatch accepts case-insensitive content-type and rejects unknown methods" {
    var svc = sample_service()
    var payload = Bytes.new()
    payload.push_str("alive")
    let ok_req = make_req(
        "POST",
        "/gmodu.health/Check",
        "CONTENT-TYPE: Application/GRPC+proto\r\n",
        grpc.frame_message(payload),
        true,
    )
    let ok_resp = grpc_server.dispatch(mut svc, ok_req)
    assert ok_resp.valid
    assert ok_resp.grpc_status == 0
    assert grpc.parse_frame(ok_resp.body).payload.to_str() == "alive"

    let missing = make_req(
        "POST",
        "/gmodu.unknown/Call",
        "content-type: application/grpc\r\n",
        grpc.frame_message(payload),
        true,
    )
    let resp = grpc_server.dispatch(mut svc, missing)
    assert !resp.valid
    assert resp.http_status == 200
    assert resp.grpc_status == 5
    assert resp.body.len() == 0
    assert str.contains(resp.headers, "grpc-status: 5")
    assert str.contains(resp.headers, "x-gmodu-grpc: 1")
    assert svc.served == 1
    assert svc.errors == 1
}

test "dispatch rejects bad content-type, non-POST, truncated frames and failed requests" {
    var svc = sample_service()
    var payload = Bytes.new()
    payload.push_str("data")
    let framed = grpc.frame_message(payload)

    let bad_ct = make_req("POST", "/gmodu.health/Check", "content-type: text/plain\r\n", grpc.frame_message(payload), true)
    let r1 = grpc_server.dispatch(mut svc, bad_ct)
    assert !r1.valid
    assert r1.http_status == 415
    assert r1.grpc_status == 3
    assert str.contains(r1.headers, "grpc-status: 3")

    let bad_method = make_req("GET", "/gmodu.health/Check", "content-type: application/grpc\r\n", grpc.frame_message(payload), true)
    let r2 = grpc_server.dispatch(mut svc, bad_method)
    assert !r2.valid
    assert r2.http_status == 405
    assert r2.grpc_status == 3

    let short_header = framed.slice_copy(0, 4)
    let r3 = grpc_server.dispatch(mut svc, make_req("POST", "/gmodu.health/Check", "content-type: application/grpc\r\n", short_header, true))
    assert !r3.valid
    assert r3.http_status == 200
    assert r3.grpc_status == 3
    assert r3.body.len() == 0

    let short_body = framed.slice_copy(0, framed.len() - 1)
    let r4 = grpc_server.dispatch(mut svc, make_req("POST", "/gmodu.health/Check", "content-type: application/grpc\r\n", short_body, true))
    assert !r4.valid
    assert r4.grpc_status == 3

    let dead = make_req("POST", "/gmodu.health/Check", "content-type: application/grpc\r\n", grpc.frame_message(payload), false)
    let r5 = grpc_server.dispatch(mut svc, dead)
    assert !r5.valid
    assert r5.http_status == 415
    assert r5.grpc_status == 3
    assert svc.served == 0
    assert svc.errors == 5
}

test "handler non-zero gRPC status yields empty framed body and counted error" {
    var svc = sample_service()
    var payload = Bytes.new()
    payload.push_str("boom")
    let req = make_req(
        "POST",
        "/gmodu.fail/Internal",
        "content-type: application/grpc\r\n",
        grpc.frame_message(payload),
        true,
    )
    let resp = grpc_server.dispatch(mut svc, req)
    assert resp.valid
    assert resp.http_status == 200
    assert resp.grpc_status == 13
    assert resp.body.len() == 0
    assert str.contains(resp.headers, "grpc-status: 13")
    assert str.contains(resp.headers, "x-gmodu-grpc: 1")
    assert svc.served == 0
    assert svc.errors == 1
}

test "serve_one_tcp on invalid TcpStream returns zero without panicking" {
    var svc = sample_service()
    let bad_sock = net.TcpStream.from_fd(-1)
    let n = grpc_server.serve_one_tcp(mut svc, bad_sock, Bytes.new())
    assert n == 0
    assert svc.served == 0
    assert svc.errors == 0
}
