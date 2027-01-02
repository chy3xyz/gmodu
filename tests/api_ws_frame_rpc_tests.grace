// Offline P2.6-2 tests: ws_binary.BinaryFrame -> business opcode dispatch,
// ACK encoding and redacted JSON reporting. Pure value, no network I/O.

use std.str
use std.str.{Str}
use std.json.{JsonDoc, validate as json_valid}
use api.ws_binary
use api.ws_protocol
use api.ws_frame_rpc

fn mk_frame(kind: i64, seq: i64, take tenant: str, take room: str,
            take payload: str) -> ws_binary.BinaryFrame {
    ws_binary.BinaryFrame {
        kind: kind,
        seq: seq,
        tenant: tenant,
        room: room,
        payload: payload,
        findings: StrVec.new(),
    }
}

fn mk_env(take kind: str, take scope: str, take room: str,
          take payload: str, seq: i64) -> ws_protocol.WsEnvelope {
    ws_protocol.WsEnvelope {
        v: "1",
        tenant: "t-7",
        kind: kind,
        scope: scope,
        room: room,
        payload: payload,
        seq: seq,
    }
}

fn assert_fail(a: ws_frame_rpc.FrameAction) {
    assert str.eq(a.kind, "")
    assert str.eq(a.tenant, "")
    assert str.eq(a.room, "")
    assert str.eq(a.reply, "")
    assert !a.broadcast
    assert a.findings.len() >= 1
    assert str.starts_with(a.findings[0], "fatal|ws_frame_")
}

fn bad_utf8_str() -> str {
    var sb = Str.new()
    sb.push_byte(0xFF)
    sb.push_byte(0x41)
    sb.to_str()
}

test "contract constants match section 10.2" {
    assert ws_frame_rpc.OP_ACK == 1
    assert ws_frame_rpc.OP_FANOUT == 1001
    assert ws_frame_rpc.OP_STATUS == 1002
    assert ws_frame_rpc.MAX_REPLY_LEN == 4000
    // Business opcodes live in their own namespace: dispatch reads frame.kind /
    // payload envelope kind, never frame.seq or a numeric opcode on the wire.
    assert ws_frame_rpc.OP_ACK != ws_frame_rpc.OP_FANOUT
    assert ws_frame_rpc.OP_FANOUT != ws_frame_rpc.OP_STATUS
    assert ws_frame_rpc.OP_FANOUT > ws_binary.FRAME_ACK
    assert ws_frame_rpc.OP_STATUS > ws_binary.FRAME_ACK
}

test "FRAME_ACK receipt dispatches to unicast OP_ACK with empty reply" {
    let wire = ws_binary.encode_frame(mk_frame(ws_binary.FRAME_ACK, 17, "t-7", "im:room_1", "ok"))
    assert wire.len() > 0
    let decoded = ws_binary.decode_frame(wire)
    assert decoded.findings.len() == 0

    let a = ws_frame_rpc.dispatch_frame(decoded)
    assert str.eq(a.kind, "ack")
    assert str.eq(a.tenant, "t-7")
    assert str.eq(a.room, "im:room_1")
    assert str.eq(a.reply, "")
    assert !a.broadcast
    assert a.findings.len() == 0
}

test "json and binary envelopes dispatch to OP_FANOUT with exact tenant and room" {
    let kinds = [ws_protocol.FRAME_JSON, ws_protocol.FRAME_BINARY]
    var i: i64 = 0
    while i < kinds.len() {
        let body = "{\"msg\":\"你好 🌿\"}"
        let body_copy = str.concat(body, "")
        let env = mk_env(str.concat(kinds[i], ""), "app-api", "im:room_1-a", body, 300)
        let frame = ws_binary.envelope_to_frame(env)
        assert frame.findings.len() == 0

        let a = ws_frame_rpc.dispatch_frame(frame)
        assert str.eq(a.kind, "fanout")
        assert str.eq(a.tenant, "t-7")
        assert str.eq(a.room, "im:room_1-a")
        assert str.eq(a.reply, body_copy)
        assert a.broadcast
        assert a.findings.len() == 0
        i += 1
    }
}

test "ping maps to OP_ACK and pong maps to OP_STATUS with broadcast disabled" {
    let ping = ws_binary.envelope_to_frame(
        mk_env(ws_protocol.FRAME_PING, "cluster", "im:room_1", "PING_SECRET_BODY", 41))
    assert ping.findings.len() == 0
    let ack_act = ws_frame_rpc.dispatch_frame(ping)
    assert str.eq(ack_act.kind, "ack")
    assert str.eq(ack_act.reply, "ack")
    assert !ack_act.broadcast
    assert str.eq(ack_act.tenant, "t-7")
    assert str.eq(ack_act.room, "im:room_1")
    assert ack_act.findings.len() == 0

    let pong = ws_binary.envelope_to_frame(
        mk_env(ws_protocol.FRAME_PONG, "cluster", "im:room_1", "PONG_SECRET_BODY", 42))
    assert pong.findings.len() == 0
    let status_act = ws_frame_rpc.dispatch_frame(pong)
    assert str.eq(status_act.kind, "status")
    assert !status_act.broadcast
    assert status_act.findings.len() == 0
    assert json_valid(status_act.reply)
    let doc = JsonDoc.parse(status_act.reply)
    assert doc.get_i64("op") == ws_frame_rpc.OP_STATUS
    assert doc.get_i64("seq") == 42
    assert str.eq(doc.get_str("tenant"), "t-7")
    assert str.eq(doc.get_str("room"), "im:room_1")
    assert !str.contains(status_act.reply, "PONG_SECRET_BODY")
}

test "input findings and invalid frame fields fail closed" {
    var with_findings = mk_frame(ws_binary.FRAME_ACK, 1, "t-7", "im", "x")
    with_findings.findings.push("fatal|ws_binary_bad_crc")
    let a = ws_frame_rpc.dispatch_frame(with_findings)
    assert str.eq(a.kind, "")
    assert a.findings.len() == 2
    assert str.eq(a.findings[0], "fatal|ws_binary_bad_crc")
    assert str.starts_with(a.findings[1], "fatal|ws_frame_")

    assert_fail(ws_frame_rpc.dispatch_frame(mk_frame(ws_binary.FRAME_ACK, 1, "", "im", "x")))
    assert_fail(ws_frame_rpc.dispatch_frame(mk_frame(ws_binary.FRAME_ACK, 1, "t\n", "im", "x")))
    assert_fail(ws_frame_rpc.dispatch_frame(mk_frame(ws_binary.FRAME_ACK, 1, "t-7", "r\x01", "x")))
    assert_fail(ws_frame_rpc.dispatch_frame(mk_frame(ws_binary.FRAME_ACK, 1, "t-7", "im", "a\nb")))
    assert_fail(ws_frame_rpc.dispatch_frame(mk_frame(ws_binary.FRAME_ACK, -1, "t-7", "im", "x")))
    assert_fail(ws_frame_rpc.dispatch_frame(mk_frame(ws_binary.FRAME_ACK, 1, bad_utf8_str(), "im", "x")))
    assert_fail(ws_frame_rpc.dispatch_frame(mk_frame(ws_binary.FRAME_ENVELOPE, 1, "t-7", "im", str.repeat("x", 8000))))
}

test "unknown wire kind, unknown envelope kind, bad scope and wildcard room fail closed" {
    assert_fail(ws_frame_rpc.dispatch_frame(mk_frame(0, 1, "t-7", "im", "x")))
    assert_fail(ws_frame_rpc.dispatch_frame(mk_frame(3, 1, "t-7", "im", "x")))
    assert_fail(ws_frame_rpc.dispatch_frame(mk_frame(ws_frame_rpc.OP_FANOUT, 1, "t-7", "im", "x")))
    assert_fail(ws_frame_rpc.dispatch_frame(mk_frame(ws_binary.FRAME_ENVELOPE, 1, "t-7", "*", "app-api|json|hi")))
    assert_fail(ws_frame_rpc.dispatch_frame(mk_frame(ws_binary.FRAME_ACK, 1, "t-7", "*", "hi")))
    assert_fail(ws_frame_rpc.dispatch_frame(mk_frame(ws_binary.FRAME_ENVELOPE, 1, "t-7", "im", "no-delimiter")))
    assert_fail(ws_frame_rpc.dispatch_frame(mk_frame(ws_binary.FRAME_ENVELOPE, 1, "t-7", "im", "app-api|text|hi")))
    assert_fail(ws_frame_rpc.dispatch_frame(mk_frame(ws_binary.FRAME_ENVELOPE, 1, "t-7", "im", "web|json|hi")))
    assert_fail(ws_frame_rpc.dispatch_frame(mk_frame(ws_binary.FRAME_ENVELOPE, 1, "t-7", "bad/room", "app-api|json|hi")))
    assert_fail(ws_frame_rpc.dispatch_frame(mk_frame(ws_binary.FRAME_ENVELOPE, 1, "t-7", "im", "app-api||hi")))
}

test "OP_FANOUT reply hits MAX_REPLY_LEN boundary and rejects overflow" {
    let ok_env = mk_env(ws_protocol.FRAME_JSON, "app-api", "im:room_1",
                        str.repeat("x", ws_frame_rpc.MAX_REPLY_LEN), 9)
    let ok_frame = ws_binary.envelope_to_frame(ok_env)
    assert ok_frame.findings.len() == 0
    let ok_act = ws_frame_rpc.dispatch_frame(ok_frame)
    assert str.eq(ok_act.kind, "fanout")
    assert a_ok_len(ok_act)

    let bad_env = mk_env(ws_protocol.FRAME_JSON, "app-api", "im:room_1",
                         str.repeat("x", ws_frame_rpc.MAX_REPLY_LEN + 1), 9)
    let bad_frame = ws_binary.envelope_to_frame(bad_env)
    assert bad_frame.findings.len() == 0
    assert_fail(ws_frame_rpc.dispatch_frame(bad_frame))
}

fn a_ok_len(a: ws_frame_rpc.FrameAction) -> bool {
    assert a.broadcast
    assert str.len(a.reply) == ws_frame_rpc.MAX_REPLY_LEN
    assert a.findings.len() == 0
    true
}

test "encode_ack emits valid FRAME_ACK wire bytes and fails closed on bad text" {
    let src = mk_frame(ws_binary.FRAME_ENVELOPE, 88, "t-7", "im:room_1", "app-api|json|hi")
    let raw = ws_frame_rpc.encode_ack(src, "delivered")
    assert raw.len() > 0 && raw.len() <= ws_binary.MAX_FRAME_LEN
    let back = ws_binary.decode_frame(raw)
    assert back.findings.len() == 0
    assert back.kind == ws_binary.FRAME_ACK
    assert back.seq == 88
    assert str.eq(back.tenant, "t-7") && str.eq(back.room, "im:room_1")
    assert str.eq(back.payload, "delivered")

    let max_text = str.repeat("y", ws_frame_rpc.MAX_REPLY_LEN)
    let max_raw = ws_frame_rpc.encode_ack(
        mk_frame(ws_binary.FRAME_ACK, 1, "t-7", "im", ""), max_text)
    assert max_raw.len() > 0
    assert str.len(ws_binary.decode_frame(max_raw).payload) == ws_frame_rpc.MAX_REPLY_LEN

    assert ws_frame_rpc.encode_ack(
        mk_frame(ws_binary.FRAME_ACK, 1, "t-7", "im", ""),
        str.repeat("y", ws_frame_rpc.MAX_REPLY_LEN + 1)).len() == 0
    assert ws_frame_rpc.encode_ack(
        mk_frame(ws_binary.FRAME_ACK, 1, "t-7", "im", ""), "a\nb").len() == 0
    assert ws_frame_rpc.encode_ack(
        mk_frame(ws_binary.FRAME_ACK, 1, "t-7", "im", ""), str.concat("a", "\x7F")).len() == 0
    assert ws_frame_rpc.encode_ack(
        mk_frame(ws_binary.FRAME_ACK, 1, "t-7", "im", ""), str.concat("a", "\xC2\x80")).len() == 0
    assert ws_frame_rpc.encode_ack(
        mk_frame(ws_binary.FRAME_ACK, 1, "t-7", "im", ""), bad_utf8_str()).len() == 0
    assert ws_frame_rpc.encode_ack(
        mk_frame(ws_binary.FRAME_ACK, -1, "t-7", "im", ""), "ok").len() == 0

    var failed = mk_frame(ws_binary.FRAME_ACK, 1, "t-7", "im", "")
    failed.findings.push("fatal|ws_binary_bad_crc")
    assert ws_frame_rpc.encode_ack(failed, "ok").len() == 0
}

test "report_json summarizes action without disclosing reply body or findings text" {
    let secret = "SUPER_SECRET_REPLY_BODY_DO_NOT_LEAK"
    let secret_copy = str.concat(secret, "")
    let env = mk_env(ws_protocol.FRAME_JSON, "app-api", "im:room_1-a", secret, 12)
    let act = ws_frame_rpc.dispatch_frame(ws_binary.envelope_to_frame(env))
    let rep = ws_frame_rpc.report_json(act)
    assert json_valid(rep)
    let doc = JsonDoc.parse(rep)
    assert str.eq(doc.get_str("kind"), "fanout")
    assert str.eq(doc.get_str("tenant"), "t-7")
    assert str.eq(doc.get_str("room"), "im:room_1-a")
    assert doc.get_bool("broadcast")
    assert doc.get_i64("reply_len") == str.len(secret_copy)
    assert doc.get_i64("findings_count") == 0
    assert !doc.has_key("reply")
    assert !str.contains(rep, secret_copy)

    let fail_rep = ws_frame_rpc.report_json(
        ws_frame_rpc.dispatch_frame(mk_frame(0, 1, "t-7", "im", str.concat(secret_copy, ""))))
    assert json_valid(fail_rep)
    let fail_doc = JsonDoc.parse(fail_rep)
    assert str.eq(fail_doc.get_str("kind"), "")
    assert !fail_doc.get_bool("broadcast")
    assert fail_doc.get_i64("findings_count") == 1
    assert !str.contains(fail_rep, "fatal|")
    assert !str.contains(fail_rep, secret_copy)
}
