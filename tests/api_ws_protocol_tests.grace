// Offline WebSocket line-protocol envelope and fanout codec tests.

use std.str
use std.json.{JsonDoc, validate as json_valid}
use api.ws_protocol

fn sample_env() -> ws_protocol.WsEnvelope {
    ws_protocol.WsEnvelope {
        v: "1",
        tenant: "t-7",
        kind: ws_protocol.FRAME_JSON,
        scope: "app-api",
        room: "im:room_1-a",
        payload: "{\"msg\":\"hi\"}",
        seq: 42,
    }
}

fn assert_failed(env: ws_protocol.WsEnvelope) {
    assert str.eq(env.v, "")
    assert str.eq(env.tenant, "")
    assert str.eq(env.kind, "")
    assert str.eq(env.scope, "")
    assert str.eq(env.room, "")
    assert str.eq(env.payload, "")
    assert env.seq == -1
}

fn check_pair(take kind: str, take scope: str) {
    let env = ws_protocol.WsEnvelope {
        v: "1",
        tenant: "t-7",
        kind: kind,
        scope: scope,
        room: "im:room_1-a",
        payload: "hello",
        seq: 7,
    }
    let raw = ws_protocol.encode_envelope(env)
    assert str.len(raw) > 0
    let back = ws_protocol.decode_envelope(raw)
    assert str.eq(back.v, "1") && str.eq(back.kind, kind) && str.eq(back.scope, scope)
    assert str.eq(back.payload, "hello") && back.seq == 7
}

test "valid_room enforces lowercase ascii identifier whitelist" {
    assert ws_protocol.valid_room("a")
    assert ws_protocol.valid_room("im:room_1-a")
    assert ws_protocol.valid_room(str.repeat("a", 64))
    assert !ws_protocol.valid_room("")
    assert !ws_protocol.valid_room("Room")
    assert !ws_protocol.valid_room("a/b")
    assert !ws_protocol.valid_room("a b")
    assert !ws_protocol.valid_room("a\nb")
    assert !ws_protocol.valid_room(str.concat("room", "\x01"))
    assert !ws_protocol.valid_room(str.repeat("a", 65))
    assert !ws_protocol.valid_room("a.b")
}

test "encode_envelope and decode_envelope round-trip canonically" {
    let raw = ws_protocol.encode_envelope(sample_env())
    assert json_valid(raw)
    assert str.contains(raw, "\"v\":\"1\"")
    assert str.contains(raw, "\"tenant\":\"t-7\"")
    assert str.contains(raw, "\"seq\":42")
    let back = ws_protocol.decode_envelope(raw)
    assert str.eq(back.v, "1")
    assert str.eq(back.tenant, "t-7")
    assert str.eq(back.kind, ws_protocol.FRAME_JSON)
    assert str.eq(back.scope, "app-api")
    assert str.eq(back.room, "im:room_1-a")
    assert str.eq(back.payload, "{\"msg\":\"hi\"}")
    assert back.seq == 42
    assert str.eq(ws_protocol.encode_envelope(back), raw)
}

test "decode_envelope rejects invalid version, kind, scope, tenant, room and seq" {
    let base = ws_protocol.encode_envelope(sample_env())
    assert_failed(ws_protocol.decode_envelope(str.replace_all(base, "\"v\":\"1\"", "\"v\":\"2\"")))
    assert_failed(ws_protocol.decode_envelope(str.replace_all(base, "\"kind\":\"json\"", "\"kind\":\"text\"")))
    assert_failed(ws_protocol.decode_envelope(str.replace_all(base, "\"scope\":\"app-api\"", "\"scope\":\"web\"")))
    assert_failed(ws_protocol.decode_envelope(str.replace_all(base, "\"tenant\":\"t-7\"", "\"tenant\":\"\"")))
    assert_failed(ws_protocol.decode_envelope(str.replace_all(base, "\"room\":\"im:room_1-a\"", "\"room\":\"bad/room\"")))
    assert_failed(ws_protocol.decode_envelope(str.replace_all(base, "\"seq\":42", "\"seq\":-1")))

    let bad = ws_protocol.WsEnvelope {
        v: "1", tenant: "t-7", kind: ws_protocol.FRAME_JSON,
        scope: "app-api", room: "im", payload: "", seq: -1,
    }
    assert ws_protocol.encode_envelope(bad) == ""
}

test "oversized envelope is rejected on encode and decode" {
    let big = ws_protocol.WsEnvelope {
        v: "1", tenant: "t-7", kind: ws_protocol.FRAME_JSON,
        scope: "app-api", room: "im", payload: str.repeat("x", 9000), seq: 1,
    }
    assert ws_protocol.encode_envelope(big) == ""
    assert_failed(ws_protocol.decode_envelope(str.repeat("x", ws_protocol.MAX_ENVELOPE + 1)))

    let quoted = ws_protocol.WsEnvelope {
        v: "1", tenant: "t-7", kind: ws_protocol.FRAME_JSON,
        scope: "app-api", room: "im", payload: str.repeat("\"", 5000), seq: 1,
    }
    assert ws_protocol.encode_envelope(quoted) == ""

    let big2 = ws_protocol.WsEnvelope {
        v: "1", tenant: "t-7", kind: ws_protocol.FRAME_JSON,
        scope: "app-api", room: "im", payload: str.repeat("x", 9000), seq: 1,
    }
    assert ws_protocol.cluster_payload(big2) == ""
}

test "cluster_payload is compact, bounded and decodes identically" {
    let cp = ws_protocol.cluster_payload(sample_env())
    assert str.len(cp) > 0 && str.len(cp) <= ws_protocol.MAX_ENVELOPE
    assert !str.contains(cp, "\n") && !str.contains(cp, "\r") && !str.contains(cp, "\t")
    assert !str.contains(cp, "\x01")
    assert str.eq(cp, ws_protocol.encode_envelope(sample_env()))
    let back = ws_protocol.decode_envelope(cp)
    assert str.eq(back.v, "1") && str.eq(back.room, "im:room_1-a")
    assert str.eq(back.payload, "{\"msg\":\"hi\"}") && back.seq == 42
}

test "report_json summarizes without leaking payload" {
    let secret = "SECRET_PAYLOAD_BODY_DO_NOT_LEAK"
    let env = ws_protocol.WsEnvelope {
        v: "1", tenant: "t-7", kind: ws_protocol.FRAME_JSON,
        scope: "app-api", room: "im:room_1-a", payload: secret, seq: 42,
    }
    let rep = ws_protocol.report_json(env)
    assert json_valid(rep)
    let doc = JsonDoc.parse(rep)
    assert str.eq(doc.get_str("v"), "1")
    assert str.eq(doc.get_str("kind"), "json")
    assert str.eq(doc.get_str("scope"), "app-api")
    assert str.eq(doc.get_str("room"), "im:room_1-a")
    assert doc.get_i64("seq") == 42
    assert doc.get_i64("payload_bytes") == str.len(secret)
    assert !doc.has_key("payload")
    assert !doc.has_key("tenant")
    assert !str.contains(rep, secret)
}

test "control characters in fields and escaped JSON payload are rejected" {
    let ctrl_payload = ws_protocol.WsEnvelope {
        v: "1", tenant: "t-7", kind: ws_protocol.FRAME_JSON,
        scope: "app-api", room: "im", payload: "a\nb", seq: 1,
    }
    assert ws_protocol.encode_envelope(ctrl_payload) == ""

    let ctrl_payload2 = ws_protocol.WsEnvelope {
        v: "1", tenant: "t-7", kind: ws_protocol.FRAME_JSON,
        scope: "app-api", room: "im", payload: "a\nb", seq: 1,
    }
    assert ws_protocol.cluster_payload(ctrl_payload2) == ""

    let ctrl_tenant = ws_protocol.WsEnvelope {
        v: "1", tenant: str.concat("t", "\x01"), kind: ws_protocol.FRAME_JSON,
        scope: "app-api", room: "im", payload: "ok", seq: 1,
    }
    assert ws_protocol.encode_envelope(ctrl_tenant) == ""

    let base = ws_protocol.encode_envelope(sample_env())
    let escaped = str.replace_all(base, "hi", "h\\ni")
    assert_failed(ws_protocol.decode_envelope(escaped))
    let escaped_u = str.replace_all(base, "hi", "h\\u000ai")
    assert_failed(ws_protocol.decode_envelope(escaped_u))
}

test "malformed json and wrong field types fail closed" {
    assert_failed(ws_protocol.decode_envelope(""))
    assert_failed(ws_protocol.decode_envelope("{not json"))
    assert_failed(ws_protocol.decode_envelope("[]"))
    assert_failed(ws_protocol.decode_envelope("{}"))
    let base = ws_protocol.encode_envelope(sample_env())
    assert_failed(ws_protocol.decode_envelope(str.replace_all(base, "\"seq\":42", "\"seq\":\"42\"")))
    assert_failed(ws_protocol.decode_envelope(str.replace_all(base, "\"seq\":42", "\"seq\":1.5")))
    assert_failed(ws_protocol.decode_envelope(str.replace_all(base, "\"v\":\"1\"", "\"v\":1")))
    let extra = str.replace_all(base, "\"seq\":42", "\"seq\":42,\"extra\":1")
    assert ws_protocol.decode_envelope(extra).seq == 42
}

test "all frame kinds and scopes are accepted" {
    check_pair(ws_protocol.FRAME_JSON, "admin-api")
    check_pair(ws_protocol.FRAME_JSON, "app-api")
    check_pair(ws_protocol.FRAME_JSON, "cluster")
    check_pair(ws_protocol.FRAME_BINARY, "app-api")
    check_pair(ws_protocol.FRAME_PING, "cluster")
    check_pair(ws_protocol.FRAME_PONG, "admin-api")
}
