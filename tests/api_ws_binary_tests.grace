// Offline versioned WebSocket binary frame codec tests.
// Explicitly exercises the protobuf-like varint + GOB-lite type-tag subset,
// IEEE CRC32 framing, fail-closed validation and envelope interop.

use std.str
use std.str.{Str}
use std.bits
use std.json.{JsonDoc, validate as json_valid}
use api.ws_binary
use api.ws_protocol

fn mk_frame(kind: i64, seq: i64, take tenant: str, take room: str, take payload: str) -> ws_binary.BinaryFrame {
    ws_binary.BinaryFrame {
        kind: kind,
        seq: seq,
        tenant: tenant,
        room: room,
        payload: payload,
        findings: StrVec.new(),
    }
}

fn vec_eq(a: Vec[u8], b: Vec[u8]) -> bool {
    if a.len() != b.len() { return false }
    var i: i64 = 0
    while i < a.len() {
        if (a[i] as i64) != (b[i] as i64) { return false }
        i += 1
    }
    true
}

fn crc32_update(crc: i64, byte: i64) -> i64 {
    var c = crc ^ (byte & 0xFF)
    var k: i64 = 0
    while k < 8 {
        if (c & 1) != 0 { c = bits.lshr(c, 1) ^ 0xEDB88320 }
        else { c = bits.lshr(c, 1) }
        k += 1
    }
    c
}

fn with_crc(body: Vec[u8]) -> Vec[u8] {
    var crc: i64 = 0xFFFFFFFF
    var i: i64 = 0
    while i < body.len() {
        crc = crc32_update(crc, body[i] as i64)
        i += 1
    }
    let want = (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF
    var out = Vec[u8].new()
    i = 0
    while i < body.len() { out.push(body[i]); i += 1 }
    out.push((want & 0xFF) as u8)
    out.push(((bits.lshr(want, 8)) & 0xFF) as u8)
    out.push(((bits.lshr(want, 16)) & 0xFF) as u8)
    out.push(((bits.lshr(want, 24)) & 0xFF) as u8)
    out
}

fn bad_utf8_str() -> str {
    var sb = Str.new()
    sb.push_byte(0xFF)
    sb.push_byte(0x41)
    sb.to_str()
}

fn assert_failed(f: ws_binary.BinaryFrame, code: str) {
    assert f.kind == 0
    assert f.seq == 0
    assert str.eq(f.tenant, "")
    assert str.eq(f.room, "")
    assert str.eq(f.payload, "")
    assert f.findings.len() == 1
    assert str.eq(f.findings[0], code)
}

fn assert_any_failed(f: ws_binary.BinaryFrame) {
    assert f.kind == 0
    assert f.seq == 0
    assert str.eq(f.tenant, "")
    assert str.eq(f.room, "")
    assert str.eq(f.payload, "")
    assert f.findings.len() >= 1
    assert str.starts_with(f.findings[0], "fatal|ws_binary_")
}

test "wire layout matches magic LE, varints and standard IEEE CRC32 vector" {
    assert ws_binary.MAGIC == 0x474D4455
    assert ws_binary.VERSION == 1
    assert ws_binary.FRAME_ENVELOPE == 1
    assert ws_binary.FRAME_ACK == 2
    assert ws_binary.MAX_FRAME_LEN == 8000

    let raw = ws_binary.encode_frame(mk_frame(ws_binary.FRAME_ENVELOPE, 0, "t", "", ""))
    let want: Vec[u8] = [0x55, 0x44, 0x4D, 0x47, 1, 1, 0, 1, 116, 0, 0,
                         0x0C, 0x37, 0xD5, 0x7F]
    assert vec_eq(raw, want)

    let back = ws_binary.decode_frame(want)
    assert back.findings.len() == 0
    assert back.kind == ws_binary.FRAME_ENVELOPE && back.seq == 0
    assert str.eq(back.tenant, "t") && str.eq(back.room, "") && str.eq(back.payload, "")

    let raw2 = ws_binary.encode_frame(mk_frame(ws_binary.FRAME_ACK, 127, "t", "r1", "hello"))
    let want2: Vec[u8] = [0x55, 0x44, 0x4D, 0x47, 1, 2, 127, 1, 116, 2, 114, 49, 5,
                          104, 101, 108, 108, 111, 0x12, 0x60, 0x86, 0xB4]
    assert vec_eq(raw2, want2)
    let back2 = ws_binary.decode_frame(want2)
    assert back2.findings.len() == 0 && back2.kind == ws_binary.FRAME_ACK
    assert back2.seq == 127 && str.eq(back2.room, "r1") && str.eq(back2.payload, "hello")
}

test "encode_frame and decode_frame round-trip UTF-8 and multi-byte varint seq" {
    let payload = "{\"msg\":\"你好, healing 🌿\"}"
    let payload_copy = str.concat(payload, "")
    let f = mk_frame(ws_binary.FRAME_ENVELOPE, 300, "tenant-中文", "im:room_1", payload)
    let raw = ws_binary.encode_frame(f)
    assert raw.len() > 0 && raw.len() <= ws_binary.MAX_FRAME_LEN
    let back = ws_binary.decode_frame(raw)
    assert back.findings.len() == 0
    assert back.kind == ws_binary.FRAME_ENVELOPE && back.seq == 300
    assert str.eq(back.tenant, "tenant-中文")
    assert str.eq(back.room, "im:room_1")
    assert str.eq(back.payload, payload_copy)
    assert vec_eq(ws_binary.encode_frame(back), raw)
}

test "encode_frame rejects bad kind, negative seq, empty tenant, controls and invalid UTF-8" {
    assert ws_binary.encode_frame(mk_frame(0, 0, "t", "r", "x")).len() == 0
    assert ws_binary.encode_frame(mk_frame(3, 0, "t", "r", "x")).len() == 0
    assert ws_binary.encode_frame(mk_frame(-1, 0, "t", "r", "x")).len() == 0
    assert ws_binary.encode_frame(mk_frame(ws_binary.FRAME_ACK, -1, "t", "r", "x")).len() == 0
    assert ws_binary.encode_frame(mk_frame(ws_binary.FRAME_ACK, 1, "", "r", "x")).len() == 0
    assert ws_binary.encode_frame(mk_frame(ws_binary.FRAME_ACK, 1, "t\n", "r", "x")).len() == 0
    assert ws_binary.encode_frame(mk_frame(ws_binary.FRAME_ACK, 1, "t", "r\x01", "x")).len() == 0
    assert ws_binary.encode_frame(mk_frame(ws_binary.FRAME_ACK, 1, "t", "r", "a\nb")).len() == 0
    assert ws_binary.encode_frame(mk_frame(ws_binary.FRAME_ACK, 1, "t", "r", str.concat("a", "\x7F"))).len() == 0
    assert ws_binary.encode_frame(mk_frame(ws_binary.FRAME_ACK, 1, "t", "r", str.concat("a", "\xC2\x80"))).len() == 0

    assert !str.is_valid_utf8(bad_utf8_str())
    assert ws_binary.encode_frame(mk_frame(ws_binary.FRAME_ACK, 1, bad_utf8_str(), "r", "x")).len() == 0
    assert ws_binary.encode_frame(mk_frame(ws_binary.FRAME_ACK, 1, "t", bad_utf8_str(), "x")).len() == 0
    assert ws_binary.encode_frame(mk_frame(ws_binary.FRAME_ACK, 1, "t", "r", bad_utf8_str())).len() == 0
}

test "decode_frame rejects magic, version, kind, crc and non-minimal varints" {
    let base = ws_binary.encode_frame(mk_frame(ws_binary.FRAME_ENVELOPE, 3, "t", "r", "hi"))
    assert base.len() > 0

    var bad_magic = Vec[u8].new()
    for i in 0..base.len() { bad_magic.push(base[i]) }
    bad_magic[0] = 0x54 as u8
    assert_failed(ws_binary.decode_frame(bad_magic), "fatal|ws_binary_bad_magic")

    var bad_ver_body = Vec[u8].new()
    for i in 0..(base.len() - 4) { bad_ver_body.push(base[i]) }
    bad_ver_body[4] = 2 as u8
    assert_failed(ws_binary.decode_frame(with_crc(bad_ver_body)), "fatal|ws_binary_bad_version")

    var bad_kind_body = Vec[u8].new()
    for i in 0..(base.len() - 4) { bad_kind_body.push(base[i]) }
    bad_kind_body[5] = 9 as u8
    assert_failed(ws_binary.decode_frame(with_crc(bad_kind_body)), "fatal|ws_binary_bad_kind")

    var bad_crc = Vec[u8].new()
    for i in 0..base.len() { bad_crc.push(base[i]) }
    bad_crc[base.len() - 1] = (bad_crc[base.len() - 1] as i64 ^ 1) as u8
    assert_failed(ws_binary.decode_frame(bad_crc), "fatal|ws_binary_bad_crc")

    let non_minimal: Vec[u8] = [0x55, 0x44, 0x4D, 0x47, 0x81, 0x00, 1, 0, 1, 116, 0, 0]
    assert_failed(ws_binary.decode_frame(with_crc(non_minimal)), "fatal|ws_binary_bad_varint")
}

test "decode_frame rejects invalid UTF-8, controls, bad lengths and truncation" {
    let bad_utf8_body: Vec[u8] = [0x55, 0x44, 0x4D, 0x47, 1, 1, 0, 1, 0xFF, 0, 0]
    assert_failed(ws_binary.decode_frame(with_crc(bad_utf8_body)), "fatal|ws_binary_bad_utf8")

    let ctrl_body: Vec[u8] = [0x55, 0x44, 0x4D, 0x47, 1, 1, 0, 2, 116, 10, 0, 0]
    assert_failed(ws_binary.decode_frame(with_crc(ctrl_body)), "fatal|ws_binary_bad_control")

    let empty_tenant_body: Vec[u8] = [0x55, 0x44, 0x4D, 0x47, 1, 1, 0, 0, 0, 0]
    assert_failed(ws_binary.decode_frame(with_crc(empty_tenant_body)), "fatal|ws_binary_bad_length")

    let extra_body: Vec[u8] = [0x55, 0x44, 0x4D, 0x47, 1, 1, 0, 1, 116, 0, 0, 0]
    assert_failed(ws_binary.decode_frame(with_crc(extra_body)), "fatal|ws_binary_bad_length")

    let overflow_len_body: Vec[u8] = [0x55, 0x44, 0x4D, 0x47, 1, 1, 0, 99, 116, 0, 0]
    assert_failed(ws_binary.decode_frame(with_crc(overflow_len_body)), "fatal|ws_binary_bad_length")

    assert_any_failed(ws_binary.decode_frame(Vec[u8].new()))
    let base = ws_binary.encode_frame(mk_frame(ws_binary.FRAME_ACK, 1, "t", "r", "hi"))
    var short = Vec[u8].new()
    for i in 0..(base.len() - 1) { short.push(base[i]) }
    assert_any_failed(ws_binary.decode_frame(short))
    var huge = Vec[u8].new()
    var hi: i64 = 0
    while hi <= ws_binary.MAX_FRAME_LEN { huge.push(0 as u8); hi += 1 }
    assert_any_failed(ws_binary.decode_frame(huge))
}

test "MAX_FRAME_LEN is an exact boundary on both encode and decode" {
    let exact = mk_frame(ws_binary.FRAME_ENVELOPE, 1, "t", "r", str.repeat("x", 7983))
    let raw = ws_binary.encode_frame(exact)
    assert raw.len() == ws_binary.MAX_FRAME_LEN
    let back = ws_binary.decode_frame(raw)
    assert back.findings.len() == 0 && str.len(back.payload) == 7983

    let over = mk_frame(ws_binary.FRAME_ENVELOPE, 1, "t", "r", str.repeat("x", 7984))
    assert ws_binary.encode_frame(over).len() == 0

    var too_big = Vec[u8].new()
    for i in 0..raw.len() { too_big.push(raw[i]) }
    too_big.push(0 as u8)
    assert_failed(ws_binary.decode_frame(too_big), "fatal|ws_binary_too_large")
}

fn sample_env(take kind: str, take scope: str) -> ws_protocol.WsEnvelope {
    ws_protocol.WsEnvelope {
        v: "1",
        tenant: "t-7",
        kind: kind,
        scope: scope,
        room: "im:room_1-a",
        payload: "scope|kind|{\"msg\":\"你好 🌿\"}",
        seq: 300,
    }
}

test "envelope_to_frame and frame_to_envelope round-trip via binary wire" {
    let kinds = [ws_protocol.FRAME_JSON, ws_protocol.FRAME_BINARY,
                 ws_protocol.FRAME_PING, ws_protocol.FRAME_PONG]
    let scopes = ["admin-api", "app-api", "cluster"]
    var ki: i64 = 0
    while ki < kinds.len() {
        let canon = ws_protocol.encode_envelope(sample_env(str.concat(kinds[ki], ""), str.concat(scopes[ki % scopes.len()], "")))
        let frame = ws_binary.envelope_to_frame(sample_env(str.concat(kinds[ki], ""), str.concat(scopes[ki % scopes.len()], "")))
        assert frame.findings.len() == 0
        assert frame.kind == ws_binary.FRAME_ENVELOPE && frame.seq == 300
        assert str.eq(frame.tenant, "t-7") && str.eq(frame.room, "im:room_1-a")

        let wire = ws_binary.encode_frame(frame)
        assert wire.len() > 0
        let decoded = ws_binary.decode_frame(wire)
        assert decoded.findings.len() == 0
        let env2 = ws_binary.frame_to_envelope(decoded)
        assert str.eq(env2.v, "1")
        assert str.eq(ws_protocol.encode_envelope(env2), canon)
        ki += 1
    }
}

test "envelope_to_frame and frame_to_envelope fail closed on invalid inputs" {
    let bad_v = ws_protocol.WsEnvelope {
        v: "2", tenant: "t-7", kind: ws_protocol.FRAME_JSON,
        scope: "app-api", room: "im", payload: "ok", seq: 1,
    }
    assert ws_binary.envelope_to_frame(bad_v).findings.len() == 1
    let bad_room = ws_protocol.WsEnvelope {
        v: "1", tenant: "t-7", kind: ws_protocol.FRAME_JSON,
        scope: "app-api", room: "bad/room", payload: "ok", seq: 1,
    }
    assert ws_binary.envelope_to_frame(bad_room).findings.len() == 1
    let big = ws_protocol.WsEnvelope {
        v: "1", tenant: "t-7", kind: ws_protocol.FRAME_JSON,
        scope: "app-api", room: "im", payload: str.repeat("x", 8000), seq: 1,
    }
    assert ws_binary.envelope_to_frame(big).findings.len() == 1

    let ack = ws_binary.decode_frame(ws_binary.encode_frame(mk_frame(ws_binary.FRAME_ACK, 1, "t", "r", "app-api|json|hi")))
    assert str.eq(ws_binary.frame_to_envelope(ack).v, "")
    let failed = ws_binary.decode_frame(Vec[u8].new())
    assert str.eq(ws_binary.frame_to_envelope(failed).v, "")
    let broken = mk_frame(ws_binary.FRAME_ENVELOPE, 1, "t", "r", "no-delimiter")
    assert str.eq(ws_binary.frame_to_envelope(broken).v, "")
    let bad_scope = mk_frame(ws_binary.FRAME_ENVELOPE, 1, "t", "r", "web|json|hi")
    assert str.eq(ws_binary.frame_to_envelope(bad_scope).v, "")
    let bad_kind = mk_frame(ws_binary.FRAME_ENVELOPE, 1, "t", "r", "app-api|text|hi")
    assert str.eq(ws_binary.frame_to_envelope(bad_kind).v, "")
}

test "every single-byte corruption of a valid frame fails closed with a finding" {
    let base = ws_binary.encode_frame(mk_frame(ws_binary.FRAME_ENVELOPE, 500, "t-7", "im:room_1", "hello"))
    assert base.len() > 0
    var i: i64 = 0
    while i < base.len() {
        var mutated = Vec[u8].new()
        var j: i64 = 0
        while j < base.len() { mutated.push(base[j]); j += 1 }
        mutated[i] = (mutated[i] as i64 ^ 0x01) as u8
        assert_any_failed(ws_binary.decode_frame(mutated))
        i += 1
    }
}

test "report_json summarizes frame without disclosing payload or findings body" {
    let secret = "SUPER_SECRET_PAYLOAD_DO_NOT_LEAK"
    let secret_copy = str.concat(secret, "")
    let secret_len = str.len(secret)
    var f = mk_frame(ws_binary.FRAME_ENVELOPE, 42, "t-7", "im:room_1-a", secret)
    f.findings.push("fatal|ws_binary_example")
    let rep = ws_binary.report_json(f)
    assert json_valid(rep)
    let doc = JsonDoc.parse(rep)
    assert doc.get_i64("kind") == ws_binary.FRAME_ENVELOPE
    assert doc.get_i64("seq") == 42
    assert str.eq(doc.get_str("tenant"), "t-7")
    assert str.eq(doc.get_str("room"), "im:room_1-a")
    assert doc.get_i64("findings_count") == 1
    assert doc.get_i64("payload_bytes") == secret_len
    assert !doc.has_key("payload")
    assert !str.contains(rep, secret_copy)
    assert !str.contains(rep, "fatal|")
}
