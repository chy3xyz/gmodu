// Signed AI policy bundles, gRPC framing, varints, protobuf fields and OTLP export.

use std.str
use std.bytes
use std.json.{validate}
use ai.policy_bundle
use api.grpc
use api.otlp_export
use api.tracing

fn test_seed() -> Bytes {
    var seed = Bytes.new()
    var i: i64 = 1
    while i <= 32 {
        seed.push(i)
        i += 1
    }
    seed
}

fn sample_policy() -> policy_bundle.Policy {
    policy_bundle.Policy {
        mode: "enforce",
        allow_tools: "fs.read|db.query",
        max_risk: "write",
        expires_at: 1893456000,
    }
}

test "canonical policy JSON is stable and Ed25519 signature verifies" {
    let p = sample_policy()
    let canon = policy_bundle.canonical_json(p)
    assert canon == "{\"mode\":\"enforce\",\"allow_tools\":\"fs.read|db.query\",\"max_risk\":\"write\",\"expires_at\":1893456000}"
    assert validate(canon)

    let sp = policy_bundle.sign_policy(p, test_seed())
    assert policy_bundle.verify_policy(sp)
    assert str.len(sp.pubkey_b64) == 43
    assert str.len(sp.signature_b64) == 86
    assert str.eq(sp.canonical, canon)
    assert str.eq(sp.policy.allow_tools, "fs.read|db.query")
    assert sp.policy.expires_at == 1893456000

    var other_seed = Bytes.new()
    var i: i64 = 0
    while i < 32 {
        other_seed.push(100 + i)
        i += 1
    }
    let wrong = policy_bundle.sign_policy(sample_policy(), other_seed)
    assert policy_bundle.verify_policy(wrong)
    assert !str.eq(wrong.signature_b64, sp.signature_b64)
    assert !str.eq(wrong.pubkey_b64, sp.pubkey_b64)
    let mixed = policy_bundle.SignedPolicy {
        policy: wrong.policy,
        signature_b64: wrong.signature_b64,
        pubkey_b64: sp.pubkey_b64,
        canonical: wrong.canonical,
    }
    assert !policy_bundle.verify_policy(mixed)
}

test "tampering canonical, mode, allow_tools, expiry or signature fails verification" {
    let sp = policy_bundle.sign_policy(sample_policy(), test_seed())
    assert policy_bundle.verify_policy(sp)

    let bad_canon = policy_bundle.SignedPolicy {
        policy: sp.policy,
        signature_b64: sp.signature_b64,
        pubkey_b64: sp.pubkey_b64,
        canonical: sp.canonical + " ",
    }
    assert !policy_bundle.verify_policy(bad_canon)

    let bad_mode = policy_bundle.SignedPolicy {
        policy: policy_bundle.Policy {
            mode: "shadow",
            allow_tools: sp.policy.allow_tools,
            max_risk: sp.policy.max_risk,
            expires_at: sp.policy.expires_at,
        },
        signature_b64: sp.signature_b64,
        pubkey_b64: sp.pubkey_b64,
        canonical: sp.canonical,
    }
    assert !policy_bundle.verify_policy(bad_mode)

    let bad_tools = policy_bundle.SignedPolicy {
        policy: policy_bundle.Policy {
            mode: sp.policy.mode,
            allow_tools: "fs.read|db.query|shell.exec",
            max_risk: sp.policy.max_risk,
            expires_at: sp.policy.expires_at,
        },
        signature_b64: sp.signature_b64,
        pubkey_b64: sp.pubkey_b64,
        canonical: sp.canonical,
    }
    assert !policy_bundle.verify_policy(bad_tools)

    let bad_sig = policy_bundle.SignedPolicy {
        policy: sp.policy,
        signature_b64: "AAAA",
        pubkey_b64: sp.pubkey_b64,
        canonical: sp.canonical,
    }
    assert !policy_bundle.verify_policy(bad_sig)

    let bad_pub = policy_bundle.SignedPolicy {
        policy: sp.policy,
        signature_b64: sp.signature_b64,
        pubkey_b64: "AAAA",
        canonical: sp.canonical,
    }
    assert !policy_bundle.verify_policy(bad_pub)

    let bad_exp = policy_bundle.SignedPolicy {
        policy: policy_bundle.Policy {
            mode: sp.policy.mode,
            allow_tools: sp.policy.allow_tools,
            max_risk: sp.policy.max_risk,
            expires_at: sp.policy.expires_at + 1,
        },
        signature_b64: sp.signature_b64,
        pubkey_b64: sp.pubkey_b64,
        canonical: sp.canonical,
    }
    assert !policy_bundle.verify_policy(bad_exp)
}

test "bundle JSON round-trips and rejects malformed or altered bundles" {
    let sp = policy_bundle.sign_policy(sample_policy(), test_seed())
    let json = policy_bundle.to_bundle_json(sp)
    assert validate(json)
    assert str.contains(json, "\"signature_b64\":\"")

    let decoded = policy_bundle.from_bundle_json(json)
    assert policy_bundle.verify_policy(decoded)
    assert str.eq(decoded.canonical, sp.canonical)
    assert str.eq(decoded.policy.mode, sp.policy.mode)
    assert str.eq(decoded.policy.allow_tools, sp.policy.allow_tools)
    assert str.eq(decoded.policy.max_risk, sp.policy.max_risk)
    assert decoded.policy.expires_at == sp.policy.expires_at
    assert str.eq(decoded.pubkey_b64, sp.pubkey_b64)
    assert str.eq(decoded.signature_b64, sp.signature_b64)
    assert str.eq(policy_bundle.to_bundle_json(decoded), json)

    let broken = policy_bundle.from_bundle_json("{not json")
    assert !policy_bundle.verify_policy(broken)
    assert str.eq(broken.policy.mode, "")

    let missing = policy_bundle.from_bundle_json("{\"mode\":\"enforce\"}")
    assert !policy_bundle.verify_policy(missing)

    let altered = json.replace("\"mode\":\"enforce\"", "\"mode\":\"shadow\"")
    assert !policy_bundle.verify_policy(policy_bundle.from_bundle_json(altered))
}

test "gRPC frame encode and parse round-trip with truncation and flag rejection" {
    var payload = Bytes.new()
    payload.push_str("hello grpc")
    let frame = grpc.frame_message(payload)
    assert frame.len() == 5 + payload.len()
    assert frame[0] == 0
    assert frame.read_u32_be(1) == payload.len()

    let parsed = grpc.parse_frame(frame)
    assert parsed.valid
    assert parsed.consumed == frame.len()
    assert bytes.eq(parsed.payload, payload)

    let short_header = frame.slice_copy(0, 4)
    assert !grpc.parse_frame(short_header).valid
    let short_body = frame.slice_copy(0, frame.len() - 1)
    assert !grpc.parse_frame(short_body).valid

    var compressed = frame.slice_copy(0, frame.len())
    compressed.write_u16_be(0, 0x0100)
    assert !grpc.parse_frame(compressed).valid
    assert grpc.GRPC_CONTENT_TYPE == "application/grpc"
}

test "unsigned 64-bit varint round-trips across boundary values" {
    let cases = [0, 1, 127, 128, 300, 16383, 2097151, 9223372036854775807, -1]
    var i: i64 = 0
    while i < cases.len() {
        var b = Bytes.new()
        grpc.encode_varint(mut b, cases[i])
        let decoded = grpc.decode_varint(b, 0)
        assert decoded.0 == cases[i]
        assert decoded.1 == b.len()
        i += 1
    }
    var three = Bytes.new()
    grpc.encode_varint(mut three, 300)
    assert three.len() == 2
    assert three[0] == 0xAC
    assert three[1] == 0x02
    assert grpc.decode_varint(three, 0).1 == 2

    var truncated = Bytes.new()
    truncated.push(0x80)
    let bad = grpc.decode_varint(truncated, 0)
    assert bad.0 == 0
    assert bad.1 == 0
}

test "protobuf string field and gRPC status trailer encode wire format" {
    let f = grpc.encode_field_str(3, "abc")
    assert f.len() == 5
    assert f[0] == 0x1A
    assert f[1] == 3
    assert f.slice_copy(2, 3).to_str() == "abc"

    let trailer = grpc.grpc_status_trailer(7, "permission denied")
    assert trailer[0] == 0x80
    assert trailer.read_u32_be(1) == trailer.len() - 5
    let body = trailer.slice_copy(5, trailer.len() - 5)
    assert body[0] == 0x08
    assert body[1] == 7
    assert body[2] == 0x12
    let msg_len = grpc.decode_varint(body, 3)
    assert msg_len.0 == str.len("permission denied")
    assert body.slice_copy(msg_len.1, msg_len.0).to_str() == "permission denied"
}

test "OTLP export frame is non-empty, framed and contains span fields" {
    var log = tracing.TraceLog.new(4)
    let s1 = tracing.TraceLog.begin("trace01", "span01", "http.get", 1000)
    assert log.finish(s1, 1010, "ok")
    let s2 = tracing.TraceLog.begin("trace01", "span02", "db.query", 1002)
    assert log.finish(s2, 1008, "ok")

    let req = otlp_export.export_trace_request(log)
    assert req.len() > 0
    assert req[0] == ((1 << 3) | 2)

    let frame = otlp_export.export_frame(log)
    assert frame.len() > 5
    assert frame[0] == 0
    assert frame.read_u32_be(1) == frame.len() - 5
    let parsed = grpc.parse_frame(frame)
    assert parsed.valid
    assert bytes.eq(parsed.payload, req)
    assert str.contains(parsed.payload.to_str(), "trace01")
    assert str.contains(parsed.payload.to_str(), "span02")
    assert str.contains(parsed.payload.to_str(), "db.query")
    assert otlp_export.OTLP_TRACES_PATH == "/v1/traces"
}
