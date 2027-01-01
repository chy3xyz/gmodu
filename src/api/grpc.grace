//! gRPC length-prefixed message framing and protobuf wire encoding.
//!
//! Provides the 5-byte gRPC frame header (compression flag + 4-byte big-endian
//! length), unsigned 64-bit varints, length-delimited protobuf string fields,
//! and a trailer frame carrying `grpc-status` / `grpc-message`.

use std.str
use std.bits

pub const GRPC_CONTENT_TYPE: str = "application/grpc"

/// Result of parsing one length-prefixed gRPC frame from a byte stream.
pub struct GrpcFrame {
    pub valid: bool,
    pub payload: Bytes,
    pub consumed: i64,
}

/// Prefixes `payload` with the uncompressed gRPC 5-byte message header.
pub fn frame_message(payload: Bytes) -> Bytes {
    var out = Bytes.with_capacity(5 + payload.len())
    out.push(0)
    out.push_u32_be(payload.len())
    out.push_bytes(payload)
    out
}

/// Parses a single uncompressed gRPC frame; rejects bad flags and truncated payloads.
pub fn parse_frame(data: Bytes) -> GrpcFrame {
    if data.len() < 5 {
        return GrpcFrame { valid: false, payload: Bytes.new(), consumed: 0 }
    }
    if data[0] != 0 {
        return GrpcFrame { valid: false, payload: Bytes.new(), consumed: 0 }
    }
    let n = data.read_u32_be(1)
    if n > data.len() - 5 {
        return GrpcFrame { valid: false, payload: Bytes.new(), consumed: 0 }
    }
    GrpcFrame { valid: true, payload: data.slice_copy(5, n), consumed: 5 + n }
}

/// Appends an unsigned 64-bit protobuf varint to `out`.
pub fn encode_varint(mut out: Bytes, v: i64) {
    var u = v
    var i: i64 = 0
    while i < 10 {
        let b = u & 0x7F
        u = bits.lshr(u, 7)
        if u != 0 {
            out.push(b | 0x80)
        } else {
            out.push(b)
            return
        }
        i += 1
    }
}

/// Decodes an unsigned 64-bit varint from `data` at `off`; returns `(value, next_off)`.
/// Returns `(0, off)` when truncated or overflowing 64 bits.
pub fn decode_varint(data: Bytes, off: i64) -> (i64, i64) {
    if off < 0 || off >= data.len() { return (0, off) }
    var value: i64 = 0
    var shift: i64 = 0
    var i = off
    var count: i64 = 0
    while count < 10 {
        if i >= data.len() { return (0, off) }
        let b = data[i] & 0xFF
        if count == 9 && b > 1 { return (0, off) }
        value |= (b & 0x7F) << shift
        i += 1
        if (b & 0x80) == 0 { return (value, i) }
        shift += 7
        count += 1
    }
    (0, off)
}

/// Encodes protobuf wire type 2 (length-delimited UTF-8 string) for `field_no`.
pub fn encode_field_str(field_no: i64, s: str) -> Bytes {
    var out = Bytes.new()
    encode_varint(mut out, (field_no << 3) | 2)
    encode_varint(mut out, str.len(s))
    out.push_str(s)
    out
}

/// Encodes a gRPC trailer frame (0x80 flag) with `grpc-status` (field 1 varint)
/// and `grpc-message` (field 2 string) in its payload.
pub fn grpc_status_trailer(status: i64, message: str) -> Bytes {
    var body = Bytes.new()
    encode_varint(mut body, (1 << 3) | 0)
    encode_varint(mut body, status)
    body.push_bytes(encode_field_str(2, message))
    var out = Bytes.with_capacity(5 + body.len())
    out.push(0x80)
    out.push_u32_be(body.len())
    out.push_bytes(body)
    out
}
