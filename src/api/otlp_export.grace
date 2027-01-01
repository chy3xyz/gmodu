//! Binary OTLP/HTTP+gRPC export of `api.tracing.TraceLog`.
//!
//! Encodes a subset of `ExportTraceServiceRequest`:
//! `resourceSpans(1) -> scopeSpans(2) -> spans(2) -> traceId(1)/spanId(2)/
//! name(3)/startTimeUnixNano(4)/endTimeUnixNano(5)`.
//! Timestamps are milliseconds multiplied by 1_000_000. `traceId` and `spanId`
//! are ASCII-compatible subsets of protobuf `bytes`, so wire type 2 string
//! encoding produces the identical on-the-wire representation for those IDs.

use std.str
use api.tracing
use api.grpc

pub const OTLP_TRACES_PATH: str = "/v1/traces"

fn push_field_bytes(mut out: Bytes, field_no: i64, body: Bytes) {
    grpc.encode_varint(mut out, (field_no << 3) | 2)
    grpc.encode_varint(mut out, body.len())
    out.push_bytes(body)
}

/// Encodes a `TraceLog` as the protobuf subset of an OTLP traces request.
pub fn export_trace_request(log: tracing.TraceLog) -> Bytes {
    var scope = Bytes.new()
    var i: i64 = 0
    while i < log.spans.len() {
        let s = log.spans[i]
        var span = Bytes.new()
        span.push_bytes(grpc.encode_field_str(1, s.trace_id))
        span.push_bytes(grpc.encode_field_str(2, s.span_id))
        span.push_bytes(grpc.encode_field_str(3, s.name))
        grpc.encode_varint(mut span, (4 << 3) | 0)
        grpc.encode_varint(mut span, s.start_ms * 1000000)
        grpc.encode_varint(mut span, (5 << 3) | 0)
        grpc.encode_varint(mut span, s.end_ms * 1000000)
        push_field_bytes(mut scope, 2, span)
        i += 1
    }
    var resource = Bytes.new()
    push_field_bytes(mut resource, 2, scope)
    var req = Bytes.new()
    push_field_bytes(mut req, 1, resource)
    req
}

/// Frames `export_trace_request(log)` with the gRPC 5-byte message header.
pub fn export_frame(log: tracing.TraceLog) -> Bytes {
    grpc.frame_message(export_trace_request(log))
}
