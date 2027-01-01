//! HTTP/2 gRPC unary server transport over `std.h2.H2ServerConn`.
//!
//! Dispatches length-prefixed gRPC frames to registered method handlers and
//! emits HTTP 200 responses carrying `grpc-status` / `x-gmodu-grpc` headers,
//! mirroring gRPC's trailer-based status semantics. All request validation is
//! fail-closed: bad HTTP method, content type, frame or path yields `valid =
//! false` with `grpc-status` = INVALID_ARGUMENT (3) or NOT_FOUND (5) and
//! increments `GrpcService.errors`. `serve_one_tcp` bounds each connection to
//! a fixed number of requests so a single client cannot monopolize a worker.

use std.str
use std.h2
use std.net
use api.grpc

pub const GRPC_OK: i64 = 0
pub const GRPC_INVALID_ARGUMENT: i64 = 3
pub const GRPC_NOT_FOUND: i64 = 5
pub const GRPC_INTERNAL: i64 = 13
pub const MAX_REQUESTS_PER_CONN: i64 = 16

/// Unary handler outcome: `status == 0` is gRPC OK, otherwise a gRPC status code.
pub struct GrpcReply {
    pub status: i64,
    pub body: Bytes,
}

/// One registered gRPC method (`path` like `"/gmodu.health/Check"`).
pub struct GrpcMethod {
    pub path: str,
    pub handler: fn(Bytes) -> GrpcReply,
}

/// Method table with observable served / error counters.
pub struct GrpcService {
    pub methods: Vec[GrpcMethod],
    pub served: i64,
    pub errors: i64,
}

impl GrpcService {
    pub fn new() -> GrpcService {
        GrpcService { methods: Vec[GrpcMethod].new(), served: 0, errors: 0 }
    }

    pub fn register(mut self, take path: str, cb: fn(Bytes) -> GrpcReply) {
        self.methods.push(GrpcMethod { path: path, handler: cb })
    }

    /// Returns the method index, or `-1` when `path` is not registered.
    pub fn find(self, path: str) -> i64 {
        var i: i64 = 0
        while i < self.methods.len() {
            if str.eq(self.methods[i].path, path) { return i }
            i += 1
        }
        -1
    }
}

/// Fully materialized gRPC response ready for `H2ServerConn.send_response`.
pub struct GrpcResponse {
    pub http_status: i64,
    pub content_type: str,
    pub headers: str,
    pub body: Bytes,
    pub grpc_status: i64,
    pub valid: bool,
}

fn make_resp(http_status: i64, grpc_status: i64, take body: Bytes, valid: bool) -> GrpcResponse {
    let hdrs = "grpc-status: " + str.from_i64(grpc_status) + "\r\nx-gmodu-grpc: 1\r\n"
    GrpcResponse {
        http_status: http_status,
        content_type: grpc.GRPC_CONTENT_TYPE,
        headers: hdrs,
        body: body,
        grpc_status: grpc_status,
        valid: valid,
    }
}

/// Checks a single `content-type` header line case-insensitively, accepting
/// `application/grpc` plus optional `+proto` / `;...` parameters.
fn has_grpc_content_type(headers_raw: str) -> bool {
    let lines = str.split(str.to_lower(headers_raw), "\n")
    var i: i64 = 0
    while i < lines.len() {
        let ln = str.trim(lines.get(i))
        let kv = str.split(ln, ":")
        if kv.len() >= 2 && str.eq(str.trim(kv.get(0)), "content-type") {
            let v = str.trim(kv.get(1))
            if str.eq(v, "application/grpc")
                || str.starts_with(v, "application/grpc+")
                || str.starts_with(v, "application/grpc;") {
                return true
            }
            return false
        }
        i += 1
    }
    false
}

/// Validates, frames and dispatches one incoming HTTP/2 gRPC request.
pub fn dispatch(mut service: GrpcService, req: h2.H2ServerReq) -> GrpcResponse {
    if !req.ok {
        service.errors += 1
        return make_resp(415, GRPC_INVALID_ARGUMENT, Bytes.new(), false)
    }
    if !str.eq(req.method, "POST") {
        service.errors += 1
        return make_resp(405, GRPC_INVALID_ARGUMENT, Bytes.new(), false)
    }
    if !has_grpc_content_type(req.headers_raw) {
        service.errors += 1
        return make_resp(415, GRPC_INVALID_ARGUMENT, Bytes.new(), false)
    }
    let frame = grpc.parse_frame(req.body)
    if !frame.valid {
        service.errors += 1
        return make_resp(200, GRPC_INVALID_ARGUMENT, Bytes.new(), false)
    }
    let idx = service.find(req.path)
    if idx < 0 {
        service.errors += 1
        return make_resp(200, GRPC_NOT_FOUND, Bytes.new(), false)
    }
    let method = service.methods[idx]
    let reply: GrpcReply = method.handler(frame.payload)
    if reply.status == GRPC_OK {
        service.served += 1
        return make_resp(200, GRPC_OK, grpc.frame_message(reply.body), true)
    }
    service.errors += 1
    make_resp(200, reply.status, Bytes.new(), true)
}

/// Serves up to `MAX_REQUESTS_PER_CONN` requests on one h2c TCP connection.
pub fn serve_one_tcp(mut service: GrpcService, take sock: net.TcpStream, rx_initial: Bytes) -> i64 with net.Tcp {
    var conn = h2.H2ServerConn.accept_tcp(sock, rx_initial)
    var served: i64 = 0
    var i: i64 = 0
    while i < MAX_REQUESTS_PER_CONN {
        let req = conn.read_request()
        if !req.ok { break }
        let resp = dispatch(mut service, req)
        let _ = conn.send_response(req.stream_id, resp.http_status, resp.content_type, resp.headers, resp.body)
        served += 1
        i += 1
    }
    conn.close()
    served
}
