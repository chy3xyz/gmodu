//! Real HTTP/2 + gRPC network export of `api.tracing.TraceLog` over `std.h2`.
//!
//! Uses TLS 1.3 ALPN `"h2"` on port 443 (`H2Client.connect`) and cleartext
//! HTTP/2 prior knowledge (`H2Client.connect_h2c`) on all other ports.
//! Never panics on network failure: `fail_open` selects the failure code while
//! always returning a non-panicking `OtlpResult` and closing the client fd.

use std.str
use std.h2
use std.json.{JsonBuilder}
use api.tracing
use api.otlp_export

pub const DEFAULT_TIMEOUT_MS: i64 = 2000
pub const TLS_PORT: i64 = 443

pub struct OtlpConfig {
    pub host: str,
    pub port: i64,
    pub path: str,
    pub timeout_ms: i64,
    pub fail_open: bool,
}

pub struct OtlpResult {
    pub sent: bool,
    pub status: i64,
    pub code: str,
}

/// Builds a default OTLP/gRPC trace config for `host:port`.
pub fn config(take host: str, port: i64, fail_open: bool) -> OtlpConfig {
    OtlpConfig {
        host: host,
        port: port,
        path: otlp_export.OTLP_TRACES_PATH,
        timeout_ms: DEFAULT_TIMEOUT_MS,
        fail_open: fail_open,
    }
}

fn ok_result(status: i64) -> OtlpResult {
    OtlpResult { sent: true, status: status, code: "" }
}

fn err_result(status: i64, take code: str) -> OtlpResult {
    OtlpResult { sent: false, status: status, code: code }
}

fn fail_code(fail_open: bool) -> str {
    if fail_open { "server_unavailable" } else { "export_failed" }
}

fn safe_token(s: str) -> bool {
    let n = str.len(s)
    if n <= 0 || n > 255 { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        if c <= 32 || c == 127 { return false }
        i += 1
    }
    true
}

fn valid_config(cfg: OtlpConfig) -> bool {
    if !safe_token(cfg.host) { return false }
    if cfg.port < 1 || cfg.port > 65535 { return false }
    let p = cfg.path
    if str.len(p) < 1 || str.len(p) > 512 { return false }
    if str.byte_at(p, 0) != 47 { return false }
    var i: i64 = 0
    while i < str.len(p) {
        let c = str.byte_at(p, i)
        if c <= 32 || c == 127 { return false }
        i += 1
    }
    true
}

/// Exports `log` as one framed OTLP/gRPC request. Empty logs need no network I/O.
pub fn export(log: tracing.TraceLog, cfg: OtlpConfig) -> OtlpResult with net.Tcp {
    if log.spans.len() == 0 { return ok_result(0) }
    if !valid_config(cfg) { return err_result(0, "invalid_config") }

    let authority = cfg.host + ":" + str.from_i64(cfg.port)
    let headers_raw = "content-type: application/grpc\r\nte: trailers\r\n"
    let body = otlp_export.export_frame(log)

    var client = if cfg.port == TLS_PORT {
        h2.H2Client.connect(cfg.host, cfg.port)
    } else {
        h2.H2Client.connect_h2c(cfg.host, cfg.port)
    }
    if !client.is_valid() {
        client.close()
        return err_result(0, fail_code(cfg.fail_open))
    }

    let resp = client.request("POST", cfg.path, authority, headers_raw, body)
    client.close()

    let status = resp.status
    let gstatus = resp.header("grpc-status")
    if !resp.ok || status == 0 {
        return err_result(status, fail_code(cfg.fail_open))
    }
    if str.len(gstatus) > 0 && !str.eq(gstatus, "0") {
        return OtlpResult { sent: true, status: status, code: "grpc_status_error" }
    }
    if status < 200 || status >= 300 {
        return err_result(status, "export_failed")
    }
    ok_result(status)
}

/// Renders an `OtlpResult` as a compact JSON object for diagnostics.
pub fn stats_json(res: OtlpResult) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("sent", res.sent)
    jb.kv_i64("status", res.status)
    jb.kv_str("code", res.code)
    jb.end_obj()
    jb.finish()
}
