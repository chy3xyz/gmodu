//! OTLP/gRPC client config, empty-export short circuit and fail-open network behavior.

use std.str
use api.tracing
use api.otlp_export
use api.otlp_client

fn sample_log() -> tracing.TraceLog {
    var log = tracing.TraceLog.new(8)
    let span = tracing.TraceLog.begin("0123456789abcdef0123456789abcdef", "0123456789abcdef", "gmodu.test", 1000)
    assert log.finish(span, 1050, tracing.STATUS_OK)
    log
}

test "config defaults and fields" {
    let cfg = otlp_client.config("127.0.0.1", 4317, true)
    assert str.eq(cfg.host, "127.0.0.1")
    assert cfg.port == 4317
    assert str.eq(cfg.path, otlp_export.OTLP_TRACES_PATH)
    assert str.eq(cfg.path, "/v1/traces")
    assert cfg.timeout_ms == 2000
    assert cfg.fail_open

    let strict = otlp_client.config("otlp.example.com", 443, false)
    assert strict.port == 443
    assert !strict.fail_open
}

test "empty trace log skips even network config validation" {
    let empty = tracing.TraceLog.new(4)
    let cfg = otlp_client.config("", 0, false)
    let res = otlp_client.export(empty, cfg)
    assert res.sent
    assert res.status == 0
    assert str.eq(res.code, "")
    assert str.contains(otlp_client.stats_json(res), "\"sent\":true")
}

test "refused local port is fail-open when configured" {
    let cfg = otlp_client.config("127.0.0.1", 1, true)
    let res = otlp_client.export(sample_log(), cfg)
    assert !res.sent
    assert str.eq(res.code, "server_unavailable")
    assert str.contains(otlp_client.stats_json(res), "\"code\":\"server_unavailable\"")
}

test "refused local port reports strict failure without panicking" {
    let cfg = otlp_client.config("127.0.0.1", 1, false)
    let res = otlp_client.export(sample_log(), cfg)
    assert !res.sent
    assert str.eq(res.code, "export_failed")
}

test "invalid host, port and path are rejected" {
    let no_host = otlp_client.config("", 4317, true)
    let r1 = otlp_client.export(sample_log(), no_host)
    assert !r1.sent
    assert str.eq(r1.code, "invalid_config")

    let bad_port = otlp_client.config("127.0.0.1", 0, true)
    let r2 = otlp_client.export(sample_log(), bad_port)
    assert !r2.sent
    assert str.eq(r2.code, "invalid_config")

    let huge_port = otlp_client.config("127.0.0.1", 70000, false)
    let r3 = otlp_client.export(sample_log(), huge_port)
    assert !r3.sent
    assert str.eq(r3.code, "invalid_config")

    var bad_path = otlp_client.config("127.0.0.1", 4317, true)
    bad_path.path = "v1/traces"
    let r4 = otlp_client.export(sample_log(), bad_path)
    assert !r4.sent
    assert str.eq(r4.code, "invalid_config")
}
