//! Offline tests for the unified error code registry.
//! Covers uniqueness, catalog validation, fail-closed defaults, HTTP status
//! mapping, redaction policy, hint/layer invariants and JSON validity.

use std.str
use std.json.{JsonDoc, validate as json_valid}
use core.error_codes as ec

fn status_is(code: str, expected: i64) {
    assert ec.valid_code(code)
    assert ec.http_status(code) == expected
    assert ec.lookup(code).http_status == expected
}

fn assert_documented_codes() {
    let required = [
        "unauthenticated", "invalid_token", "token_invalid", "token_expired",
        "token_audience_mismatch", "tenant_mismatch", "tenant_missing", "invalid_tenant",
        "payload_too_large", "rate_limited", "route_not_found", "route_invalid",
        "route_conflict", "scope_no_route", "scope_forbidden", "sql_error",
        "sql_check_failed", "sql_scope_param_zero", "sql_scope_param_gap", "sql_scope_empty",
        "row_limit_exceeded", "pg_invalid_dsn", "pg_pool_closed", "pg_tx_failed",
        "pg_life_invalid_tenant", "pg_life_invalid_plan", "pg_life_invalid_table",
        "pg_life_invalid_value", "pg_life_invalid_limit", "pg_life_invalid_id",
        "pg_life_exec_error", "ws_bad_version", "ws_bad_request", "ws_unauthorized",
        "ws_missing_key", "ws_hub_full", "ws_duplicate_session", "worker_mailbox_full",
        "race_thread_static_mut", "race_thread_captured_mut", "race_unsafe_shared",
        "ai_denied", "ai_shadow_would_execute", "adapter_invalid_plan",
        "adapter_invalid_target", "adapter_io_error", "adapter_http_status",
        "adapter_response_truncated", "llm_http_error", "llm_guard_deny",
        "app_tenant_mismatch", "app_bad_request", "outbox_failed", "duplicate_event",
        "crisis_block",
    ]
    var i: i64 = 0
    while i < required.len() {
        assert ec.valid_code(required[i])
        i += 1
    }
}

test "catalog has >= 55 unique codes and zero validation findings" {
    let items = ec.all_errors()
    assert items.len() >= 55
    assert ec.validate_catalog().len() == 0
    assert_documented_codes()

    var i: i64 = 0
    while i < items.len() {
        let a = items[i]
        assert str.len(str.trim(a.code)) > 0
        assert str.len(str.trim(a.hint)) > 0
        assert str.len(str.trim(a.layer)) > 0
        assert ec.valid_code(a.code)
        var j: i64 = 0
        while j < i {
            assert !str.eq(items[j].code, a.code)
            j += 1
        }
        i += 1
    }
}

test "unknown code defaults to 500 and redact=true (fail closed)" {
    assert !ec.valid_code("")
    assert !ec.valid_code("unknown_code_xyz")
    assert ec.http_status("") == 500
    assert ec.http_status("unknown_code_xyz") == 500
    assert ec.is_redacted("")
    assert ec.is_redacted("unknown_code_xyz")
    assert str.eq(ec.lookup("unknown_code_xyz").code, "")
    assert str.eq(ec.lookup("").code, "")

    let unknown = ec.ErrorSpec {
        code: "sk-secret-leak",
        http_status: 200,
        redact: false,
        layer: "api",
        hint: "leak",
    }
    let j = ec.report_json(unknown)
    assert json_valid(j)
    assert !str.contains(j, "sk-secret-leak")
    assert !str.contains(j, "leak")
    let doc = JsonDoc.parse(j)
    assert str.eq(doc.get_str("code"), "")
    assert doc.get_i64("http_status") == 500
    assert doc.get_bool("redact")
}

test "authentication and tenant status mapping" {
    status_is("unauthenticated", 401)
    status_is("invalid_token", 401)
    status_is("token_invalid", 401)
    status_is("token_expired", 401)
    status_is("token_audience_mismatch", 401)
    status_is("ws_unauthorized", 401)
    status_is("ws_missing_key", 401)
    status_is("tenant_mismatch", 403)
    status_is("app_tenant_mismatch", 403)
    status_is("tenant_missing", 400)
    status_is("invalid_tenant", 400)
    status_is("pg_life_invalid_tenant", 400)
}

test "routing, scope and request-bound status mapping" {
    status_is("payload_too_large", 413)
    status_is("rate_limited", 429)
    status_is("route_not_found", 404)
    status_is("not_found", 404)
    status_is("route_invalid", 400)
    status_is("route_conflict", 409)
    status_is("scope_no_route", 403)
    status_is("scope_forbidden", 403)
    status_is("forbidden", 403)
    status_is("app_bad_request", 400)
    status_is("invalid_parameter", 400)
    status_is("row_limit_exceeded", 400)
}

test "data, runtime and ai status mapping" {
    status_is("sql_error", 500)
    status_is("sql_check_failed", 500)
    status_is("sql_scope_param_zero", 400)
    status_is("sql_scope_param_gap", 400)
    status_is("sql_scope_empty", 400)
    status_is("pg_invalid_dsn", 400)
    status_is("pg_pool_closed", 503)
    status_is("pg_tx_failed", 500)
    status_is("pg_life_invalid_plan", 400)
    status_is("pg_life_invalid_table", 400)
    status_is("pg_life_invalid_value", 400)
    status_is("pg_life_invalid_limit", 400)
    status_is("pg_life_invalid_id", 400)
    status_is("pg_life_exec_error", 500)
    status_is("ws_bad_version", 400)
    status_is("ws_bad_request", 400)
    status_is("ws_hub_full", 503)
    status_is("ws_duplicate_session", 409)
    status_is("worker_mailbox_full", 503)
    status_is("race_thread_static_mut", 500)
    status_is("race_thread_captured_mut", 500)
    status_is("race_unsafe_shared", 500)
    status_is("ai_denied", 403)
    status_is("ai_shadow_would_execute", 403)
    status_is("adapter_invalid_plan", 400)
    status_is("adapter_invalid_target", 400)
    status_is("adapter_io_error", 500)
    status_is("adapter_http_status", 502)
    status_is("adapter_response_truncated", 502)
    status_is("llm_http_error", 500)
    status_is("llm_guard_deny", 403)
    status_is("outbox_failed", 500)
    status_is("duplicate_event", 409)
    status_is("crisis_block", 409)
}

test "sensitive codes are always redacted" {
    assert ec.is_redacted("token_invalid")
    assert ec.is_redacted("token_expired")
    assert ec.is_redacted("token_audience_mismatch")
    assert ec.is_redacted("invalid_token")
    assert ec.is_redacted("ws_missing_key")
    assert ec.is_redacted("kms_weak_secret")
    assert ec.is_redacted("kms_unknown_kid")
    assert ec.is_redacted("secret_missing")
    assert ec.is_redacted("secret_default_dev")
    assert ec.is_redacted("secret_too_short")
    assert ec.is_redacted("secret_low_entropy")
    assert ec.is_redacted("sql_error")
    assert ec.is_redacted("sql_check_failed")
    assert ec.is_redacted("sql_scope_param_zero")
    assert ec.is_redacted("sql_scope_param_gap")
    assert ec.is_redacted("sql_scope_empty")
    assert ec.is_redacted("pg_invalid_dsn")
    assert ec.is_redacted("pg_life_exec_error")
    assert ec.is_redacted("fatal|ws_binary_bad_envelope")

    let items = ec.all_errors()
    var i: i64 = 0
    while i < items.len() {
        let s = items[i]
        let lower = str.to_lower(s.code)
        if str.contains(lower, "token") || str.contains(lower, "secret")
            || str.contains(lower, "sql") || str.contains(lower, "key")
            || str.contains(lower, "signature") || str.contains(lower, "password") {
            assert s.redact
            assert ec.is_redacted(s.code)
        }
        i += 1
    }
}

test "catalog_json is valid JSON with complete, redacted entries" {
    let text = ec.catalog_json()
    assert json_valid(text)
    assert !str.contains(text, "sk-")
    assert !str.contains(text, "Bearer ")
    assert !str.contains(text, "Authorization")
    let doc = JsonDoc.parse(text)
    assert doc.get_i64("count") == ec.all_errors().len()
    assert doc.path_len("errors") == ec.all_errors().len()

    let items = ec.all_errors()
    var i: i64 = 0
    while i < items.len() {
        let s = items[i]
        let base = "errors." + str.from_i64(i)
        assert str.eq(doc.get_path(base + ".code"), s.code)
        assert doc.get_path_i64(base + ".http_status") == s.http_status
        assert doc.get_path_bool(base + ".redact") == s.redact
        assert str.eq(doc.get_path(base + ".layer"), s.layer)
        assert str.len(doc.get_path(base + ".hint")) > 0
        i += 1
    }
}

test "report_json emits valid redacted JSON for registered specs" {
    let s = ec.lookup("sql_error")
    assert str.eq(s.code, "sql_error")
    assert s.redact
    let j = ec.report_json(s)
    assert json_valid(j)
    assert !str.contains(j, "sk-")
    assert !str.contains(j, "Bearer ")
    let doc = JsonDoc.parse(j)
    assert str.eq(doc.get_str("code"), "sql_error")
    assert doc.get_i64("http_status") == 500
    assert doc.get_bool("redact")
    assert str.eq(doc.get_str("layer"), "data")
    assert str.len(doc.get_str("hint")) > 0
}
