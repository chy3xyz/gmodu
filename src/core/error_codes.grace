//! Single registry for gmodu `ERR_*` error codes.
//!
//! Every entry binds a stable code to its HTTP status, redaction policy,
//! owning layer and a one-sentence AI fix hint. Pure values only: no static
//! mut, no I/O, no network, bounded loops. Reports emit only curated fields
//! and never include tokens, secrets, SQL text, request bodies or headers.

use std.str
use std.json.{JsonBuilder}

pub struct ErrorSpec {
    pub code: str,
    pub http_status: i64,
    pub redact: bool,
    pub layer: str,
    pub hint: str,
}

fn spec(take code: str, http_status: i64, redact: bool, take layer: str, take hint: str) -> ErrorSpec {
    ErrorSpec { code: code, http_status: http_status, redact: redact, layer: layer, hint: hint }
}

/// Fail-closed zero value: empty code, 500 status, redaction enabled.
fn miss() -> ErrorSpec {
    ErrorSpec { code: "", http_status: 500, redact: true, layer: "", hint: "" }
}

/// Complete deduplicated error catalog (repository `ERR_*` values plus
/// `pg_life_invalid_table` and startup secret-gate codes).
pub fn all_errors() -> Vec[ErrorSpec] {
    var out = Vec[ErrorSpec].new()
    out.push(spec("adapter_http_status", 502, true, "ai",
        "Map the upstream HTTP failure to a fail-closed error without echoing response bodies."))
    out.push(spec("adapter_invalid_plan", 400, false, "ai",
        "Validate the execution plan against the adapter allowlist before dispatch."))
    out.push(spec("adapter_invalid_target", 400, false, "ai",
        "Check the target against the registered adapter allowlist and retry with a valid target."))
    out.push(spec("adapter_io_error", 500, true, "ai",
        "Close the failed adapter handle and retry with bounded timeout; never log raw payloads."))
    out.push(spec("adapter_response_truncated", 502, true, "ai",
        "Reject truncated upstream responses and enforce a bounded response buffer."))
    out.push(spec("ai_denied", 403, false, "ai",
        "Check the AI policy allowlist and tenant scope before requesting execution."))
    out.push(spec("ai_shadow_would_execute", 403, false, "ai",
        "Keep shadow mode read-only; never promote a shadow plan to execution."))
    out.push(spec("app_bad_request", 400, false, "api",
        "Validate the request envelope and parameter bounds before entering the handler."))
    out.push(spec("app_tenant_mismatch", 403, false, "api",
        "Verify that the authenticated tenant matches the resource tenant before proceeding."))
    out.push(spec("audit_log_full", 503, true, "runtime",
        "Backpressure non-critical audit writes with a bounded queue; never overwrite entries."))
    out.push(spec("crisis_block", 409, false, "core",
        "Stop fulfillment on the crisis guardrail and require explicit human resolution."))
    out.push(spec("cron_queue_full", 503, false, "runtime",
        "Apply bounded backpressure to scheduled tasks and retry after capacity frees."))
    out.push(spec("duplicate_event", 409, false, "runtime",
        "Use the idempotency event key to deduplicate before enqueuing again."))
    out.push(spec("fatal|ws_binary_bad_control", 400, true, "runtime",
        "Close the binary frame connection on an invalid control code."))
    out.push(spec("fatal|ws_binary_bad_crc", 400, true, "runtime",
        "Close the connection and require a valid CRC for the binary frame."))
    out.push(spec("fatal|ws_binary_bad_envelope", 400, true, "runtime",
        "Close the connection on a malformed binary envelope."))
    out.push(spec("fatal|ws_binary_bad_envelope_payload", 400, true, "runtime",
        "Close the connection on a malformed binary envelope payload."))
    out.push(spec("fatal|ws_binary_bad_kind", 400, true, "runtime",
        "Close the connection on an unsupported binary payload kind."))
    out.push(spec("fatal|ws_binary_bad_length", 400, true, "runtime",
        "Close the connection when the declared binary length mismatches the frame."))
    out.push(spec("fatal|ws_binary_bad_magic", 400, true, "runtime",
        "Close the connection on an invalid binary magic prefix."))
    out.push(spec("fatal|ws_binary_bad_utf8", 400, true, "runtime",
        "Close the connection on invalid UTF-8 in the binary payload."))
    out.push(spec("fatal|ws_binary_bad_varint", 400, true, "runtime",
        "Close the connection on a malformed or overflowing varint."))
    out.push(spec("fatal|ws_binary_bad_version", 400, true, "runtime",
        "Close the connection on an unsupported binary protocol version."))
    out.push(spec("fatal|ws_binary_too_large", 413, true, "runtime",
        "Enforce the maximum binary frame size and reject oversized input early."))
    out.push(spec("fatal|ws_binary_truncated", 400, true, "runtime",
        "Close the connection on a truncated binary frame; do not parse partial bytes."))
    out.push(spec("fatal|ws_frame_bad_envelope", 400, true, "runtime",
        "Close the connection on a malformed WebSocket frame envelope."))
    out.push(spec("fatal|ws_frame_bad_frame", 400, true, "runtime",
        "Close the connection on a malformed WebSocket frame header."))
    out.push(spec("fatal|ws_frame_bad_kind", 400, true, "runtime",
        "Close the connection on an unknown WebSocket frame kind."))
    out.push(spec("fatal|ws_frame_input_findings", 400, true, "runtime",
        "Close the connection when input validation reports findings."))
    out.push(spec("fatal|ws_frame_reply_too_long", 413, true, "runtime",
        "Shorten the frame reply to the bounded maximum before writing."))
    out.push(spec("fatal|ws_frame_unknown_op", 400, true, "runtime",
        "Close the connection on an unknown WebSocket opcode."))
    out.push(spec("fatal|ws_frame_wildcard_room", 400, true, "runtime",
        "Reject wildcard room names and subscribe to an exact room identifier."))
    out.push(spec("forbidden", 403, false, "api",
        "Check the caller role and scope allowlist before allowing the operation."))
    out.push(spec("internal_error", 500, true, "core",
        "Fail closed on the internal invariant and emit a redacted diagnostic only."))
    out.push(spec("exec_bind_mismatch", 400, true, "data",
        "Match the supplied bind arguments to QueryPlan.bind_count before preparing SQL."))
    out.push(spec("exec_dialect_mismatch", 400, true, "data",
        "Use the executor matching QueryPlan.dialect (postgres or sqlite)."))
    out.push(spec("exec_invalid_plan", 400, true, "data",
        "Build the QueryPlan with data.query_ir builders and check plan.ok before executing."))
    out.push(spec("invalid_billing", 400, false, "core",
        "Validate billing amount, currency and due-at fields before mutating state."))
    out.push(spec("invalid_channel", 400, false, "core",
        "Select a registered channel identifier from the allowlist."))
    out.push(spec("invalid_column", 400, false, "data",
        "Validate the column name against the table schema allowlist before building SQL."))
    out.push(spec("invalid_event", 400, false, "core",
        "Match the event type against the declared state-machine event set."))
    out.push(spec("invalid_identifier", 400, false, "data",
        "Reject non-allowlisted identifiers with valid_ident before querying."))
    out.push(spec("invalid_journey", 400, false, "core",
        "Validate journey stage and SOP step against the declared journey definition."))
    out.push(spec("invalid_parameter", 400, false, "api",
        "Validate parameter type and range at the API boundary."))
    out.push(spec("invalid_query", 400, false, "data",
        "Reject dynamic or unparameterized queries; use bound placeholders only."))
    out.push(spec("invalid_schedule", 400, false, "runtime",
        "Validate cron expressions and schedule bounds before registration."))
    out.push(spec("invalid_split_leg", 400, false, "core",
        "Ensure attribution split legs are positive and sum to the allowed basis points."))
    out.push(spec("invalid_state", 400, false, "core",
        "Check the current state before applying a transition."))
    out.push(spec("invalid_table", 400, false, "data",
        "Check the table name with the allowlist before generating SQL."))
    out.push(spec("invalid_tenant", 400, false, "data",
        "Reject empty or malformed tenant identifiers before tenant-scoped access."))
    out.push(spec("invalid_token", 401, true, "api",
        "Reject the invalid credential with a redacted 401; never echo the token."))
    out.push(spec("invalid_transition", 400, false, "core",
        "Follow the declared state-machine transition table for this state and event."))
    out.push(spec("invalid_units", 400, false, "core",
        "Require positive bounded units for entitlement deduction."))
    out.push(spec("kms_duplicate_kid", 409, true, "core",
        "Rotate to a unique key identifier instead of overwriting an existing kid."))
    out.push(spec("kms_unknown_kid", 404, true, "core",
        "Verify the key identifier is registered and active before decryption."))
    out.push(spec("kms_weak_secret", 400, true, "core",
        "Replace the weak secret with a high-entropy value via secret_error."))
    out.push(spec("llm_empty_response", 502, true, "ai",
        "Treat an empty upstream response as a failure and retry within the bounded budget."))
    out.push(spec("llm_guard_deny", 403, true, "ai",
        "Respect the guardrail denial and remove the disallowed content before retrying."))
    out.push(spec("llm_http_error", 500, true, "ai",
        "Fail closed on upstream LLM errors and redact all response detail."))
    out.push(spec("mysql_driver_unavailable", 503, true, "data",
        "Generate dialect-neutral MySQL plans only; no std.mysql driver is available under --strict-ffi."))
    out.push(spec("mysql_invalid_plan", 400, true, "data",
        "Validate identifiers, tenant claim and LIMIT/OFFSET before building a MySQL plan."))
    out.push(spec("migration_failed", 500, true, "data",
        "Stop startup on migration failure and inspect redacted migration status."))
    out.push(spec("module_graph_invalid", 400, false, "core",
        "Fix the module dependency cycle or missing dependency in the graph declaration."))
    out.push(spec("not_found", 404, false, "api",
        "Verify the resource identifier and tenant scope before returning 404."))
    out.push(spec("outbox_failed", 500, true, "runtime",
        "Keep the outbox append atomic with the transaction and retry with backoff."))
    out.push(spec("payload_too_large", 413, false, "api",
        "Enforce the maximum request payload size before buffering the body."))
    out.push(spec("pg_invalid_dsn", 400, true, "data",
        "Supply a well-formed DSN from configuration and never log its credentials."))
    out.push(spec("pg_life_exec_error", 500, true, "data",
        "Roll back the transaction and report a redacted error without SQL text or values."))
    out.push(spec("pg_life_invalid_id", 400, false, "data",
        "Validate the row identifier format before executing the parameterized statement."))
    out.push(spec("pg_life_invalid_limit", 400, false, "data",
        "Clamp the row limit to the bounded maximum before querying."))
    out.push(spec("pg_life_invalid_plan", 400, false, "data",
        "Use a registered lifecycle plan identifier from the allowlist."))
    out.push(spec("pg_life_invalid_table", 400, false, "data",
        "Validate the lifecycle table name against the allowlist before targeting it."))
    out.push(spec("pg_life_invalid_tenant", 400, false, "data",
        "Require a non-empty valid tenant on every lifecycle query."))
    out.push(spec("pg_life_invalid_value", 400, false, "data",
        "Validate column values against their declared types before binding parameters."))
    out.push(spec("pg_pool_closed", 503, false, "data",
        "Reacquire a healthy pool handle with bounded backoff instead of using a closed pool."))
    out.push(spec("pg_tx_failed", 500, true, "data",
        "Roll back the failed transaction and retry only idempotent operations."))
    out.push(spec("race_thread_captured_mut", 500, true, "runtime",
        "Remove mutable captures from the spawned thread and pass owned values instead."))
    out.push(spec("race_thread_static_mut", 500, true, "runtime",
        "Refactor shared static mutable state into owned per-thread values."))
    out.push(spec("race_unsafe_shared", 500, true, "runtime",
        "Replace unsafe shared mutation with ownership transfer or synchronization."))
    out.push(spec("rate_limited", 429, false, "api",
        "Back off and retry after the rate-limit window using bounded backoff."))
    out.push(spec("route_conflict", 409, false, "api",
        "Deduplicate method and path registrations before registering routes."))
    out.push(spec("route_invalid", 400, false, "api",
        "Use a valid HTTP method and normalized path in the route declaration."))
    out.push(spec("route_not_found", 404, false, "api",
        "Register the expected route or correct the request method and path."))
    out.push(spec("row_limit_exceeded", 400, false, "data",
        "Reduce the requested row count to the bounded query limit."))
    out.push(spec("scope_forbidden", 403, false, "api",
        "Grant the required scope to the caller or drop the unauthorized route."))
    out.push(spec("scope_no_route", 403, false, "api",
        "Register a route for the scope or reject the scope with an allowlist check."))
    out.push(spec("secret_default_dev", 401, true, "core",
        "Replace the default development secret before serving traffic."))
    out.push(spec("secret_low_entropy", 400, true, "core",
        "Generate a high-entropy secret and re-run the startup secret gate."))
    out.push(spec("secret_missing", 401, true, "core",
        "Load the secret from secure configuration and pass it to the startup gate."))
    out.push(spec("secret_too_short", 400, true, "core",
        "Increase the secret length to at least the configured minimum."))
    out.push(spec("shard_invalid_policy", 400, true, "runtime",
        "Keep workers in 1..=16, shards_per_worker in 1..=64 and keys within bounds."))
    out.push(spec("shard_owner_conflict", 409, true, "runtime",
        "Route every key to its deterministic shard owner before mutating state."))
    out.push(spec("shard_unsharded_global", 503, true, "runtime",
        "Eliminate unsynchronized static mut slots before enabling multiple workers."))
    out.push(spec("sql_check_failed", 500, true, "data",
        "Fix the parameterized SQL check violation without logging SQL or bound values."))
    out.push(spec("sql_error", 500, true, "data",
        "Fail closed on the database error and emit only a redacted diagnostic."))
    out.push(spec("sql_scope_empty", 400, true, "data",
        "Add a tenant scope predicate to the parameterized SQL statement."))
    out.push(spec("sql_scope_param_gap", 400, true, "data",
        "Align every SQL placeholder with a bound tenant scope parameter."))
    out.push(spec("sql_scope_param_zero", 400, true, "data",
        "Bind a non-zero tenant scope parameter before executing the SQL."))
    out.push(spec("tenant_mismatch", 403, false, "api",
        "Reject cross-tenant access by comparing authenticated and resource tenants."))
    out.push(spec("tenant_missing", 400, false, "api",
        "Require a tenant identifier on the request before any tenant-scoped operation."))
    out.push(spec("tls_host_not_allowed", 403, true, "ai",
        "Add the exact HTTPS host to the TLS allowlist before sending the request."))
    out.push(spec("tls_invalid_policy", 400, true, "ai",
        "Configure a valid timeout, host allowlist and pinned CA PEM before connecting."))
    out.push(spec("tls_invalid_url", 400, true, "ai",
        "Use a well-formed https:// URL on port 443 with no userinfo or control bytes."))
    out.push(spec("tls_io_error", 502, true, "ai",
        "Fail closed on TLS handshake/transport failure and emit a redacted diagnostic."))
    out.push(spec("tls_response_invalid", 502, true, "ai",
        "Reject missing status or oversized HTTPS responses without logging body content."))
    out.push(spec("token_audience_mismatch", 401, true, "api",
        "Issue a token for the expected audience and reject mismatches fail-closed."))
    out.push(spec("token_expired", 401, true, "api",
        "Refresh the expired credential and reject replay with a redacted 401."))
    out.push(spec("token_invalid", 401, true, "api",
        "Reject the invalid credential with a redacted 401; never echo the token."))
    out.push(spec("unauthenticated", 401, false, "api",
        "Require a verified credential before accessing the protected endpoint."))
    out.push(spec("vocab_invalid_key", 400, true, "core",
        "Use a lowercase [a-z0-9_.] vocabulary key from the declared frontend catalog."))
    out.push(spec("vocab_locked_override", 403, true, "core",
        "Do not override locked crisis, privacy or deny-topic vocabulary entries."))
    out.push(spec("worker_mailbox_full", 503, false, "runtime",
        "Apply bounded backpressure to the worker mailbox and retry after draining."))
    out.push(spec("ws_bad_request", 400, false, "runtime",
        "Validate the WebSocket request envelope before dispatching."))
    out.push(spec("ws_bad_version", 400, false, "runtime",
        "Negotiate a supported WebSocket protocol version before upgrading."))
    out.push(spec("ws_duplicate_session", 409, false, "runtime",
        "Reuse or close the existing session instead of creating a duplicate."))
    out.push(spec("ws_hub_full", 503, false, "runtime",
        "Enforce the hub capacity limit and reject new sessions with backpressure."))
    out.push(spec("ws_missing_key", 401, true, "runtime",
        "Require a valid session key before accepting WebSocket frames; redact the key."))
    out.push(spec("ws_unauthorized", 401, false, "runtime",
        "Authenticate the WebSocket peer against the tenant and session allowlist."))
    out
}

fn miss_spec(code: str) -> ErrorSpec {
    let s = lookup(code)
    if str.len(s.code) == 0 { miss() } else { s }
}

/// Returns the registered spec or an empty-code fail-closed zero value.
pub fn lookup(code: str) -> ErrorSpec {
    if str.len(code) == 0 { return miss() }
    let items = all_errors()
    var i: i64 = 0
    while i < items.len() {
        let s = items[i]
        if str.eq(s.code, code) { return s }
        i += 1
    }
    miss()
}

/// HTTP status for `code`, defaulting to 500 for unknown codes.
pub fn http_status(code: str) -> i64 {
    let s = lookup(code)
    if str.len(s.code) == 0 { return 500 }
    s.http_status
}

/// Redaction policy for `code`, defaulting to true (fail closed).
pub fn is_redacted(code: str) -> bool {
    let s = lookup(code)
    if str.len(s.code) == 0 { return true }
    s.redact
}

/// True iff `code` exists in the registry.
pub fn valid_code(code: str) -> bool {
    str.len(lookup(code).code) > 0
}

/// Deterministic, redacted JSON catalog of every registered error spec.
pub fn catalog_json() -> str {
    let items = all_errors()
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("count", items.len())
    jb.key("errors")
    jb.begin_arr()
    var i: i64 = 0
    while i < items.len() {
        let s = items[i]
        jb.begin_obj()
        jb.kv_str("code", s.code)
        jb.kv_i64("http_status", s.http_status)
        jb.kv_bool("redact", s.redact)
        jb.kv_str("layer", s.layer)
        jb.kv_str("hint", s.hint)
        jb.end_obj()
        i += 1
    }
    jb.end_arr()
    jb.end_obj()
    jb.finish()
}

/// Redacted JSON report for a single spec; unknown codes are canonicalized
/// to the fail-closed zero value so untrusted strings never leak into output.
pub fn report_json(spec: ErrorSpec) -> str {
    let s = miss_spec(spec.code)
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("code", s.code)
    jb.kv_i64("http_status", s.http_status)
    jb.kv_bool("redact", s.redact)
    jb.kv_str("layer", s.layer)
    jb.kv_str("hint", s.hint)
    jb.end_obj()
    jb.finish()
}

fn valid_status(status: i64) -> bool {
    status == 400 || status == 401 || status == 403 || status == 404
        || status == 409 || status == 413 || status == 429
        || status == 500 || status == 502 || status == 503
}

fn needs_redact(code: str) -> bool {
    let lower = str.to_lower(code)
    if str.starts_with(lower, "fatal|") { return true }
    if str.contains(lower, "token") { return true }
    if str.contains(lower, "secret") { return true }
    if str.contains(lower, "sql") { return true }
    if str.contains(lower, "key") { return true }
    if str.contains(lower, "signature") { return true }
    if str.contains(lower, "password") { return true }
    if str.ends_with(lower, "_error") { return true }
    if str.ends_with(lower, "_failed") { return true }
    false
}

/// Checks duplicate codes, invalid HTTP status, empty hint/layer, and
/// missing redaction on sensitive codes. Returns zero findings on the catalog.
pub fn validate_catalog() -> StrVec {
    var findings = StrVec.new()
    let items = all_errors()
    var i: i64 = 0
    while i < items.len() {
        let s = items[i]
        if str.len(str.trim(s.code)) == 0 {
            findings.push("empty_code")
        }
        if !valid_status(s.http_status) {
            findings.push("invalid_status:" + s.code)
        }
        if str.len(str.trim(s.hint)) == 0 {
            findings.push("empty_hint:" + s.code)
        }
        if str.len(str.trim(s.layer)) == 0 {
            findings.push("empty_layer:" + s.code)
        }
        if needs_redact(s.code) && !s.redact {
            findings.push("redact_required:" + s.code)
        }
        var j: i64 = 0
        while j < i {
            let prev = items[j]
            if str.eq(prev.code, s.code) {
                findings.push("duplicate_code:" + s.code)
            }
            j += 1
        }
        i += 1
    }
    findings
}
