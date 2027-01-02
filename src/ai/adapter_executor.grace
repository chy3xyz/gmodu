//! Fail-closed HTTP/1.1 executor for `ai.external_adapter.AdapterPlan`.
//!
//! This module turns a signed/authorized plan into a real HTTP/1.1 exchange
//! over a caller-supplied `net.TcpStream` without ever reaching the public
//! network on its own. Admission is gated by `valid_policy`, `parse_target`,
//! the policy host whitelist and an explicit plaintext authorization check.
//!
//! Grace's standard library ships no TLS client: no attempt is made to fake
//! TLS. Any port-443 or non-loopback target fails closed with `ERR_TARGET`
//! unless `policy.allow_insecure_http=true` and the target is explicitly
//! `127.0.0.1:<port>` (local self-tests / trusted local proxy only).
//!
//! No mutable global state is used; `report_json` emits metadata only.

use std.str
use std.net
use std.json.{JsonBuilder, JsonDoc}
use ai.external_adapter

pub const ERR_PLAN: str = "adapter_invalid_plan"
pub const ERR_TARGET: str = "adapter_invalid_target"
pub const ERR_IO: str = "adapter_io_error"
pub const ERR_STATUS: str = "adapter_http_status"
pub const ERR_TRUNCATED: str = "adapter_response_truncated"
pub const MAX_RESPONSE_BYTES: i64 = 65536

const MIN_TIMEOUT_MS: i64 = 100
const MAX_TIMEOUT_MS: i64 = 30000
const MAX_ATTEMPTS: i64 = 3
const MAX_ALLOWED_HOSTS: i64 = 64
const MAX_HOST_LEN: i64 = 253
const MAX_AUTHORITY_LEN: i64 = 260
const MAX_LABEL_LEN: i64 = 63
const MAX_HEADER_BYTES: i64 = 512
const MAX_PATH_LEN: i64 = 2048
const MAX_BODY_BYTES: i64 = 65536
const JSON_KIND_STR: i64 = 4
const JSON_KIND_OBJ: i64 = 6
const HTTPS_PORT: i64 = 443
const READ_CHUNK: i64 = 4096

pub struct ExecResult {
    pub ok: bool,
    pub status: i64,
    pub body: str,
    pub code: str,
    pub attempts: i64,
}

pub struct ExecPolicy {
    pub timeout_ms: i64,
    pub max_attempts: i64,
    pub allowed_hosts: StrVec,
    pub allow_insecure_http: bool,
}

struct ParsedResponse {
    pub code: str,
    pub status: i64,
    pub body: str,
}

fn err_result(take code: str, status: i64, attempts: i64) -> ExecResult {
    ExecResult {
        ok: false,
        status: status,
        body: "",
        code: code,
        attempts: attempts,
    }
}

/// Explicit dotted-quad IPv4 literal or RFC-style hostname with labels
/// `1..=63` bytes of `[A-Za-z0-9-]`, never beginning/ending a label with `-`.
/// IPv6 literals, userinfo, paths, wildcards and control bytes are rejected.
fn valid_host_name(host: str) -> bool {
    let n = str.len(host)
    if n < 1 || n > MAX_HOST_LEN { return false }
    if net.is_ipv4_literal(host) { return true }
    var label_len: i64 = 0
    var last_dash: bool = false
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(host, i)
        if c == 46 { // '.'
            if label_len < 1 || label_len > MAX_LABEL_LEN || last_dash { return false }
            label_len = 0
            last_dash = false
        } else if (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) {
            label_len += 1
            last_dash = false
        } else if c == 45 { // '-'
            if label_len == 0 { return false }
            label_len += 1
            last_dash = true
        } else {
            return false
        }
        if label_len > MAX_LABEL_LEN { return false }
        i += 1
    }
    label_len >= 1 && label_len <= MAX_LABEL_LEN && !last_dash
}

/// Normalizes `<host>[:port]` into `<host>:<port>`; missing port becomes
/// `<host>:0`. Rejects empty/out-of-range ports and malformed hosts.
fn split_authority(authority: str) -> str {
    let n = str.len(authority)
    if n < 1 || n > MAX_AUTHORITY_LEN { return "" }
    let colon = str.find(authority, ":")
    var host = authority
    var port: i64 = 0
    if colon >= 0 {
        host = str.slice(authority, 0, colon)
        let port_s = str.slice(authority, colon + 1, n)
        let pn = str.len(port_s)
        if pn < 1 || pn > 5 { return "" }
        var i: i64 = 0
        while i < pn {
            let c = str.byte_at(port_s, i)
            if c < 48 || c > 57 { return "" }
            port = port * 10 + (c - 48)
            i += 1
        }
        if port < 1 || port > 65535 { return "" }
    }
    if !valid_host_name(host) { return "" }
    host + ":" + str.from_i64(port)
}

/// Default HTTPS port inferred from the adapter name; `0` = unsupported.
fn default_port_for(adapter: str) -> i64 {
    if str.eq(adapter, external_adapter.ADAPTER_S3) { return HTTPS_PORT }
    if str.eq(adapter, external_adapter.ADAPTER_SES) { return HTTPS_PORT }
    if str.eq(adapter, external_adapter.ADAPTER_STRIPE) { return HTTPS_PORT }
    if str.eq(adapter, external_adapter.ADAPTER_WECHAT) { return HTTPS_PORT }
    0
}

/// Parses `<adapter>://<host>[:port]` into `<host>:<port>`.
/// Missing port defaults to 443 for s3/ses/stripe/wechat; `""` = invalid.
pub fn parse_target(target: str) -> str {
    let pos = str.find(target, "://")
    if pos <= 0 { return "" }
    let adapter = str.slice(target, 0, pos)
    let def_port = default_port_for(adapter)
    if def_port <= 0 { return "" }
    let authority = str.slice(target, pos + 3, str.len(target))
    let norm = split_authority(authority)
    if str.len(norm) == 0 { return "" }
    let colon = str.find(norm, ":")
    let port = str.parse_i64_or(str.slice(norm, colon + 1, str.len(norm)), 0)
    if port == 0 { return str.slice(norm, 0, colon) + ":" + str.from_i64(def_port) }
    norm
}

/// Policy bounds: timeout 100..=30000 ms, attempts 1..=3, non-empty legal
/// `allowed_hosts` (each `<host>` or `<host>:<port>`).
pub fn valid_policy(policy: ExecPolicy) -> bool {
    if policy.timeout_ms < MIN_TIMEOUT_MS || policy.timeout_ms > MAX_TIMEOUT_MS { return false }
    if policy.max_attempts < 1 || policy.max_attempts > MAX_ATTEMPTS { return false }
    let count = policy.allowed_hosts.len()
    if count < 1 || count > MAX_ALLOWED_HOSTS { return false }
    var i: i64 = 0
    while i < count {
        if str.len(split_authority(policy.allowed_hosts.get(i))) == 0 { return false }
        i += 1
    }
    true
}

/// Host must match a policy entry; an entry without port matches any port.
fn host_allowed(host: str, port: i64, allowed: StrVec) -> bool {
    var i: i64 = 0
    while i < allowed.len() {
        let norm = split_authority(allowed.get(i))
        if str.len(norm) > 0 {
            let colon = str.find(norm, ":")
            let entry_host = str.slice(norm, 0, colon)
            let entry_port = str.parse_i64_or(str.slice(norm, colon + 1, str.len(norm)), 0)
            if str.eq(entry_host, host) && (entry_port == 0 || entry_port == port) {
                return true
            }
        }
        i += 1
    }
    false
}

/// No TLS client exists in std and `AdapterPlan` has no plaintext-grant field,
/// so always fail closed on port 443 or any non-loopback host. Only an explicit
/// `127.0.0.1:<port>` with `allow_insecure_http=true` is admitted (local tests
/// or a trusted local proxy); this never claims or emulates TLS.
fn plan_allows_plaintext(plan: external_adapter.AdapterPlan, host: str, port: i64,
    policy: ExecPolicy) -> bool {
    let _ = plan
    if port == HTTPS_PORT { return false }
    if port < 1 || port > 65535 { return false }
    if !policy.allow_insecure_http { return false }
    str.eq(host, "127.0.0.1")
}

fn safe_header_value(v: str) -> bool {
    let n = str.len(v)
    if n < 1 || n > MAX_HEADER_BYTES { return false }
    if str.byte_at(v, 0) == 32 || str.byte_at(v, n - 1) == 32 { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(v, i)
        if c < 32 || c == 127 { return false }
        i += 1
    }
    true
}

/// Only these headers are forwarded from `plan.headers_json`. Everything else
/// (including `Host`, `Connection`, `Content-Length` and arbitrary injected
/// headers) is dropped and computed by the executor instead.
fn whitelisted_header(name_lower: str) -> bool {
    str.eq(name_lower, "authorization")
        || str.eq(name_lower, "content-type")
        || str.eq(name_lower, "accept")
        || str.eq(name_lower, "x-amz-date")
        || str.eq(name_lower, "x-amz-content-sha256")
        || str.eq(name_lower, "x-stripe-signature")
        || str.eq(name_lower, "x-wechat-signature")
        || str.eq(name_lower, "idempotency-key")
}

fn valid_plan_shape(plan: external_adapter.AdapterPlan) -> bool {
    if !plan.ok { return false }
    if !(str.eq(plan.method, "GET") || str.eq(plan.method, "POST")
        || str.eq(plan.method, "PUT")) {
        return false
    }
    let pn = str.len(plan.path)
    if pn < 1 || pn > MAX_PATH_LEN || str.byte_at(plan.path, 0) != 47 { return false }
    var i: i64 = 0
    while i < pn {
        let c = str.byte_at(plan.path, i)
        if c < 33 || c == 127 { return false }
        i += 1
    }
    if str.len(plan.body) > MAX_BODY_BYTES { return false }
    let doc = JsonDoc.parse(plan.headers_json)
    if !doc.is_valid() || doc.root_kind() != JSON_KIND_OBJ { return false }
    let keys: StrVec = doc.keys()
    i = 0
    while i < keys.len() {
        let k = keys.get(i)
        if doc.path_kind(k) != JSON_KIND_STR { return false }
        if !safe_header_value(doc.get_str(k)) { return false }
        i += 1
    }
    true
}

fn build_request(plan: external_adapter.AdapterPlan, host: str, port: i64) -> str {
    var wire = StringBuilder.with_capacity(512 + str.len(plan.body))
    wire.push_str(plan.method)
    wire.push_str(" ")
    wire.push_str(plan.path)
    wire.push_str(" HTTP/1.1\r\n")
    wire.push_str("Host: ")
    wire.push_str(host)
    wire.push_str(":")
    wire.push_str(str.from_i64(port))
    wire.push_str("\r\n")
    let doc = JsonDoc.parse(plan.headers_json)
    let keys: StrVec = doc.keys()
    var i: i64 = 0
    while i < keys.len() {
        let k = keys.get(i)
        if whitelisted_header(str.to_lower(k)) {
            wire.push_str(k)
            wire.push_str(": ")
            wire.push_str(doc.get_str(k))
            wire.push_str("\r\n")
        }
        i += 1
    }
    wire.push_str("Connection: close\r\n")
    wire.push_str("Content-Length: ")
    wire.push_i64(str.len(plan.body))
    wire.push_str("\r\n\r\n")
    wire.push_str(plan.body)
    wire.finish()
}

fn parse_status_line(head: str) -> i64 {
    let nl = str.find(head, "\n")
    let line = str.trim(if nl >= 0 { str.slice(head, 0, nl) } else { head })
    if !str.starts_with(line, "HTTP/1.") { return 0 }
    let sp = str.find(line, " ")
    if sp <= 0 { return 0 }
    let rest = str.slice(line, sp + 1, str.len(line))
    if str.len(rest) < 3 { return 0 }
    var i: i64 = 0
    while i < 3 {
        let c = str.byte_at(rest, i)
        if c < 48 || c > 57 { return 0 }
        i += 1
    }
    let code = str.parse_i64_or(str.slice(rest, 0, 3), 0)
    if code < 100 || code > 599 { return 0 }
    code
}

fn header_value(head: str, name_lower: str) -> str {
    let lines = str.split(head, "\n")
    var i: i64 = 0
    while i < lines.len() {
        let ln = str.trim(lines.get(i))
        let col = str.find(ln, ":")
        if col > 0 {
            let k = str.to_lower(str.trim(str.slice(ln, 0, col)))
            if str.eq(k, name_lower) {
                return str.trim(str.slice(ln, col + 1, str.len(ln)))
            }
        }
        i += 1
    }
    ""
}

/// Decodes a chunked response body with an explicit MAX_RESPONSE_BYTES cap.
/// Returns "" on malformed framing or oversize.
fn dechunk_resp(raw: str) -> str {
    var out = StringBuilder.new()
    var p: i64 = 0
    let n = str.len(raw)
    while p + 2 <= n {
        let nl = str.find_from(raw, "\r\n", p)
        if nl < 0 { return "" }
        let size_line = str.trim(str.slice(raw, p, nl))
        let semi = str.find(size_line, ";")
        let size_str = if semi >= 0 { str.slice(size_line, 0, semi) } else { size_line }
        if str.len(size_str) < 1 { return "" }
        var csz: i64 = 0
        var i: i64 = 0
        while i < str.len(size_str) {
            let c = str.byte_at(size_str, i)
            var d: i64 = -1
            if c >= 48 && c <= 57 { d = c - 48 }
            else if c >= 65 && c <= 70 { d = c - 55 }
            else if c >= 97 && c <= 102 { d = c - 87 }
            else { return "" }
            csz = csz * 16 + d
            if csz > MAX_RESPONSE_BYTES { return "" }
            i += 1
        }
        p = nl + 2
        if csz == 0 { return out.finish() }
        if p + csz > n { return "" }
        out.push_slice(raw, p, p + csz)
        p += csz
        if p + 2 <= n && str.byte_at(raw, p) == 13 && str.byte_at(raw, p + 1) == 10 {
            p += 2
        } else {
            return ""
        }
    }
    ""
}

/// Detects a chunk size declaration larger than `MAX_RESPONSE_BYTES`
/// without waiting for the body bytes to arrive.
fn declared_chunk_oversize(raw: str) -> bool {
    var p: i64 = 0
    let n = str.len(raw)
    while true {
        let nl = str.find_from(raw, "\r\n", p)
        if nl < 0 { return false }
        let line = str.trim(str.slice(raw, p, nl))
        let semi = str.find(line, ";")
        let sz = if semi >= 0 { str.slice(line, 0, semi) } else { line }
        if str.len(sz) < 1 { return false }
        var v: i64 = 0
        var i: i64 = 0
        while i < str.len(sz) {
            let c = str.byte_at(sz, i)
            var d: i64 = -1
            if c >= 48 && c <= 57 { d = c - 48 }
            else if c >= 65 && c <= 70 { d = c - 55 }
            else if c >= 97 && c <= 102 { d = c - 87 }
            else { return false }
            v = v * 16 + d
            if v > MAX_RESPONSE_BYTES { return true }
            i += 1
        }
        if v == 0 { return false }
        p = nl + 2 + v + 2
        if p > n { return false }
    }
    return false
}

/// Reads headers and body with a hard `MAX_RESPONSE_BYTES` bound and stops
/// immediately on overflow or on any 3xx / non-2xx status (no redirect follow).
fn read_http_response(conn: net.TcpStream) -> ParsedResponse with net.Tcp {
    var buf = Bytes.new()
    var status: i64 = 0
    while true {
        let so_far = buf.to_str()
        var sep = str.find(so_far, "\r\n\r\n")
        var head_len = sep
        var body_off = sep + 4
        if sep < 0 {
            sep = str.find(so_far, "\n\n")
            head_len = sep
            body_off = sep + 2
        }
        if sep >= 0 {
            let head = str.slice(so_far, 0, head_len)
            status = parse_status_line(head)
            if status < 100 || status > 599 {
                return ParsedResponse { code: ERR_STATUS, status: 0, body: "" }
            }
            if status < 200 || status >= 300 {
                return ParsedResponse { code: ERR_STATUS, status: status, body: "" }
            }
            let cl = header_value(head, "content-length")
            let te = str.to_lower(header_value(head, "transfer-encoding"))
            let bdy = str.slice(so_far, body_off, str.len(so_far))
            if str.len(cl) > 0 {
                let need = str.parse_i64_or(cl, -1)
                if need < 0 || need > MAX_RESPONSE_BYTES {
                    return ParsedResponse { code: ERR_TRUNCATED, status: status, body: "" }
                }
                if str.len(bdy) >= need {
                    return ParsedResponse {
                        code: "", status: status, body: str.slice(bdy, 0, need)
                    }
                }
            } else if str.contains(te, "chunked") {
                if declared_chunk_oversize(bdy) {
                    return ParsedResponse { code: ERR_TRUNCATED, status: status, body: "" }
                }
                if str.contains(bdy, "0\r\n\r\n") {
                    let decoded = dechunk_resp(bdy)
                    if str.len(decoded) > MAX_RESPONSE_BYTES {
                        return ParsedResponse { code: ERR_TRUNCATED, status: status, body: "" }
                    }
                    return ParsedResponse { code: "", status: status, body: decoded }
                }
            }
        }
        if buf.len() > MAX_RESPONSE_BYTES {
            return ParsedResponse { code: ERR_TRUNCATED, status: status, body: "" }
        }
        let want = MAX_RESPONSE_BYTES + 1 - buf.len()
        let n = conn.read_into(mut buf, want)
        if n < 0 { return ParsedResponse { code: ERR_IO, status: 0, body: "" } }
        if n == 0 {
            if sep < 0 { return ParsedResponse { code: ERR_IO, status: 0, body: "" } }
            let raw = buf.to_str()
            let te = str.to_lower(header_value(str.slice(raw, 0, head_len), "transfer-encoding"))
            if str.contains(te, "chunked") {
                return ParsedResponse { code: ERR_IO, status: 0, body: "" }
            }
            return ParsedResponse {
                code: "", status: status, body: str.slice(raw, body_off, str.len(raw))
            }
        }
        if buf.len() > MAX_RESPONSE_BYTES {
            return ParsedResponse { code: ERR_TRUNCATED, status: status, body: "" }
        }
    }
    return ParsedResponse { code: ERR_IO, status: 0, body: "" }
}

/// Executes an admitted `AdapterPlan` as a single HTTP/1.1 exchange.
/// Preflight failures send zero bytes (`attempts = 0`); I/O failures are
/// retried up to `policy.max_attempts`.
pub fn execute_plan(mut conn: net.TcpStream,
    take plan: external_adapter.AdapterPlan,
    policy: ExecPolicy) -> ExecResult with net.Tcp {
    if !valid_policy(policy) { return err_result(ERR_PLAN, 0, 0) }
    if !valid_plan_shape(plan) { return err_result(ERR_PLAN, 0, 0) }
    let target = parse_target(plan.target)
    if str.len(target) == 0 { return err_result(ERR_TARGET, 0, 0) }
    let colon = str.find(target, ":")
    let host = str.slice(target, 0, colon)
    let port = str.parse_i64_or(str.slice(target, colon + 1, str.len(target)), 0)
    if !host_allowed(host, port, policy.allowed_hosts) {
        return err_result(ERR_TARGET, 0, 0)
    }
    if !plan_allows_plaintext(plan, host, port, policy) {
        return err_result(ERR_TARGET, 0, 0)
    }
    if !conn.is_valid() { return err_result(ERR_IO, 0, 0) }
    conn.set_timeout_ms(policy.timeout_ms)
    let wire = build_request(plan, host, port)
    var attempts: i64 = 0
    while attempts < policy.max_attempts {
        attempts += 1
        if !conn.write_all(Bytes.from_str(wire)) {
            if attempts >= policy.max_attempts { return err_result(ERR_IO, 0, attempts) }
            continue
        }
        let parsed = read_http_response(conn)
        if str.eq(parsed.code, ERR_IO) {
            if attempts >= policy.max_attempts { return err_result(ERR_IO, 0, attempts) }
            continue
        }
        if str.len(parsed.code) > 0 {
            return ExecResult {
                ok: false, status: parsed.status, body: "",
                code: parsed.code, attempts: attempts,
            }
        }
        return ExecResult {
            ok: true, status: parsed.status, body: parsed.body,
            code: "", attempts: attempts,
        }
    }
    err_result(ERR_IO, 0, attempts)
}

/// Redacted JSON summary: ok/status/code/attempts/body_bytes only.
/// Never emits response body, request body, secret or Authorization.
pub fn report_json(take res: ExecResult) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", res.ok)
    jb.kv_i64("status", res.status)
    jb.kv_str("code", res.code)
    jb.kv_i64("attempts", res.attempts)
    jb.kv_i64("body_bytes", str.len(res.body))
    jb.end_obj()
    jb.finish()
}
