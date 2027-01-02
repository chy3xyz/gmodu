//! Fail-closed outbound HTTPS (TLS 1.3) client for gmodu (P3.1-1).
//!
//! Enforces strict `https://<host>[:443][/path]` URLs, an explicit host
//! allowlist, bounded timeouts and request/response sizes, and peer/hostname
//! certificate verification. Never disables TLS verification, never follows
//! redirects, and never echoes URLs, hosts, headers or bodies in findings or
//! JSON reports.

use std.http
use std.tls
use std.str
use std.json.{JsonBuilder, validate as json_valid}
use core.error_codes

pub const ERR_TLS_POLICY: str = "tls_invalid_policy"
pub const ERR_TLS_URL: str = "tls_invalid_url"
pub const ERR_TLS_HOST: str = "tls_host_not_allowed"
pub const ERR_TLS_IO: str = "tls_io_error"
pub const ERR_TLS_RESPONSE: str = "tls_response_invalid"
pub const DEFAULT_TIMEOUT_MS: i64 = 5000
pub const MIN_TIMEOUT_MS: i64 = 500
pub const MAX_TIMEOUT_MS: i64 = 15000
pub const MAX_RESPONSE_BYTES: i64 = 65536

const MAX_HOST_LEN: i64 = 253
const MAX_PATH_LEN: i64 = 1024
const MAX_URL_LEN: i64 = 1290 // 8 ("https://") + 253 + 4 (":443") + 1024
const MAX_ALLOWED_HOSTS: i64 = 64
const MAX_BODY_LEN: i64 = 8192
const MAX_HEADERS_LEN: i64 = 2048

pub struct TlsPolicy {
    pub allowed_hosts: StrVec,
    pub timeout_ms: i64,
    pub ca_pem: str,
    pub require_pinned_ca: bool,
}

pub struct TlsRequest {
    pub url: str,
    pub method: str,
    pub headers: str,
    pub body: str,
}

pub struct TlsResponse {
    pub ok: bool,
    pub status: i64,
    pub body: str,
    pub code: str,
    pub findings: StrVec,
}

fn is_host_char(c: i64) -> bool {
    (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) ||
        c == 46 || c == 45
}

fn valid_host_name(host: str) -> bool {
    let n = str.len(host)
    if n < 1 || n > MAX_HOST_LEN { return false }
    if str.byte_at(host, 0) == 46 { return false }
    if str.byte_at(host, n - 1) == 46 { return false }
    var prev_dot = false
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(host, i)
        if !is_host_char(c) { return false }
        if c == 46 {
            if prev_dot { return false }
            prev_dot = true
        } else {
            prev_dot = false
        }
        i += 1
    }
    true
}

fn valid_url_path(path: str) -> bool {
    let n = str.len(path)
    if n < 1 || n > MAX_PATH_LEN { return false }
    if str.byte_at(path, 0) != 47 { return false } // '/'
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(path, i)
        if c < 32 || c == 127 { return false }
        i += 1
    }
    true
}

fn valid_header_bytes(hdrs: str) -> bool {
    let n = str.len(hdrs)
    if n > MAX_HEADERS_LEN { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(hdrs, i)
        if c == 13 || c == 10 || c == 0 { return false }
        i += 1
    }
    true
}

fn host_allowed(p: TlsPolicy, host: str) -> bool {
    let n = if p.allowed_hosts.len() < MAX_ALLOWED_HOSTS {
        p.allowed_hosts.len()
    } else {
        MAX_ALLOWED_HOSTS
    }
    var i: i64 = 0
    while i < n {
        if str.eq(p.allowed_hosts.get(i), host) { return true }
        i += 1
    }
    false
}

/// Accepts only `https://<host>[:443][/path]`; returns the exact host or "".
/// No plaintext downgrade, no userinfo, no non-443 port, no CRLF/control bytes.
pub fn parse_https_host(url: str) -> str {
    let n = str.len(url)
    if n < 8 || n > MAX_URL_LEN { return "" }
    if !str.starts_with(url, "https://") { return "" }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(url, i)
        if c < 32 || c == 127 { return "" }
        i += 1
    }
    let rest = str.slice(url, 8, n)
    let slash = str.find(rest, "/")
    var authority = rest
    if slash >= 0 {
        authority = str.slice(rest, 0, slash)
    }
    var host = authority
    let colon = str.find(authority, ":")
    if colon >= 0 {
        host = str.slice(authority, 0, colon)
        let port = str.slice(authority, colon + 1, str.len(authority))
        if !str.eq(port, "443") { return "" }
    }
    if !valid_host_name(host) { return "" }
    if slash >= 0 && !valid_url_path(str.slice(rest, slash, str.len(rest))) { return "" }
    host
}

/// At least one syntactically valid allowed host, a bounded timeout, and a
/// valid PEM certificate whenever CA pinning is required.
pub fn valid_policy(p: TlsPolicy) -> bool {
    if p.timeout_ms < MIN_TIMEOUT_MS || p.timeout_ms > MAX_TIMEOUT_MS { return false }
    let n = if p.allowed_hosts.len() < MAX_ALLOWED_HOSTS {
        p.allowed_hosts.len()
    } else {
        MAX_ALLOWED_HOSTS
    }
    var has_host = false
    var i: i64 = 0
    while i < n {
        if valid_host_name(p.allowed_hosts.get(i)) {
            has_host = true
            break
        }
        i += 1
    }
    if !has_host { return false }
    if p.require_pinned_ca && !tls.has_valid_pem_cert(p.ca_pem) { return false }
    true
}

pub fn default_policy(host: str) -> TlsPolicy {
    var hosts = StrVec.new()
    hosts.push(str.concat(host, ""))
    TlsPolicy {
        allowed_hosts: hosts,
        timeout_ms: DEFAULT_TIMEOUT_MS,
        ca_pem: "",
        require_pinned_ca: false,
    }
}

/// Builds a verification-preserving HTTPS client: no insecure TLS, no HTTP/2,
/// no redirects, and an explicit bounded timeout.
pub fn client_for(p: TlsPolicy) -> http.HttpClient {
    var c = http.HttpClient.new()
        .with_timeout(p.timeout_ms)
        .with_http2(false)
        .with_redirects(0)
    if str.len(p.ca_pem) > 0 {
        c = c.with_ca_pem(p.ca_pem)
    }
    c
}

/// Returns "" on success or the specific ERR_* code on any violation.
pub fn validate_request(p: TlsPolicy, take req: TlsRequest) -> str {
    if !valid_policy(p) { return ERR_TLS_POLICY }
    let host = parse_https_host(req.url)
    if str.len(host) == 0 { return ERR_TLS_URL }
    if !host_allowed(p, host) { return ERR_TLS_HOST }
    if !str.eq(req.method, "GET") && !str.eq(req.method, "POST") &&
        !str.eq(req.method, "PUT") {
        return ERR_TLS_URL
    }
    if str.len(req.body) > MAX_BODY_LEN { return ERR_TLS_URL }
    if !valid_header_bytes(req.headers) { return ERR_TLS_URL }
    ""
}

fn redacted_fail(take code: str, take detail: str) -> TlsResponse {
    var findings = StrVec.new()
    findings.push("fatal|" + code + "|" + detail)
    TlsResponse {
        ok: false,
        status: 0,
        body: "",
        code: code,
        findings: findings,
    }
}

// @redact
// @fail_closed
pub fn send_https(p: TlsPolicy, take req: TlsRequest) -> TlsResponse {
    let err = validate_request(p, TlsRequest {
        url: str.concat(req.url, ""),
        method: str.concat(req.method, ""),
        headers: str.concat(req.headers, ""),
        body: str.concat(req.body, ""),
    })
    if str.eq(err, ERR_TLS_POLICY) { return redacted_fail(ERR_TLS_POLICY, "invalid_policy") }
    if str.eq(err, ERR_TLS_HOST) { return redacted_fail(ERR_TLS_HOST, "host_not_allowed") }
    if str.len(err) > 0 { return redacted_fail(ERR_TLS_URL, "invalid_request") }

    let content_type = if str.eq(req.method, "GET") { "" } else { "application/json" }
    let resp = client_for(p).request(
        str.concat(req.method, ""),
        str.concat(req.url, ""),
        str.concat(req.body, ""),
        content_type,
        str.concat(req.headers, ""),
    )
    let status = resp.status()
    if status < 100 || status > 599 {
        return redacted_fail(ERR_TLS_IO, "transport_failed")
    }
    let body = resp.body()
    if str.len(body) > MAX_RESPONSE_BYTES {
        return redacted_fail(ERR_TLS_RESPONSE, "response_too_large")
    }
    var findings = StrVec.new()
    TlsResponse {
        ok: status >= 200 && status < 300,
        status: status,
        body: body,
        code: "",
        findings: findings,
    }
}

// @redact
// @fail_closed
pub fn report_json(take res: TlsResponse) -> str {
    let code = if error_codes.valid_code(res.code) {
        str.concat(res.code, "")
    } else {
        ""
    }
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", res.ok)
    jb.kv_i64("status", res.status)
    jb.kv_i64("body_len", str.len(res.body))
    jb.kv_str("code", code)
    jb.kv_i64("http_status", error_codes.http_status(code))
    jb.kv_bool("redacted", error_codes.is_redacted(code))
    jb.kv_i64("findings", res.findings.len())
    jb.end_obj()
    let out = jb.finish()
    if json_valid(out) { return out }

    var fallback = JsonBuilder.new()
    fallback.begin_obj()
    fallback.kv_bool("ok", false)
    fallback.kv_i64("status", 0)
    fallback.kv_i64("body_len", 0)
    fallback.kv_str("code", ERR_TLS_RESPONSE)
    fallback.kv_i64("http_status", error_codes.http_status(ERR_TLS_RESPONSE))
    fallback.kv_bool("redacted", error_codes.is_redacted(ERR_TLS_RESPONSE))
    fallback.kv_i64("findings", 0)
    fallback.end_obj()
    fallback.finish()
}
