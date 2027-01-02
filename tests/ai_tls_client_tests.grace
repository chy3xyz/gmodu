//! Offline unit tests for the fail-closed outbound HTTPS/TLS client.
//! No test opens an external network connection; all send_https cases exercise
//! validation / fail-closed paths that return before any socket is created.

use std.str
use std.json.{validate as json_valid}
use core.error_codes
use ai.tls_client as tc

const TEST_CA_PEM: str = "-----BEGIN CERTIFICATE-----\n" +
    "MIIBGzCBzqADAgECAhR0sscV/HaQVYPxJWw9zUMb2jPzDjAFBgMrZXAwFDESMBAG\n" +
    "A1UEAwwJbG9jYWxob3N0MB4XDTI3MDEwMjA4MjI0NloXDTM2MTIzMDA4MjI0Nlow\n" +
    "FDESMBAGA1UEAwwJbG9jYWxob3N0MCowBQYDK2VwAyEAcPieRzTXFkvQFLSaLXVU\n" +
    "OTswkJwbeqkq/Xq+kLxl812jMjAwMB0GA1UdDgQWBBS5ZAtXlLOdtjsTu3WuRxgJ\n" +
    "4z3ApDAPBgNVHRMBAf8EBTADAQH/MAUGAytlcANBAHGCbOkhOzzseFFv3fhX1WBu\n" +
    "hymTXNb4E7POrunp0oJzZ564xKVT3Wz1B52GHsY5lTNQs3mr97hv9tgkEn6YRws=\n" +
    "-----END CERTIFICATE-----\n"

fn policy_for(host: str, timeout_ms: i64) -> tc.TlsPolicy {
    var hosts = StrVec.new()
    hosts.push(str.concat(host, ""))
    tc.TlsPolicy {
        allowed_hosts: hosts,
        timeout_ms: timeout_ms,
        ca_pem: "",
        require_pinned_ca: false,
    }
}

fn req_for(url: str, method: str, headers: str, body: str) -> tc.TlsRequest {
    tc.TlsRequest {
        url: str.concat(url, ""),
        method: str.concat(method, ""),
        headers: str.concat(headers, ""),
        body: str.concat(body, ""),
    }
}

test "error codes are registered in core.error_codes" {
    assert error_codes.valid_code(tc.ERR_TLS_POLICY)
    assert error_codes.valid_code(tc.ERR_TLS_URL)
    assert error_codes.valid_code(tc.ERR_TLS_HOST)
    assert error_codes.valid_code(tc.ERR_TLS_IO)
    assert error_codes.valid_code(tc.ERR_TLS_RESPONSE)
    assert str.eq(tc.ERR_TLS_POLICY, "tls_invalid_policy")
    assert str.eq(tc.ERR_TLS_URL, "tls_invalid_url")
    assert str.eq(tc.ERR_TLS_HOST, "tls_host_not_allowed")
    assert str.eq(tc.ERR_TLS_IO, "tls_io_error")
    assert str.eq(tc.ERR_TLS_RESPONSE, "tls_response_invalid")
    assert tc.DEFAULT_TIMEOUT_MS == 5000
    assert tc.MIN_TIMEOUT_MS == 500
    assert tc.MAX_TIMEOUT_MS == 15000
    assert tc.MAX_RESPONSE_BYTES == 65536
}

test "parse_https_host accepts canonical https URLs" {
    assert str.eq(tc.parse_https_host("https://api.example.com"), "api.example.com")
    assert str.eq(tc.parse_https_host("https://api.example.com:443"), "api.example.com")
    assert str.eq(tc.parse_https_host("https://api.example.com/v1/chat?x=1"), "api.example.com")
    assert str.eq(tc.parse_https_host("https://api.example.com:443/v1/chat"), "api.example.com")
    assert str.eq(tc.parse_https_host("https://127.0.0.1/"), "127.0.0.1")
    assert str.eq(tc.parse_https_host("https://a-b.c-1.example.com:443/a/b"), "a-b.c-1.example.com")
    assert str.eq(tc.parse_https_host("https://" + str.repeat("a", 253) + "/"), str.repeat("a", 253))
    assert str.eq(tc.parse_https_host("https://api.example.com" + str.repeat("/p", 512)), "api.example.com")
}

test "parse_https_host rejects downgrade userinfo port and malformed hosts" {
    var bad = StrVec.new()
    bad.push("")
    bad.push("http://api.example.com")
    bad.push("HTTP://api.example.com")
    bad.push("ftp://api.example.com")
    bad.push("api.example.com")
    bad.push("https://")
    bad.push("https:///path")
    bad.push("https://user@api.example.com/")
    bad.push("https://api.example.com@evil.test/")
    bad.push("https://api.example.com:8443/")
    bad.push("https://api.example.com:80/")
    bad.push("https://api.example.com:0443/")
    bad.push("https://api.example.com:4433/")
    bad.push("https://api.example.com:443:443/")
    bad.push("https://api.example.com:/")
    bad.push("https://api.example.com:abc/")
    bad.push("https://.api.example.com")
    bad.push("https://api.example.com.")
    bad.push("https://api..example.com")
    bad.push("https://api example.com")
    bad.push("https://[::1]/")
    bad.push("https://api.example.com?x=1")
    bad.push("https://" + str.repeat("a", 254))
    var i: i64 = 0
    while i < bad.len() {
        assert str.eq(tc.parse_https_host(bad.get(i)), "")
        i += 1
    }
}

test "parse_https_host rejects CRLF space control bytes and overlong paths" {
    var bad = StrVec.new()
    bad.push("https://api.example.com\r\nX-Evil: 1")
    bad.push("https://api.example.com/\r\nX-Evil: 1")
    bad.push("https://api.example.com/\n")
    bad.push("https://api.example.com/\r")
    bad.push("https://api.example.com/\u{01}")
    bad.push("https://api.example.com/\u{1f}")
    bad.push("https://api.example.com/\u{7f}")
    bad.push("https://api.example.com" + str.repeat("x", 1025))
    bad.push("https://api.example.com:443/" + str.repeat("x", 1025))
    var i: i64 = 0
    while i < bad.len() {
        assert str.eq(tc.parse_https_host(bad.get(i)), "")
        i += 1
    }
}

test "valid_policy enforces timeout bounds host syntax and pinned CA" {
    var p = policy_for("api.example.com", tc.DEFAULT_TIMEOUT_MS)
    assert tc.valid_policy(p)
    p.timeout_ms = tc.MIN_TIMEOUT_MS - 1
    assert !tc.valid_policy(p)
    p.timeout_ms = tc.MIN_TIMEOUT_MS
    assert tc.valid_policy(p)
    p.timeout_ms = tc.MAX_TIMEOUT_MS
    assert tc.valid_policy(p)
    p.timeout_ms = tc.MAX_TIMEOUT_MS + 1
    assert !tc.valid_policy(p)
    p.timeout_ms = tc.DEFAULT_TIMEOUT_MS

    var empty = StrVec.new()
    p.allowed_hosts = empty.clone()
    assert !tc.valid_policy(p)
    p.allowed_hosts.push("bad host")
    p.allowed_hosts.push("bad..example.com")
    assert !tc.valid_policy(p)
    p.allowed_hosts.push("api.example.com")
    assert tc.valid_policy(p)

    p.require_pinned_ca = true
    assert !tc.valid_policy(p)
    p.ca_pem = "not a pem certificate"
    assert !tc.valid_policy(p)
    p.ca_pem = TEST_CA_PEM
    assert tc.valid_policy(p)
}

test "default_policy is valid and single-host with verification defaults" {
    let p = tc.default_policy("api.example.com")
    assert p.allowed_hosts.len() == 1
    assert str.eq(p.allowed_hosts.get(0), "api.example.com")
    assert p.timeout_ms == tc.DEFAULT_TIMEOUT_MS
    assert str.eq(p.ca_pem, "")
    assert !p.require_pinned_ca
    assert tc.valid_policy(p)
}

test "client_for preserves peer and hostname verification with hardened limits" {
    let c = tc.client_for(tc.default_policy("api.example.com"))
    assert c.tls_cfg.verify_peer
    assert c.tls_cfg.verify_hostname
    assert c.tls_cfg.timeout_ms == tc.DEFAULT_TIMEOUT_MS
    assert c.max_redirects == 0
    assert !c.use_http2
    assert str.eq(c.tls_cfg.alpn_csv, "http/1.1")
    assert str.eq(c.tls_cfg.ca_pem, "")

    var p = policy_for("api.example.com", 750)
    p.ca_pem = TEST_CA_PEM
    let c2 = tc.client_for(p)
    assert c2.tls_cfg.verify_peer
    assert c2.tls_cfg.verify_hostname
    assert c2.tls_cfg.timeout_ms == 750
    assert c2.max_redirects == 0
    assert !c2.use_http2
    assert str.eq(c2.tls_cfg.ca_pem, TEST_CA_PEM)
}

test "validate_request accepts allowlisted methods and bounded inputs" {
    let p = tc.default_policy("api.example.com")
    assert str.eq(tc.validate_request(p, take req_for(
        "https://api.example.com/v1", "GET", "", "")), "")

    let big_body = str.repeat("x", 8192)
    assert str.eq(tc.validate_request(p, take req_for(
        "https://api.example.com:443/v1", "POST", "X-Trace: ok", big_body)), "")

    let big_hdrs = str.repeat("a", 2048)
    assert str.eq(tc.validate_request(p, take req_for(
        "https://api.example.com/v1", "PUT", big_hdrs, "{}")), "")
}

test "validate_request rejects invalid policy disallowed host and bad requests" {
    let p = tc.default_policy("api.example.com")
    assert str.eq(tc.validate_request(p, take req_for(
        "https://other.example.com/v1", "GET", "", "")), tc.ERR_TLS_HOST)

    var bad_policy = policy_for("api.example.com", 100)
    assert str.eq(tc.validate_request(bad_policy, take req_for(
        "https://api.example.com/v1", "GET", "", "")), tc.ERR_TLS_POLICY)

    var pinned = policy_for("api.example.com", tc.DEFAULT_TIMEOUT_MS)
    pinned.require_pinned_ca = true
    assert str.eq(tc.validate_request(pinned, take req_for(
        "https://api.example.com/v1", "GET", "", "")), tc.ERR_TLS_POLICY)

    var methods = StrVec.new()
    methods.push("DELETE")
    methods.push("PATCH")
    methods.push("get")
    methods.push("")
    var i: i64 = 0
    while i < methods.len() {
        assert str.eq(tc.validate_request(p, take req_for(
            "https://api.example.com/v1", methods.get(i), "", "")), tc.ERR_TLS_URL)
        i += 1
    }
}

test "validate_request rejects body header bounds and CRLF injection" {
    let p = tc.default_policy("api.example.com")
    assert str.eq(tc.validate_request(p, take req_for(
        "https://api.example.com/v1", "POST", "", str.repeat("x", 8193))), tc.ERR_TLS_URL)
    assert str.eq(tc.validate_request(p, take req_for(
        "https://api.example.com/v1", "POST", str.repeat("a", 2049), "")), tc.ERR_TLS_URL)

    var injected = StrVec.new()
    injected.push("X-Evil: 1\r\nHost: evil.test")
    injected.push("X-Evil: 1\nHost: evil.test")
    injected.push("X-Evil: 1\rHost: evil.test")
    var i: i64 = 0
    while i < injected.len() {
        assert str.eq(tc.validate_request(p, take req_for(
            "https://api.example.com/v1", "GET", injected.get(i), "")), tc.ERR_TLS_URL)
        i += 1
    }
}

test "send_https fails closed on invalid policy without any network call" {
    var p = policy_for("api.example.com", 100)
    let r = tc.send_https(p, take req_for("https://api.example.com/v1", "GET", "", ""))
    assert !r.ok && r.status == 0 && str.eq(r.code, tc.ERR_TLS_POLICY)
    assert str.eq(r.body, "") && r.findings.len() == 1
    assert str.eq(r.findings.get(0), "fatal|tls_invalid_policy|invalid_policy")

    var pinned = policy_for("api.example.com", tc.DEFAULT_TIMEOUT_MS)
    pinned.require_pinned_ca = true
    let r2 = tc.send_https(pinned, take req_for("https://api.example.com/v1", "GET", "", ""))
    assert !r2.ok && str.eq(r2.code, tc.ERR_TLS_POLICY)
    assert r2.findings.len() == 1
    assert str.eq(r2.findings.get(0), "fatal|tls_invalid_policy|invalid_policy")
}

test "send_https fails closed on bad URL and disallowed host without leaks" {
    let p = tc.default_policy("api.example.com")
    var bad_urls = StrVec.new()
    bad_urls.push("http://api.example.com/v1")
    bad_urls.push("https://user@api.example.com/v1")
    bad_urls.push("https://api.example.com:8443/v1")
    bad_urls.push("https://api.example.com/v1\r\nX-Evil: 1")
    bad_urls.push("https://api.example.com/\u{01}")
    var i: i64 = 0
    while i < bad_urls.len() {
        let r = tc.send_https(p, take req_for(bad_urls.get(i), "GET", "", ""))
        assert !r.ok && r.status == 0 && str.eq(r.code, tc.ERR_TLS_URL)
        assert r.findings.len() == 1
        assert str.eq(r.findings.get(0), "fatal|tls_invalid_url|invalid_request")
        assert !str.contains(r.findings.get(0), "api.example.com")
        i += 1
    }

    let r2 = tc.send_https(p, take req_for("https://secret.internal.host/v1", "GET", "", ""))
    assert !r2.ok && str.eq(r2.code, tc.ERR_TLS_HOST)
    assert r2.findings.len() == 1
    assert str.eq(r2.findings.get(0), "fatal|tls_host_not_allowed|host_not_allowed")
    assert !str.contains(r2.findings.get(0), "secret.internal.host")
}

test "report_json emits valid redacted metadata with registry fields" {
    var findings = StrVec.new()
    findings.push("fatal|tls_response_invalid|response_too_large")
    findings.push("note|api.example.com|Bearer SECRET-BODY")
    let res = tc.TlsResponse {
        ok: false,
        status: 502,
        body: "SUPER-SECRET-BODY-DO-NOT-LEAK",
        code: tc.ERR_TLS_RESPONSE,
        findings: findings,
    }
    let rep = tc.report_json(res)
    assert json_valid(rep)
    assert str.contains(rep, "\"ok\":false")
    assert str.contains(rep, "\"status\":502")
    assert str.contains(rep, "\"body_len\":" + str.from_i64(str.len("SUPER-SECRET-BODY-DO-NOT-LEAK")))
    assert str.contains(rep, "\"code\":\"tls_response_invalid\"")
    assert str.contains(rep, "\"http_status\":" + str.from_i64(error_codes.http_status(tc.ERR_TLS_RESPONSE)))
    assert str.contains(rep, "\"redacted\":true")
    assert str.contains(rep, "\"findings\":2")
    assert !str.contains(rep, "SUPER-SECRET-BODY")
    assert !str.contains(rep, "api.example.com")
    assert !str.contains(rep, "SECRET-BODY")
}

test "report_json canonicalizes unregistered codes and reports counts only" {
    var findings = StrVec.new()
    findings.push("fatal|tls_io_error|transport_failed")
    let res = tc.TlsResponse {
        ok: true,
        status: 200,
        body: "private-response-payload",
        code: "unregistered|secret.example.com|token",
        findings: findings,
    }
    let rep = tc.report_json(res)
    assert json_valid(rep)
    assert str.contains(rep, "\"ok\":true")
    assert str.contains(rep, "\"code\":\"\"")
    assert str.contains(rep, "\"http_status\":500")
    assert str.contains(rep, "\"redacted\":true")
    assert str.contains(rep, "\"findings\":1")
    assert !str.contains(rep, "unregistered")
    assert !str.contains(rep, "secret.example.com")
    assert !str.contains(rep, "private-response-payload")
}
