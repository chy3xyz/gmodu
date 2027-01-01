//! Fail-closed external integration request & signature planning layer.
//!
//! Covers AWS S3/SES SigV4, Stripe/WeChat Bearer+HMAC HTTP plans and webhook
//! signature verification. This module never opens a network connection: it
//! only produces an `AdapterPlan` (headers JSON + body + target) that the
//! caller may transmit. Non-HTTP transports (`sftp_fin`) are rejected with
//! `unsupported_transport` instead of being faked as HTTP plans.
//!
//! `target` is encoded as `<adapter>://<host>` so `report_json` can emit the
//! adapter name without leaking credentials or entering a global state slot.
//! SigV4 credential scope uses the fixed non-secret label `AWS_CREDENTIAL_LABEL`
//! because the contract carries `secret_key` but no `access_key_id`; the
//! signing-key derivation and signature itself are exact AWS SigV4.

use std.str
use std.enc
use std.crypto
use std.datetime.{DateTime}
use std.json.{JsonBuilder, JsonDoc}

pub const ADAPTER_S3: str = "s3"
pub const ADAPTER_SES: str = "ses"
pub const ADAPTER_STRIPE: str = "stripe"
pub const ADAPTER_SFTP_FIN: str = "sftp_fin"
pub const ADAPTER_WECHAT: str = "wechat"

pub const AWS_CREDENTIAL_LABEL: str = "GMODU"

pub const CODE_INVALID_ADAPTER: str = "invalid_adapter"
pub const CODE_INVALID_HOST: str = "invalid_host"
pub const CODE_INVALID_PATH: str = "invalid_path"
pub const CODE_INVALID_METHOD: str = "invalid_method"
pub const CODE_MISSING_SECRET: str = "missing_secret"
pub const CODE_INVALID_REGION: str = "invalid_region"
pub const CODE_INVALID_SERVICE: str = "invalid_service"
pub const CODE_INVALID_TIME: str = "invalid_timestamp"
pub const CODE_INVALID_IDEMPOTENCY: str = "invalid_idempotency_key"
pub const CODE_UNSUPPORTED_TRANSPORT: str = "unsupported_transport"

const SIGNED_HEADERS: str = "host;x-amz-content-sha256;x-amz-date"
const MAX_HOST_LEN: i64 = 253
const MAX_PATH_LEN: i64 = 2048
const MAX_IDENT_LEN: i64 = 128
const MAX_REGION_LEN: i64 = 64
const MAX_UNIX_SEC: i64 = 253402300799 // 9999-12-31T23:59:59Z
const WEBHOOK_HEX_LEN: i64 = 64

pub struct AdapterRequest {
    pub adapter: str,
    pub method: str,
    pub host: str,
    pub path: str,
    pub body: str,
    pub idempotency_key: str,
}

pub struct AdapterPlan {
    pub ok: bool,
    pub method: str,
    pub path: str,
    pub target: str,
    pub headers_json: str,
    pub body: str,
    pub code: str,
}

struct AwsClock {
    pub date_stamp: str,
    pub amz_date: str,
    pub valid: bool,
}

fn is_alpha_num(c: i64) -> bool {
    (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57)
}

fn is_unreserved(c: i64) -> bool {
    is_alpha_num(c) || c == 45 || c == 95 || c == 46 || c == 126
}

fn hex_upper(v: i64) -> i64 {
    if v < 10 { return 48 + v }
    55 + v // 'A' + (v - 10)
}

/// Only the five explicitly supported integration adapters are admitted.
pub fn valid_adapter(name: str) -> bool {
    str.eq(name, ADAPTER_S3)
        || str.eq(name, ADAPTER_SES)
        || str.eq(name, ADAPTER_STRIPE)
        || str.eq(name, ADAPTER_SFTP_FIN)
        || str.eq(name, ADAPTER_WECHAT)
}

fn valid_method(method: str) -> bool {
    str.eq(method, "GET") || str.eq(method, "POST") || str.eq(method, "PUT")
}

/// Host authority: ASCII hostname labels plus optional `:port` (1..65535).
/// Whitespace, slashes, controls and over-long values fail closed.
fn valid_host(host: str) -> bool {
    let n = str.len(host)
    if n <= 0 || n > MAX_HOST_LEN { return false }
    var i: i64 = 0
    var in_port = false
    var port_digits = 0
    var port: i64 = 0
    while i < n {
        let c = str.byte_at(host, i)
        if in_port {
            if c < 48 || c > 57 { return false }
            port_digits += 1
            if port_digits > 5 { return false }
            port = port * 10 + (c - 48)
            if port > 65535 { return false }
        } else if c == 58 {
            in_port = true
        } else if is_alpha_num(c) || c == 46 || c == 45 || c == 95 {
            // allowed hostname byte
        } else {
            return false
        }
        i += 1
    }
    if in_port && (port_digits == 0 || port == 0) { return false }
    true
}

/// Raw (unencoded) path: must start with `/`, no control bytes (CR/LF/NUL),
/// no query/fragment and no pre-existing `%` (prevents double-encoding).
/// Spaces and non-ASCII bytes are admitted and percent-encoded by `canonical_uri`.
fn valid_path(path: str) -> bool {
    let n = str.len(path)
    if n <= 0 || n > MAX_PATH_LEN { return false }
    if str.byte_at(path, 0) != 47 { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(path, i)
        if c < 32 || c == 127 { return false }
        if c == 63 || c == 35 || c == 37 { return false }
        i += 1
    }
    true
}

fn valid_ident(s: str) -> bool {
    let n = str.len(s)
    if n <= 0 || n > MAX_IDENT_LEN { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        if !(is_alpha_num(c) || c == 45 || c == 95 || c == 46 || c == 58) {
            return false
        }
        i += 1
    }
    true
}

fn valid_aws_component(s: str) -> bool {
    let n = str.len(s)
    if n <= 0 || n > MAX_REGION_LEN { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        if !((c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 45) {
            return false
        }
        i += 1
    }
    true
}

/// AWS SigV4 canonical URI: percent-encode every byte outside
/// RFC 3986 unreserved plus `/` using uppercase hex.
fn canonical_uri(path: str) -> str {
    let n = str.len(path)
    var sb = StringBuilder.with_capacity(n)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(path, i)
        if is_unreserved(c) || c == 47 {
            sb.push_byte(c)
        } else {
            sb.push_byte(37) // '%'
            sb.push_byte(hex_upper(c >> 4))
            sb.push_byte(hex_upper(c & 15))
        }
        i += 1
    }
    sb.finish()
}

fn target_of(adapter: str, host: str) -> str {
    if str.len(adapter) > 0 { return adapter + "://" + host }
    "aws://" + host
}

fn adapter_of(target: str) -> str {
    let pos = str.find(target, "://")
    if pos <= 0 { return "" }
    str.slice(target, 0, pos)
}

fn fail_plan(take req: AdapterRequest, take code: str) -> AdapterPlan {
    AdapterPlan {
        ok: false,
        method: req.method,
        path: req.path,
        target: target_of(req.adapter, req.host),
        headers_json: "{}",
        body: "",
        code: code,
    }
}

/// Derives `YYYYMMDD` and `YYYYMMDDTHHMMSSZ` from Unix seconds via
/// `std.datetime` (Hinnant civil-from-days, exact for pre-1970 dates too).
fn utc_clock(now_sec: i64) -> AwsClock {
    if now_sec < 0 || now_sec > MAX_UNIX_SEC {
        return AwsClock { date_stamp: "", amz_date: "", valid: false }
    }
    let dt = DateTime.from_unix_sec(now_sec)
    if !dt.is_valid() || dt.year < 0 || dt.year > 9999 {
        return AwsClock { date_stamp: "", amz_date: "", valid: false }
    }
    let ds = dt.to_date_str()
    let ts = dt.to_time_str()
    let stamp = str.slice(ds, 0, 4) + str.slice(ds, 5, 7) + str.slice(ds, 8, 10)
    let amz = stamp + "T" + str.slice(ts, 0, 2) + str.slice(ts, 3, 5) +
        str.slice(ts, 6, 8) + "Z"
    AwsClock { date_stamp: stamp, amz_date: amz, valid: true }
}

/// Minimal correct AWS SigV4 plan for GET/POST/PUT with an empty canonical
/// query string and signed headers `host;x-amz-content-sha256;x-amz-date`.
pub fn sign_aws_v4(take req: AdapterRequest, take secret_key: str,
    region: str, service: str, now_sec: i64) -> AdapterPlan {
    if str.len(secret_key) == 0 { return fail_plan(take req, CODE_MISSING_SECRET) }
    if !valid_host(req.host) { return fail_plan(take req, CODE_INVALID_HOST) }
    if !valid_path(req.path) { return fail_plan(take req, CODE_INVALID_PATH) }
    if !valid_method(req.method) { return fail_plan(take req, CODE_INVALID_METHOD) }
    if !valid_aws_component(region) { return fail_plan(take req, CODE_INVALID_REGION) }
    if !valid_aws_component(service) { return fail_plan(take req, CODE_INVALID_SERVICE) }
    let clock = utc_clock(now_sec)
    if !clock.valid { return fail_plan(take req, CODE_INVALID_TIME) }

    let uri = canonical_uri(req.path)
    let payload_hash = crypto.sha256_str(req.body)
    let canonical_headers = "host:" + req.host + "\n" +
        "x-amz-content-sha256:" + payload_hash + "\n" +
        "x-amz-date:" + clock.amz_date + "\n"
    let canonical_request = req.method + "\n" + uri + "\n\n" +
        canonical_headers + "\n" + SIGNED_HEADERS + "\n" + payload_hash
    let scope = clock.date_stamp + "/" + region + "/" + service + "/aws4_request"
    let string_to_sign = "AWS4-HMAC-SHA256\n" + clock.amz_date + "\n" +
        scope + "\n" + crypto.sha256_str(canonical_request)

    // Raw 32-byte chaining is mandatory: hex-encoded intermediate keys would
    // change the HMAC input and produce an invalid SigV4 signature.
    let k_date = crypto.hmac_sha256_raw(
        Bytes.from_str("AWS4" + secret_key), Bytes.from_str(clock.date_stamp))
    let k_region = crypto.hmac_sha256_raw(k_date, Bytes.from_str(region))
    let k_service = crypto.hmac_sha256_raw(k_region, Bytes.from_str(service))
    let k_signing = crypto.hmac_sha256_raw(k_service, Bytes.from_str("aws4_request"))
    let signature = enc.hex_encode_bytes(
        crypto.hmac_sha256_raw(k_signing, Bytes.from_str(string_to_sign)))

    let auth = "AWS4-HMAC-SHA256 Credential=" + AWS_CREDENTIAL_LABEL + "/" + scope +
        ", SignedHeaders=" + SIGNED_HEADERS + ", Signature=" + signature

    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("Host", req.host)
    jb.kv_str("X-Amz-Date", clock.amz_date)
    jb.kv_str("X-Amz-Content-Sha256", payload_hash)
    jb.kv_str("Authorization", auth)
    jb.end_obj()

    AdapterPlan {
        ok: true,
        method: req.method,
        path: uri,
        target: target_of(req.adapter, req.host),
        headers_json: jb.finish(),
        body: req.body,
        code: "",
    }
}

/// Constant-time verification of `HMAC-SHA256(secret, raw_body)` hex against
/// `signature` (optional `sha256=` prefix). Missing secret, empty or
/// wrong-length signature always return false.
pub fn sign_webhook(raw_body: str, take secret: str, signature: str) -> bool {
    if str.len(secret) == 0 { return false }
    var sig = signature
    if str.starts_with(sig, "sha256=") {
        sig = str.slice(sig, 7, str.len(sig))
    }
    if str.len(sig) != WEBHOOK_HEX_LEN { return false }
    let expected = enc.hex_encode_bytes(
        crypto.hmac_sha256_raw(Bytes.from_str(secret), Bytes.from_str(raw_body)))
    var diff: i64 = 0
    var i: i64 = 0
    while i < WEBHOOK_HEX_LEN {
        diff = diff | (str.byte_at(sig, i) ^ str.byte_at(expected, i))
        i += 1
    }
    diff == 0
}

fn build_keyed_plan(take req: AdapterRequest, take secret: str, adapter: str) -> AdapterPlan {
    if str.len(secret) == 0 { return fail_plan(take req, CODE_MISSING_SECRET) }
    if !valid_host(req.host) { return fail_plan(take req, CODE_INVALID_HOST) }
    if !valid_path(req.path) { return fail_plan(take req, CODE_INVALID_PATH) }
    if !valid_method(req.method) { return fail_plan(take req, CODE_INVALID_METHOD) }
    if str.len(req.idempotency_key) > 0 && !valid_ident(req.idempotency_key) {
        return fail_plan(take req, CODE_INVALID_IDEMPOTENCY)
    }

    let uri = canonical_uri(req.path)
    let mac = enc.hex_encode_bytes(
        crypto.hmac_sha256_raw(Bytes.from_str(secret), Bytes.from_str(req.body)))

    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("Host", req.host)
    jb.kv_str("Content-Type", "application/json")
    jb.kv_str("Authorization", "Bearer " + secret)
    if str.eq(adapter, ADAPTER_STRIPE) {
        jb.kv_str("X-Stripe-Signature", "sha256=" + mac)
    } else {
        jb.kv_str("X-Wechat-Signature", "sha256=" + mac)
    }
    if str.len(req.idempotency_key) > 0 {
        jb.kv_str("Idempotency-Key", req.idempotency_key)
    }
    jb.end_obj()

    AdapterPlan {
        ok: true,
        method: req.method,
        path: uri,
        target: target_of(adapter, req.host),
        headers_json: jb.finish(),
        body: req.body,
        code: "",
    }
}

/// Dispatches by adapter. `sftp_fin` is a non-HTTP transport and is rejected
/// with `unsupported_transport`; never fabricate an HTTP plan for it.
pub fn build_plan(take req: AdapterRequest, take secret: str,
    region: str, now_sec: i64) -> AdapterPlan {
    if !valid_adapter(req.adapter) { return fail_plan(take req, CODE_INVALID_ADAPTER) }
    if str.eq(req.adapter, ADAPTER_SFTP_FIN) {
        return fail_plan(take req, CODE_UNSUPPORTED_TRANSPORT)
    }
    if str.eq(req.adapter, ADAPTER_S3) {
        return sign_aws_v4(take req, take secret, region, "s3", now_sec)
    }
    if str.eq(req.adapter, ADAPTER_SES) {
        return sign_aws_v4(take req, take secret, region, "ses", now_sec)
    }
    let adapter = req.adapter
    let _ = region
    let _ = now_sec
    build_keyed_plan(take req, take secret, adapter)
}

/// Redacted metadata report: never emits `secret_key`, `secret`, body bytes or
/// any `Authorization` / signature material.
pub fn report_json(take plan: AdapterPlan) -> str {
    let doc = JsonDoc.parse(plan.headers_json)
    let header_count = if doc.is_valid() { doc.len() } else { 0 }
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", plan.ok)
    jb.kv_str("adapter", adapter_of(plan.target))
    jb.kv_str("method", plan.method)
    jb.kv_str("target", plan.target)
    jb.kv_str("path", plan.path)
    jb.kv_str("code", plan.code)
    jb.kv_i64("header_count", header_count)
    jb.kv_i64("body_bytes", str.len(plan.body))
    jb.end_obj()
    jb.finish()
}
