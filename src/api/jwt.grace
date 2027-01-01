//! Minimal HS256 JWT (RFC 7519) with constant-time signature verification,
//! multi-portal `roles`, fine-grained `permissions`, and tenant claims.
//!
//! Uses only pure-Grace `std.crypto` + `std.enc`; no FFI or OpenSSL.

use std.str
use std.crypto
use std.enc
use std.json.{JsonBuilder, JsonDoc}
use std.time

pub const ERR_INVALID: str = "token_invalid"
pub const ERR_EXPIRED: str = "token_expired"
pub const ERR_AUDIENCE: str = "token_audience_mismatch"

pub struct Claims {
    pub sub: str,
    pub tenant: str,
    pub roles: str,
    pub permissions: str,
    pub aud: str,
    pub exp: i64,
    pub iat: i64,
}

pub struct VerifyResult {
    pub ok: bool,
    pub err: str,
    pub claims: Claims,
}

fn empty_claims() -> Claims {
    Claims { sub: "", tenant: "", roles: "", permissions: "", aud: "", exp: 0, iat: 0 }
}

fn signature_b64(secret: str, signing_input: str) -> str {
    var key = Bytes.new()
    key.push_str(secret)
    var msg = Bytes.new()
    msg.push_str(signing_input)
    enc.base64url_encode_bytes(crypto.hmac_sha256_raw(key, msg))
}

/// Signs a compact HS256 JWT. `roles` and `permissions` are `|`-separated lists.
pub fn sign(
    secret: str,
    sub: str,
    tenant: str,
    roles: str,
    permissions: str,
    aud: str,
    ttl_sec: i64,
    now: i64,
) -> str {
    var hb = JsonBuilder.new()
    hb.begin_obj()
    hb.kv_str("alg", "HS256")
    hb.kv_str("typ", "JWT")
    hb.end_obj()
    let header = enc.base64url_encode_str(hb.finish())

    var pb = JsonBuilder.new()
    pb.begin_obj()
    pb.kv_str("sub", sub)
    pb.kv_str("tenant", tenant)
    pb.kv_str("roles", roles)
    pb.kv_str("permissions", permissions)
    pb.kv_str("aud", aud)
    pb.kv_i64("iat", now)
    pb.kv_i64("exp", now + ttl_sec)
    pb.end_obj()
    let body = enc.base64url_encode_str(pb.finish())

    let signing_input = header + "." + body
    signing_input + "." + signature_b64(secret, signing_input)
}

pub fn const_time_eq(a: str, b: str) -> bool {
    if str.len(a) != str.len(b) { return false }
    var diff: i64 = 0
    var i: i64 = 0
    while i < str.len(a) {
        diff |= str.byte_at(a, i) ^ str.byte_at(b, i)
        i += 1
    }
    diff == 0
}

pub fn bearer_token(header_val: str) -> str {
    if str.starts_with(header_val, "Bearer ") {
        str.slice(header_val, 7, str.len(header_val))
    } else {
        ""
    }
}

pub fn verify(token: str, secret: str, expected_aud: str, now: i64) -> VerifyResult {
    let parts = str.split(token, ".")
    if parts.len() != 3 {
        return VerifyResult { ok: false, err: ERR_INVALID, claims: empty_claims() }
    }
    let signing_input = parts.get(0) + "." + parts.get(1)
    if !const_time_eq(signature_b64(secret, signing_input), parts.get(2)) {
        return VerifyResult { ok: false, err: ERR_INVALID, claims: empty_claims() }
    }

    let payload_bytes = enc.base64url_decode(parts.get(1))
    if payload_bytes.len() == 0 {
        return VerifyResult { ok: false, err: ERR_INVALID, claims: empty_claims() }
    }
    let doc = JsonDoc.parse(payload_bytes.to_str())
    if !doc.is_valid() {
        return VerifyResult { ok: false, err: ERR_INVALID, claims: empty_claims() }
    }
    let exp = doc.get_i64("exp")
    if exp <= now {
        return VerifyResult { ok: false, err: ERR_EXPIRED, claims: empty_claims() }
    }
    if str.len(expected_aud) > 0 && !str.eq(doc.get_str("aud"), expected_aud) {
        return VerifyResult { ok: false, err: ERR_AUDIENCE, claims: empty_claims() }
    }
    let c = Claims {
        sub: doc.get_str("sub"),
        tenant: doc.get_str("tenant"),
        roles: doc.get_str("roles"),
        permissions: doc.get_str("permissions"),
        aud: doc.get_str("aud"),
        exp: exp,
        iat: doc.get_i64("iat"),
    }
    VerifyResult { ok: true, err: "", claims: c }
}

pub fn has_token(list: str, needle: str) -> bool {
    if str.len(needle) == 0 { return false }
    let items = str.split(list, "|")
    var i: i64 = 0
    while i < items.len() {
        if str.eq(str.trim(items.get(i)), needle) { return true }
        i += 1
    }
    false
}

pub fn any_token(list: str, required: str) -> bool {
    if str.len(required) == 0 { return true }
    let items = str.split(required, "|")
    var i: i64 = 0
    while i < items.len() {
        if has_token(list, items.get(i)) { return true }
        i += 1
    }
    false
}
