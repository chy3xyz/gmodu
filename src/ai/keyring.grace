//! Versioned HS256 signing key ring with rotation, revocation and verification.
//!
//! Mirrors zmodu's key-rollout semantics inside the `ai` layer (no `api` imports):
//! a `KeyRing` holds `KeyVersion` entries with validity windows. `rotate` promotes
//! a fresh active key while keeping the retired key verifiable for a grace window,
//! and `revoke` immediately removes verification ability for a `kid`.
//!
//! `verify_hs256` recomputes the HS256 MAC with `std.crypto.hmac_sha256_raw` and
//! compares signatures in constant time (byte-wise XOR accumulation), then checks
//! `alg`, `kid`, `exp` and `aud`. Secrets are never logged by `stats_json`.

use std.str
use std.crypto
use std.enc
use std.json.{JsonBuilder, JsonDoc}

/// Grace period applied to a retired active key when it has no future `not_after`.
pub const ROTATE_GRACE_SECS: i64 = 3600

/// One versioned signing/verification key.
pub struct KeyVersion {
    pub kid: str,
    pub secret: str,
    pub active: bool,
    pub not_before: i64,
    pub not_after: i64,
}

/// Collection of key versions plus the currently active `kid` and refusal count.
pub struct KeyRing {
    pub keys: Vec[KeyVersion],
    pub active_kid: str,
    pub rejected: i64,
}

/// Constant-time equality for equal-length string signatures.
fn ct_eq(a: str, b: str) -> bool {
    if str.len(a) != str.len(b) { return false }
    var diff: i64 = 0
    var i: i64 = 0
    while i < str.len(a) {
        diff |= str.byte_at(a, i) ^ str.byte_at(b, i)
        i += 1
    }
    diff == 0
}

fn signature_b64(secret: str, signing_input: str) -> str {
    var key = Bytes.new()
    key.push_str(secret)
    var msg = Bytes.new()
    msg.push_str(signing_input)
    enc.base64url_encode_bytes(crypto.hmac_sha256_raw(key, msg))
}

/// Signs a compact HS256 JWT whose header carries `kid`.
pub fn sign_hs256(secret: str, kid: str, sub: str, audience: str, ttl_sec: i64, now: i64) -> str {
    var hb = JsonBuilder.new()
    hb.begin_obj()
    hb.kv_str("alg", "HS256")
    hb.kv_str("typ", "JWT")
    hb.kv_str("kid", kid)
    hb.end_obj()
    let header = enc.base64url_encode_str(hb.finish())

    var pb = JsonBuilder.new()
    pb.begin_obj()
    pb.kv_str("sub", sub)
    pb.kv_str("aud", audience)
    pb.kv_i64("iat", now)
    pb.kv_i64("exp", now.wrapping_add(ttl_sec))
    pb.end_obj()
    let body = enc.base64url_encode_str(pb.finish())

    let signing_input = header + "." + body
    signing_input + "." + signature_b64(secret, signing_input)
}

impl KeyRing {
    /// Creates an empty key ring.
    pub fn new() -> KeyRing {
        KeyRing { keys: Vec[KeyVersion].new(), active_kid: "", rejected: 0 }
    }

    /// Adds a key version; rejects empty `kid`/`secret` or duplicate `kid`.
    /// When `active` is true, previously active keys are deactivated but retain
    /// their verification windows.
    pub fn add(mut self, take kid: str, take secret: str, active: bool, not_before: i64, not_after: i64) -> bool {
        if str.len(kid) == 0 || str.len(secret) == 0 {
            self.rejected += 1
            return false
        }
        var i: i64 = 0
        while i < self.keys.len() {
            if str.eq(self.keys[i].kid, kid) {
                self.rejected += 1
                return false
            }
            i += 1
        }
        self.keys.push(KeyVersion {
            kid: kid,
            secret: secret,
            active: active,
            not_before: not_before,
            not_after: not_after,
        })
        if active {
            let last = self.keys.len() - 1
            i = 0
            while i < last {
                self.keys[i].active = false
                i += 1
            }
            self.active_kid = self.keys[last].kid
        }
        true
    }

    /// Rolls to a new active key `(kid, secret)` at `now`, retiring the old active
    /// key with a verification window so in-flight tokens remain accepted.
    pub fn rotate(mut self, take kid: str, take secret: str, now: i64) -> bool {
        if str.len(kid) == 0 || str.len(secret) == 0 {
            self.rejected += 1
            return false
        }
        var i: i64 = 0
        while i < self.keys.len() {
            if str.eq(self.keys[i].kid, kid) {
                self.rejected += 1
                return false
            }
            i += 1
        }
        var old: i64 = -1
        i = 0
        while i < self.keys.len() {
            if str.eq(self.keys[i].kid, self.active_kid) { old = i }
            i += 1
        }
        if old >= 0 {
            self.keys[old].active = false
            if self.keys[old].not_after <= now {
                self.keys[old].not_after = now.wrapping_add(ROTATE_GRACE_SECS)
            }
        }
        self.keys.push(KeyVersion {
            kid: kid,
            secret: secret,
            active: true,
            not_before: now,
            not_after: 0,
        })
        let last = self.keys.len() - 1
        self.active_kid = self.keys[last].kid
        true
    }

    /// Revokes `kid`: clears its active flag and sets `not_after = 0`, so both
    /// `resolve` and `verify_hs256` immediately reject it.
    pub fn revoke(mut self, kid: str) -> bool {
        if str.len(kid) == 0 {
            self.rejected += 1
            return false
        }
        var i: i64 = 0
        while i < self.keys.len() {
            if str.eq(self.keys[i].kid, kid) {
                self.keys[i].active = false
                self.keys[i].not_after = 0
                if str.eq(self.active_kid, kid) { self.active_kid = "" }
                return true
            }
            i += 1
        }
        self.rejected += 1
        false
    }

    /// Returns `kid|secret` for the current active key, or `""` when none exists.
    pub fn active(self) -> str {
        if str.len(self.active_kid) == 0 { return "" }
        var i: i64 = 0
        while i < self.keys.len() {
            let k = self.keys[i]
            if str.eq(k.kid, self.active_kid) && k.active && str.len(k.secret) > 0 {
                return k.kid + "|" + k.secret
            }
            i += 1
        }
        ""
    }

    /// Resolves `kid` to its secret at `now` when active or inside its
    /// `not_before..not_after` validation window; revoked/expired/unknown yield `""`.
    pub fn resolve(self, kid: str, now: i64) -> str {
        if str.len(kid) == 0 { return "" }
        var i: i64 = 0
        while i < self.keys.len() {
            let k = self.keys[i]
            if str.eq(k.kid, kid) {
                if str.len(k.secret) == 0 { return "" }
                if k.active {
                    if k.not_before > now { return "" }
                    if k.not_after > 0 && now >= k.not_after { return "" }
                    return k.secret
                }
                if k.not_after <= 0 { return "" }
                if now < k.not_before || now >= k.not_after { return "" }
                return k.secret
            }
            i += 1
        }
        ""
    }

    /// Emits redacted ring statistics as JSON (no secrets included).
    pub fn stats_json(self) -> str {
        var active_count: i64 = 0
        var i: i64 = 0
        while i < self.keys.len() {
            if self.keys[i].active { active_count += 1 }
            i += 1
        }
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_i64("keys", self.keys.len())
        jb.kv_i64("active_keys", active_count)
        jb.kv_str("active_kid", self.active_kid)
        jb.kv_i64("rejected", self.rejected)
        jb.end_obj()
        jb.finish()
    }
}

/// Verifies a compact HS256 JWT against the versioned ring: header `kid` is
/// resolved for `now`, the MAC is checked in constant time, and `exp`/`aud` are enforced.
pub fn verify_hs256(token: str, ring: KeyRing, audience: str, now: i64) -> bool {
    let parts = str.split(token, ".")
    if parts.len() != 3 { return false }

    let header_bytes = enc.base64url_decode(parts.get(0))
    if header_bytes.len() == 0 { return false }
    let header_doc = JsonDoc.parse(header_bytes.to_str())
    if !header_doc.is_valid() { return false }
    if !str.eq(header_doc.get_str("alg"), "HS256") { return false }
    if !header_doc.has_key("kid") { return false }
    let kid = header_doc.get_str("kid")
    if str.len(kid) == 0 { return false }

    let payload_bytes = enc.base64url_decode(parts.get(1))
    if payload_bytes.len() == 0 { return false }
    let payload_doc = JsonDoc.parse(payload_bytes.to_str())
    if !payload_doc.is_valid() { return false }
    if !payload_doc.has_key("exp") { return false }
    if payload_doc.get_i64("exp") <= now { return false }
    if str.len(audience) > 0 {
        if !payload_doc.has_key("aud") { return false }
        if !str.eq(payload_doc.get_str("aud"), audience) { return false }
    }

    let secret = ring.resolve(kid, now)
    if str.len(secret) == 0 { return false }
    let signing_input = parts.get(0) + "." + parts.get(1)
    ct_eq(signature_b64(secret, signing_input), parts.get(2))
}
