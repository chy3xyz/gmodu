//! Ed25519-signed AI policy bundles for `ai.guard` distribution.
//!
//! Mirrors zmodu's signed policy rollout: a `Policy` (mode, `|`-separated
//! allow_tools, max_risk, expires_at) is serialized in a fixed field order by
//! `canonical_json`, signed with a 32-byte Ed25519 seed, and shipped with its
//! base64url signature and public key. `verify_policy` recomputes the canonical
//! form and checks both the canonical string and the signature, so tampering
//! with any field is rejected.

use std.str
use std.crypto
use std.enc
use std.json.{JsonBuilder, JsonDoc}

/// Guard configuration covered by the Ed25519 signature.
pub struct Policy {
    pub mode: str,
    pub allow_tools: str,
    pub max_risk: str,
    pub expires_at: i64,
}

/// A signed, self-describing policy bundle ready for distribution.
pub struct SignedPolicy {
    pub policy: Policy,
    pub signature_b64: str,
    pub pubkey_b64: str,
    pub canonical: str,
}

fn empty_signed() -> SignedPolicy {
    SignedPolicy {
        policy: Policy { mode: "", allow_tools: "", max_risk: "", expires_at: 0 },
        signature_b64: "",
        pubkey_b64: "",
        canonical: "",
    }
}

/// Stable canonical JSON with fixed field order; all escaping is done by `JsonBuilder`.
pub fn canonical_json(p: Policy) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("mode", p.mode)
    jb.kv_str("allow_tools", p.allow_tools)
    jb.kv_str("max_risk", p.max_risk)
    jb.kv_i64("expires_at", p.expires_at)
    jb.end_obj()
    jb.finish()
}

/// Signs `policy` with a 32-byte Ed25519 `seed`; returns empty fields on a bad seed.
pub fn sign_policy(take policy: Policy, seed: Bytes) -> SignedPolicy {
    if seed.len() != 32 { return empty_signed() }
    let canonical = canonical_json(policy)
    var msg = Bytes.new()
    msg.push_str(canonical)
    let pubkey = crypto.ed25519_public_key(seed)
    let sig = crypto.ed25519_sign(seed, msg)
    SignedPolicy {
        policy: policy,
        signature_b64: enc.base64url_encode_bytes(sig),
        pubkey_b64: enc.base64url_encode_bytes(pubkey),
        canonical: canonical,
    }
}

/// Recomputes canonical JSON and verifies the Ed25519 signature over it.
pub fn verify_policy(sp: SignedPolicy) -> bool {
    let expected = canonical_json(sp.policy)
    if !str.eq(sp.canonical, expected) { return false }
    let pubkey = enc.base64url_decode(sp.pubkey_b64)
    let sig = enc.base64url_decode(sp.signature_b64)
    if pubkey.len() != 32 || sig.len() != 64 { return false }
    var msg = Bytes.new()
    msg.push_str(expected)
    crypto.ed25519_verify(pubkey, msg, sig)
}

/// Serializes a signed bundle as a flat JSON document.
pub fn to_bundle_json(sp: SignedPolicy) -> str {
    let p = sp.policy
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("mode", p.mode)
    jb.kv_str("allow_tools", p.allow_tools)
    jb.kv_str("max_risk", p.max_risk)
    jb.kv_i64("expires_at", p.expires_at)
    jb.kv_str("signature_b64", sp.signature_b64)
    jb.kv_str("pubkey_b64", sp.pubkey_b64)
    jb.kv_str("canonical", sp.canonical)
    jb.end_obj()
    jb.finish()
}

/// Parses a bundle JSON document; malformed input yields empty fields (verify fails).
pub fn from_bundle_json(json: str) -> SignedPolicy {
    let doc = JsonDoc.parse(json)
    if !doc.is_valid() { return empty_signed() }
    if !doc.has_key("mode") || !doc.has_key("allow_tools") || !doc.has_key("max_risk") {
        return empty_signed()
    }
    if !doc.has_key("expires_at") || !doc.has_key("signature_b64") {
        return empty_signed()
    }
    if !doc.has_key("pubkey_b64") || !doc.has_key("canonical") {
        return empty_signed()
    }
    SignedPolicy {
        policy: Policy {
            mode: doc.get_str("mode"),
            allow_tools: doc.get_str("allow_tools"),
            max_risk: doc.get_str("max_risk"),
            expires_at: doc.get_i64("expires_at"),
        },
        signature_b64: doc.get_str("signature_b64"),
        pubkey_b64: doc.get_str("pubkey_b64"),
        canonical: doc.get_str("canonical"),
    }
}
