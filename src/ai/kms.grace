//! Local KMS provider abstraction: environment entries and sealed manifests.
//!
//! Honest scope: this is a process-local secret admission and lookup layer, not
//! an external cloud KMS/HSM network protocol. `from_env_entries` scans
//! `<prefix><kid>=<secret>` entries and `from_sealed_manifest` parses
//! `kid|secret` lines (comments and blank lines ignored). Both admit only
//! `[a-zA-Z0-9_-]+` kids and secrets passing `core.secret.validate_secret(s, 32)`.
//! Validated material lives in a process-local vault keyed by
//! `(kind, source, kid)`; `active()` returns `kid|secret` for `ai.keyring`
//! rotation. `stats_json` exposes metadata only and never emits secret bytes.

use std.str
use std.collections.{Dict}
use std.json.{JsonBuilder}
use core.secret.{validate_secret}

pub const PROVIDER_ENV: str = "env"
pub const PROVIDER_SEALED: str = "sealed"
pub const ERR_UNKNOWN_KID: str = "kms_unknown_kid"
pub const ERR_WEAK_SECRET: str = "kms_weak_secret"

const ERR_DUPLICATE_KID: str = "kms_duplicate_kid"
const MIN_SECRET_LEN: i64 = 32

static mut g_kms_vault: Dict = 0
static mut g_kms_ready: bool = false
static mut g_kms_seq: i64 = 0

pub struct KmsProvider {
    pub kind: str,
    pub source: str,
    pub active_kid: str,
    pub loaded: i64,
    pub rejected: i64,
}

fn ensure_vault() {
    if !g_kms_ready {
        g_kms_vault = Dict.new()
        g_kms_ready = true
    }
}

fn slice_str(s: str, start: i64, end: i64) -> str {
    var sb = StringBuilder.new()
    sb.push_slice(s, start, end)
    sb.finish()
}

fn valid_kid(kid: str) -> bool {
    let n = str.len(kid)
    if n <= 0 || n > 128 { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(kid, i)
        if !((c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57)
            || c == 95 || c == 45) {
            return false
        }
        i += 1
    }
    true
}

fn vault_key(kind: str, source: str, kid: str) -> str {
    kind + "|" + source + "|" + kid
}

/// Admits one `(kid, secret)` pair into the vault, returning `""` on success
/// or a stable `kms_*` error code otherwise.
fn admit(kind: str, source: str, kid: str, material: str) -> str {
    if !valid_kid(kid) { return ERR_UNKNOWN_KID }
    if !validate_secret(material, MIN_SECRET_LEN) { return ERR_WEAK_SECRET }
    let key = vault_key(kind, source, kid)
    if g_kms_vault.contains(key) { return ERR_DUPLICATE_KID }
    g_kms_vault.set(key, material)
    ""
}

/// Scans `entries` for `<prefix><kid>=<secret>`; `source` records only `prefix`.
/// The first admitted key becomes `active_kid`; malformed, weak or duplicate
/// entries increment `rejected`.
pub fn from_env_entries(entries: StrVec, take prefix: str) -> KmsProvider {
    ensure_vault()
    let provider = KmsProvider {
        kind: PROVIDER_ENV,
        source: prefix,
        active_kid: "",
        loaded: 0,
        rejected: 0,
    }
    var p = provider
    let plen = str.len(prefix)
    var i: i64 = 0
    while i < entries.len() {
        let entry = entries.get(i)
        if plen > 0 && str.starts_with(entry, prefix) {
            let tail = slice_str(entry, plen, str.len(entry))
            let n = str.len(tail)
            var eq: i64 = -1
            var j: i64 = 0
            while j < n {
                if str.byte_at(tail, j) == 61 { eq = j; break }
                j += 1
            }
            if eq <= 0 {
                p.rejected += 1
            } else {
                let kid = slice_str(tail, 0, eq)
                let material = slice_str(tail, eq + 1, n)
                let err = admit(p.kind, p.source, kid, material)
                if str.eq(err, "") {
                    if str.len(p.active_kid) == 0 { p.active_kid = kid }
                    p.loaded += 1
                } else {
                    p.rejected += 1
                }
            }
        }
        i += 1
    }
    p
}

/// Parses a sealed manifest of `kid|secret` lines, ignoring blank lines and
/// `#` comments. `source` names the local manifest generation, never secrets.
/// The first admitted key becomes `active_kid`; bad lines increment `rejected`.
pub fn from_sealed_manifest(manifest: str) -> KmsProvider {
    ensure_vault()
    g_kms_seq += 1
    let source = "sealed_manifest#" + str.from_i64(g_kms_seq)
    var p = KmsProvider {
        kind: PROVIDER_SEALED,
        source: source,
        active_kid: "",
        loaded: 0,
        rejected: 0,
    }
    let lines = str.lines(manifest)
    var i: i64 = 0
    while i < lines.len() {
        let line = str.trim(lines.get(i))
        let n = str.len(line)
        if n > 0 && !str.starts_with(line, "#") {
            var bar: i64 = -1
            var j: i64 = 0
            while j < n {
                if str.byte_at(line, j) == 124 { bar = j; break }
                j += 1
            }
            if bar <= 0 {
                p.rejected += 1
            } else {
                let kid = slice_str(line, 0, bar)
                let material = slice_str(line, bar + 1, n)
                let err = admit(p.kind, p.source, kid, material)
                if str.eq(err, "") {
                    if str.len(p.active_kid) == 0 { p.active_kid = kid }
                    p.loaded += 1
                } else {
                    p.rejected += 1
                }
            }
        }
        i += 1
    }
    p
}

/// Returns the admitted secret for `kid`, or `""` for unknown/weak kids.
pub fn resolve(provider: KmsProvider, kid: str) -> str {
    if !valid_kid(kid) { return "" }
    if !g_kms_ready { return "" }
    let key = vault_key(provider.kind, provider.source, kid)
    if !g_kms_vault.contains(key) { return "" }
    let material = g_kms_vault.get(key)
    if !validate_secret(material, MIN_SECRET_LEN) { return "" }
    material
}

/// Returns `kid|secret` for the active key so `ai.keyring` can adopt it,
/// or `""` when no admitted key exists.
pub fn active(provider: KmsProvider) -> str {
    if str.len(provider.active_kid) == 0 { return "" }
    let material = resolve(provider, provider.active_kid)
    if str.len(material) == 0 { return "" }
    provider.active_kid + "|" + material
}

/// Emits redacted provider statistics (kind/source/active_kid/loaded/rejected).
pub fn stats_json(provider: KmsProvider) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("kind", provider.kind)
    jb.kv_str("source", provider.source)
    jb.kv_str("active_kid", provider.active_kid)
    jb.kv_i64("loaded", provider.loaded)
    jb.kv_i64("rejected", provider.rejected)
    jb.end_obj()
    jb.finish()
}
