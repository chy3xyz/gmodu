//! Multi-frontend runtime vocabulary overlays (P3.1-3).
//!
//! A deterministic, pure value layer over locked crisis, privacy and deny-topic
//! vocabulary plus unlocked UI labels. Frontend overlays may only replace
//! unlocked entries; locked entries are never mutated and every rejection emits
//! a `fatal|...` finding with a registered `core.error_codes` code. Reports are
//! redacted: no vocabulary text and no keys are ever serialized.
//!
//! No IO, no `static mut`, bounded loops only; imports are `std.str`,
//! `std.json` and `core.error_codes` (core layer contract).

use std.str
use std.json.{JsonBuilder, validate as json_valid}
use core.error_codes

pub const SCOPE_ADMIN: str = "admin-api"
pub const SCOPE_APP: str = "app-api"
pub const SCOPE_PUBLIC: str = "public"
pub const ERR_VOCAB_KEY: str = "vocab_invalid_key"
pub const ERR_VOCAB_LOCKED: str = "vocab_locked_override"

const FATAL_PREFIX: str = "fatal|"
const FIND_INVALID_SCOPE: str = "invalid_scope"
const FIND_INVALID_KEY: str = "invalid_key"
const FIND_INVALID_TEXT: str = "invalid_text"
const FIND_TOO_MANY: str = "too_many_overrides"
const FIND_DUPLICATE: str = "duplicate_override"

const MAX_KEY_LEN: i64 = 64
const MAX_TEXT_LEN: i64 = 512
const MAX_BASE_ENTRIES: i64 = 64
const MAX_OVERRIDES: i64 = 256
const MAX_ENTRIES: i64 = 320
const MAX_FINDINGS: i64 = 32

pub struct VocabEntry {
    pub scope: str,
    pub key: str,
    pub text: str,
    pub locked: bool,
}

pub struct VocabOverlay {
    pub ok: bool,
    pub entries: Vec[VocabEntry],
    pub findings: StrVec,
}

/// Only the three declared frontend scopes are accepted.
pub fn valid_scope(scope: str) -> bool {
    str.eq(scope, SCOPE_ADMIN) || str.eq(scope, SCOPE_APP) || str.eq(scope, SCOPE_PUBLIC)
}

/// Lowercase `[a-z0-9_.]`, bounded to 1..=64 bytes.
pub fn valid_key(key: str) -> bool {
    let n = str.len(key)
    if n < 1 || n > MAX_KEY_LEN { return false }
    var i = 0
    while i < n {
        let c = str.byte_at(key, i)
        let lower = c >= 97 && c <= 122
        let digit = c >= 48 && c <= 57
        if !lower && !digit && c != 46 && c != 95 { return false }
        i += 1
    }
    true
}

/// Non-empty, non-blank text bounded to `MAX_TEXT_LEN` bytes.
fn valid_text(text: str) -> bool {
    let n = str.len(text)
    n > 0 && n <= MAX_TEXT_LEN && str.len(str.trim(text)) > 0
}

fn fatal(code: str, detail: str) -> str {
    if !error_codes.valid_code(code) {
        return str.concat(FATAL_PREFIX, "vocab_invalid_key|invalid_code")
    }
    str.concat(str.concat(FATAL_PREFIX, code), str.concat("|", detail))
}

fn push_finding(mut findings: StrVec, take msg: str) {
    if findings.len() < MAX_FINDINGS { findings.push(msg) }
}

fn entry_of(entries: Vec[VocabEntry], scope: str, key: str) -> i64 {
    let n = entries.len()
    let cap = if n < MAX_ENTRIES { n } else { MAX_ENTRIES }
    var i = 0
    while i < cap {
        if str.eq(entries[i].scope, scope) && str.eq(entries[i].key, key) { return i }
        i += 1
    }
    -1
}

fn last_override_of(entries: Vec[VocabEntry], scope: str, key: str) -> i64 {
    let n = entries.len()
    let cap = if n < MAX_OVERRIDES { n } else { MAX_OVERRIDES }
    var found = -1
    var i = 0
    while i < cap {
        if str.eq(entries[i].scope, scope) && str.eq(entries[i].key, key) {
            found = i
        }
        i += 1
    }
    found
}

fn contains_str(items: StrVec, wanted: str) -> bool {
    let n = items.len()
    let cap = if n < MAX_OVERRIDES { n } else { MAX_OVERRIDES }
    var i = 0
    while i < cap {
        if str.eq(items.get(i), wanted) { return true }
        i += 1
    }
    false
}

fn copy_text(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s))
    sb.push_str(s)
    sb.finish()
}

/// 12 declared base entries (9 locked, 3 unlocked) spanning all three scopes.
/// Locked keys cover crisis intervention, privacy/redaction and deny-topics.
pub fn base_entries() -> Vec[VocabEntry] {
    var out = Vec[VocabEntry].new()
    out.push(VocabEntry {
        scope: SCOPE_PUBLIC, key: "crisis.block_text", locked: true,
        text: "Please contact a local emergency service or a trusted person now; automated crisis support is unavailable.",
    })
    out.push(VocabEntry {
        scope: SCOPE_PUBLIC, key: "privacy.redacted_notice", locked: true,
        text: "Sensitive content was redacted before display.",
    })
    out.push(VocabEntry {
        scope: SCOPE_PUBLIC, key: "guard.deny_topic_text", locked: true,
        text: "This topic is outside the supported scope and cannot be answered.",
    })
    out.push(VocabEntry {
        scope: SCOPE_APP, key: "crisis.escalation_text", locked: true,
        text: "Crisis detected. Automated follow-up is paused pending human review.",
    })
    out.push(VocabEntry {
        scope: SCOPE_APP, key: "privacy.tenant_notice", locked: true,
        text: "Tenant-isolated records are never shared across workspaces.",
    })
    out.push(VocabEntry {
        scope: SCOPE_APP, key: "guard.deny_topic_detail", locked: true,
        text: "Unsupported requests are denied before model prompt assembly.",
    })
    out.push(VocabEntry {
        scope: SCOPE_ADMIN, key: "crisis.audit_text", locked: true,
        text: "Crisis escalation recorded with redacted identifiers for human review.",
    })
    out.push(VocabEntry {
        scope: SCOPE_ADMIN, key: "privacy.export_notice", locked: true,
        text: "Exports contain aggregate counts only; credentials and personal data are stripped.",
    })
    out.push(VocabEntry {
        scope: SCOPE_ADMIN, key: "guard.deny_topic_audit", locked: true,
        text: "Denied topics are logged as rule IDs without echoing user text.",
    })
    out.push(VocabEntry {
        scope: SCOPE_PUBLIC, key: "ui.welcome", locked: false,
        text: "Welcome",
    })
    out.push(VocabEntry {
        scope: SCOPE_APP, key: "ui.session_label", locked: false,
        text: "Session",
    })
    out.push(VocabEntry {
        scope: SCOPE_ADMIN, key: "ui.console_title", locked: false,
        text: "Operations Console",
    })
    out
}

/// Fail-closed overlay application. Any invalid scope/key/text, duplicate
/// override key or locked-base override sets `ok=false` and emits a redacted
/// `fatal|...` finding. Findings carry error codes and valid key names only,
/// never vocabulary text values.
// @fail_closed
// @redact
pub fn apply_overlay(take base: Vec[VocabEntry], take overrides: Vec[VocabEntry]) -> VocabOverlay {
    // redact: findings carry codes and valid key names only, never vocabulary text.
    var ok = true
    var findings = StrVec.new()
    var accepted = Vec[VocabEntry].new()

    let base_n = base.len()
    let base_cap = if base_n < MAX_BASE_ENTRIES { base_n } else { MAX_BASE_ENTRIES }
    if base_n > MAX_BASE_ENTRIES {
        ok = false
        push_finding(mut findings, fatal(ERR_VOCAB_KEY, FIND_TOO_MANY))
    }

    let ov_n = overrides.len()
    let ov_cap = if ov_n < MAX_OVERRIDES { ov_n } else { MAX_OVERRIDES }
    if ov_n > MAX_OVERRIDES {
        ok = false
        push_finding(mut findings, fatal(ERR_VOCAB_KEY, FIND_TOO_MANY))
    }

    var seen = StrVec.new()
    var j = 0
    while j < ov_cap {
        if !valid_scope(overrides[j].scope) {
            ok = false
            push_finding(mut findings, fatal(ERR_VOCAB_KEY, FIND_INVALID_SCOPE))
            j += 1
            continue
        }
        if !valid_key(overrides[j].key) {
            ok = false
            push_finding(mut findings, fatal(ERR_VOCAB_KEY, FIND_INVALID_KEY))
            j += 1
            continue
        }
        if !valid_text(overrides[j].text) {
            ok = false
            push_finding(mut findings, fatal(ERR_VOCAB_KEY, FIND_INVALID_TEXT))
            j += 1
            continue
        }
        let base_idx = entry_of(base, overrides[j].scope, overrides[j].key)
        if base_idx >= 0 && base[base_idx].locked {
            ok = false
            push_finding(mut findings, fatal(ERR_VOCAB_LOCKED, overrides[j].key))
            j += 1
            continue
        }
        let tag = str.concat(str.concat(overrides[j].scope, "|"), overrides[j].key)
        if contains_str(seen, tag) {
            ok = false
            push_finding(mut findings, fatal(ERR_VOCAB_KEY, FIND_DUPLICATE))
            j += 1
            continue
        }
        seen.push(tag)
        accepted.push(VocabEntry {
            scope: copy_text(overrides[j].scope),
            key: copy_text(overrides[j].key),
            text: copy_text(overrides[j].text),
            locked: false,
        })
        j += 1
    }

    // Build the result without mutating any element of `base` or `accepted`.
    var out = Vec[VocabEntry].new()
    var i = 0
    while i < base_cap {
        let e = base[i]
        let ov_idx = last_override_of(accepted, e.scope, e.key)
        var use_text = copy_text(e.text)
        if !e.locked && ov_idx >= 0 {
            use_text = copy_text(accepted[ov_idx].text)
        }
        out.push(VocabEntry {
            scope: copy_text(e.scope),
            key: copy_text(e.key),
            text: use_text,
            locked: e.locked,
        })
        i += 1
    }
    j = 0
    while j < accepted.len() {
        let a = accepted[j]
        if entry_of(base, a.scope, a.key) < 0 {
            out.push(VocabEntry {
                scope: copy_text(a.scope),
                key: copy_text(a.key),
                text: copy_text(a.text),
                locked: false,
            })
        }
        j += 1
    }
    VocabOverlay { ok: ok, entries: out, findings: findings }
}

/// Exact-match lookup; returns `""` on a miss or invalid scope/key.
pub fn lookup(overlay: VocabOverlay, scope: str, key: str) -> str {
    if !valid_scope(scope) || !valid_key(key) { return "" }
    let idx = entry_of(overlay.entries, scope, key)
    if idx < 0 { return "" }
    copy_text(overlay.entries[idx].text)
}

/// Declaration-ordered keys for one scope; empty on an invalid scope.
pub fn scope_keys(overlay: VocabOverlay, scope: str) -> StrVec {
    var out = StrVec.new()
    if !valid_scope(scope) { return out }
    let n = overlay.entries.len()
    let cap = if n < MAX_ENTRIES { n } else { MAX_ENTRIES }
    var i = 0
    while i < cap {
        if str.eq(overlay.entries[i].scope, scope) {
            out.push(copy_text(overlay.entries[i].key))
        }
        i += 1
    }
    out
}

/// Redacted JSON summary: counts and `ok` only, validated with `std.json.validate`.
/// Never emits vocabulary text or keys; `override_count` is the number of
/// unlocked (override-eligible) entries.
// @redact
pub fn report_json(take overlay: VocabOverlay) -> str {
    let n = overlay.entries.len()
    let cap = if n < MAX_ENTRIES { n } else { MAX_ENTRIES }
    var unlocked = 0
    var i = 0
    while i < cap {
        if !overlay.entries[i].locked { unlocked += 1 }
        i += 1
    }
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", overlay.ok)
    jb.kv_i64("entry_count", cap)
    jb.kv_i64("override_count", unlocked)
    jb.kv_i64("findings", overlay.findings.len())
    jb.end_obj()
    let out = jb.finish()
    if json_valid(out) { out } else { "{}" }
}
