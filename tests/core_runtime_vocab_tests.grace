// Offline tests for core.runtime_vocab (P3.1-3).

use std.json
use std.str
use core.error_codes
use core.runtime_vocab

fn copy_str(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s))
    sb.push_str(s)
    sb.finish()
}

fn entry(scope: str, key: str, text: str, locked: bool) -> runtime_vocab.VocabEntry {
    runtime_vocab.VocabEntry {
        scope: copy_str(scope),
        key: copy_str(key),
        text: copy_str(text),
        locked: locked,
    }
}

fn empty_overrides() -> Vec[runtime_vocab.VocabEntry] {
    Vec[runtime_vocab.VocabEntry].new()
}

fn has_finding(overlay: runtime_vocab.VocabOverlay, prefix: str) -> bool {
    var i = 0
    while i < overlay.findings.len() {
        if str.starts_with(overlay.findings.get(i), prefix) { return true }
        i += 1
    }
    false
}

fn has_key(keys: StrVec, wanted: str) -> bool {
    var i = 0
    while i < keys.len() {
        if str.eq(keys.get(i), wanted) { return true }
        i += 1
    }
    false
}

fn locked_count(entries: Vec[runtime_vocab.VocabEntry], scope: str) -> i64 {
    var n = 0
    var i = 0
    while i < entries.len() {
        if entries[i].locked && str.eq(entries[i].scope, scope) { n += 1 }
        i += 1
    }
    n
}

test "valid_scope accepts only the three declared scopes" {
    assert runtime_vocab.valid_scope(runtime_vocab.SCOPE_ADMIN)
    assert runtime_vocab.valid_scope(runtime_vocab.SCOPE_APP)
    assert runtime_vocab.valid_scope(runtime_vocab.SCOPE_PUBLIC)
    assert str.eq(runtime_vocab.SCOPE_ADMIN, "admin-api")
    assert str.eq(runtime_vocab.SCOPE_APP, "app-api")
    assert str.eq(runtime_vocab.SCOPE_PUBLIC, "public")
    assert !runtime_vocab.valid_scope("")
    assert !runtime_vocab.valid_scope("ADMIN")
    assert !runtime_vocab.valid_scope("admin")
    assert !runtime_vocab.valid_scope("public ")
    assert !runtime_vocab.valid_scope("admin-api\n")
    assert !runtime_vocab.valid_scope("web")
}

test "valid_key enforces lowercase [a-z0-9_.] and 1..=64 byte bounds" {
    assert runtime_vocab.valid_key("a")
    assert runtime_vocab.valid_key("a.b_c09")
    assert runtime_vocab.valid_key("crisis.block_text")
    assert runtime_vocab.valid_key("0")
    assert runtime_vocab.valid_key(str.repeat("k", 64))
    assert !runtime_vocab.valid_key("")
    assert !runtime_vocab.valid_key(str.repeat("k", 65))
    assert !runtime_vocab.valid_key("Upper")
    assert !runtime_vocab.valid_key("a-b")
    assert !runtime_vocab.valid_key("a/b")
    assert !runtime_vocab.valid_key("a b")
    assert !runtime_vocab.valid_key("a|b")
    assert !runtime_vocab.valid_key("a\n")
    assert !runtime_vocab.valid_key("é")
}

test "base_entries declares >=9 locked entries across all scopes plus unlocked UI labels" {
    let base = runtime_vocab.base_entries()
    assert base.len() >= 9

    var locked = 0
    var unlocked = 0
    var i = 0
    while i < base.len() {
        let e = base[i]
        assert runtime_vocab.valid_scope(e.scope)
        assert runtime_vocab.valid_key(e.key)
        assert str.len(e.text) > 0 && str.len(e.text) <= 512
        assert str.len(str.trim(e.text)) > 0
        if e.locked { locked += 1 } else { unlocked += 1 }
        i += 1
    }
    assert locked >= 9
    assert unlocked >= 3
    assert locked_count(base, runtime_vocab.SCOPE_ADMIN) >= 3
    assert locked_count(base, runtime_vocab.SCOPE_APP) >= 3
    assert locked_count(base, runtime_vocab.SCOPE_PUBLIC) >= 3

    assert str.len(runtime_vocab.lookup(
        runtime_vocab.apply_overlay(base, empty_overrides()),
        runtime_vocab.SCOPE_PUBLIC, "crisis.block_text")) > 0
    assert str.len(runtime_vocab.lookup(
        runtime_vocab.apply_overlay(runtime_vocab.base_entries(), empty_overrides()),
        runtime_vocab.SCOPE_PUBLIC, "privacy.redacted_notice")) > 0
    assert str.len(runtime_vocab.lookup(
        runtime_vocab.apply_overlay(runtime_vocab.base_entries(), empty_overrides()),
        runtime_vocab.SCOPE_PUBLIC, "guard.deny_topic_text")) > 0
}

test "empty overlay keeps base entries intact with ok=true and zero findings" {
    let base = runtime_vocab.base_entries()
    let base_len = base.len()
    let ov = runtime_vocab.apply_overlay(base, empty_overrides())
    assert ov.ok
    assert ov.findings.len() == 0
    assert ov.entries.len() == base_len
    assert str.eq(runtime_vocab.lookup(ov, runtime_vocab.SCOPE_PUBLIC, "ui.welcome"), "Welcome")
    assert str.eq(runtime_vocab.lookup(ov, runtime_vocab.SCOPE_APP, "ui.session_label"), "Session")
    assert str.eq(runtime_vocab.lookup(ov, runtime_vocab.SCOPE_ADMIN, "ui.console_title"),
        "Operations Console")
}

fn empty_entry_vec() -> Vec[runtime_vocab.VocabEntry] {
    var v = runtime_vocab.base_entries()
    v.clear()
    v
}

test "unlocked override replaces text, applies last-wins and leaves locked entries untouched" {
    let base_len = runtime_vocab.base_entries().len()
    let before = runtime_vocab.lookup(
        runtime_vocab.apply_overlay(runtime_vocab.base_entries(), empty_overrides()),
        runtime_vocab.SCOPE_PUBLIC, "crisis.block_text")
    var ov_list = empty_entry_vec()
    ov_list.push(entry(runtime_vocab.SCOPE_PUBLIC, "ui.welcome", "Hello frontend", false))
    ov_list.push(entry(runtime_vocab.SCOPE_APP, "ui.custom_label", "Custom label", false))

    let first = runtime_vocab.apply_overlay(runtime_vocab.base_entries(), ov_list)
    assert first.ok
    assert first.findings.len() == 0
    assert first.entries.len() == base_len + 1
    assert str.eq(runtime_vocab.lookup(first, runtime_vocab.SCOPE_PUBLIC, "ui.welcome"),
        "Hello frontend")
    assert str.eq(runtime_vocab.lookup(first, runtime_vocab.SCOPE_APP, "ui.custom_label"),
        "Custom label")
    assert str.eq(runtime_vocab.lookup(first, runtime_vocab.SCOPE_PUBLIC, "crisis.block_text"),
        before)

    var second_list = empty_entry_vec()
    second_list.push(entry(runtime_vocab.SCOPE_PUBLIC, "ui.welcome", "Hello again", false))
    let ov = runtime_vocab.apply_overlay(first.entries, second_list)
    assert ov.ok
    assert ov.findings.len() == 0
    assert ov.entries.len() == base_len + 1
    assert str.eq(runtime_vocab.lookup(ov, runtime_vocab.SCOPE_PUBLIC, "ui.welcome"),
        "Hello again")
    assert str.eq(runtime_vocab.lookup(ov, runtime_vocab.SCOPE_PUBLIC, "crisis.block_text"),
        before)
}

test "locked crisis, privacy and deny-topic overrides are rejected without text leakage" {
    let base = runtime_vocab.base_entries()
    let orig_crisis = runtime_vocab.lookup(
        runtime_vocab.apply_overlay(runtime_vocab.base_entries(), empty_overrides()),
        runtime_vocab.SCOPE_PUBLIC, "crisis.block_text")
    var ov_list = empty_entry_vec()
    ov_list.push(entry(runtime_vocab.SCOPE_PUBLIC, "crisis.block_text",
        "OVERRIDE-CRISIS-SECRET", false))
    ov_list.push(entry(runtime_vocab.SCOPE_APP, "crisis.escalation_text",
        "OVERRIDE-ESCALATION-SECRET", false))
    ov_list.push(entry(runtime_vocab.SCOPE_ADMIN, "crisis.audit_text",
        "OVERRIDE-AUDIT-SECRET", false))
    ov_list.push(entry(runtime_vocab.SCOPE_PUBLIC, "privacy.redacted_notice",
        "OVERRIDE-PRIVACY-SECRET", false))
    ov_list.push(entry(runtime_vocab.SCOPE_PUBLIC, "guard.deny_topic_text",
        "OVERRIDE-DENY-SECRET", false))

    let ov = runtime_vocab.apply_overlay(base, ov_list)
    assert !ov.ok
    assert ov.findings.len() == 5
    assert has_finding(ov, "fatal|vocab_locked_override|crisis.block_text")
    assert has_finding(ov, "fatal|vocab_locked_override|privacy.redacted_notice")
    assert has_finding(ov, "fatal|vocab_locked_override|guard.deny_topic_text")
    assert str.eq(runtime_vocab.lookup(ov, runtime_vocab.SCOPE_PUBLIC, "crisis.block_text"),
        orig_crisis)
    let raw_report = runtime_vocab.report_json(ov)
    assert !str.contains(raw_report, "OVERRIDE-CRISIS-SECRET")
    assert !str.contains(raw_report, "OVERRIDE-PRIVACY-SECRET")
    assert !str.contains(raw_report, "OVERRIDE-DENY-SECRET")
}

test "invalid scope, invalid key and invalid text fail closed with fixed labels" {
    var ov_list = empty_entry_vec()
    ov_list.push(entry("web", "ui.welcome", "Replaced", false))
    ov_list.push(entry(runtime_vocab.SCOPE_PUBLIC, "Bad-Key", "Replaced", false))
    ov_list.push(entry(runtime_vocab.SCOPE_PUBLIC, "ui.welcome", "   ", false))

    let ov = runtime_vocab.apply_overlay(runtime_vocab.base_entries(), ov_list)
    assert !ov.ok
    assert ov.findings.len() == 3
    assert has_finding(ov, "fatal|vocab_invalid_key|invalid_scope")
    assert has_finding(ov, "fatal|vocab_invalid_key|invalid_key")
    assert has_finding(ov, "fatal|vocab_invalid_key|invalid_text")
    assert str.eq(runtime_vocab.lookup(ov, runtime_vocab.SCOPE_PUBLIC, "ui.welcome"), "Welcome")
    var i = 0
    while i < ov.findings.len() {
        assert !str.contains(ov.findings.get(i), "Bad-Key")
        assert !str.contains(ov.findings.get(i), "Replaced")
        i += 1
    }
}

test "duplicate override (scope,key) is rejected while first override wins" {
    var ov_list = empty_entry_vec()
    ov_list.push(entry(runtime_vocab.SCOPE_PUBLIC, "ui.theme", "dark", false))
    ov_list.push(entry(runtime_vocab.SCOPE_PUBLIC, "ui.theme", "light", false))

    let ov = runtime_vocab.apply_overlay(runtime_vocab.base_entries(), ov_list)
    assert !ov.ok
    assert ov.findings.len() == 1
    assert has_finding(ov, "fatal|vocab_invalid_key|duplicate_override")
    assert str.eq(runtime_vocab.lookup(ov, runtime_vocab.SCOPE_PUBLIC, "ui.theme"), "dark")
}

test "same key is isolated across scopes" {
    var ov_list = empty_entry_vec()
    ov_list.push(entry(runtime_vocab.SCOPE_PUBLIC, "ui.title", "Public title", false))
    ov_list.push(entry(runtime_vocab.SCOPE_APP, "ui.title", "App title", false))
    ov_list.push(entry(runtime_vocab.SCOPE_ADMIN, "ui.title", "Admin title", false))

    let ov = runtime_vocab.apply_overlay(runtime_vocab.base_entries(), ov_list)
    assert ov.ok
    assert ov.findings.len() == 0
    assert str.eq(runtime_vocab.lookup(ov, runtime_vocab.SCOPE_PUBLIC, "ui.title"),
        "Public title")
    assert str.eq(runtime_vocab.lookup(ov, runtime_vocab.SCOPE_APP, "ui.title"), "App title")
    assert str.eq(runtime_vocab.lookup(ov, runtime_vocab.SCOPE_ADMIN, "ui.title"),
        "Admin title")
}

test "lookup returns exact text on hit and empty string on miss or invalid input" {
    let ov = runtime_vocab.apply_overlay(runtime_vocab.base_entries(), empty_overrides())
    assert str.len(runtime_vocab.lookup(ov, runtime_vocab.SCOPE_PUBLIC, "crisis.block_text")) > 0
    assert str.eq(runtime_vocab.lookup(ov, runtime_vocab.SCOPE_PUBLIC, "ui.missing"), "")
    assert str.eq(runtime_vocab.lookup(ov, "invalid", "ui.welcome"), "")
    assert str.eq(runtime_vocab.lookup(ov, runtime_vocab.SCOPE_PUBLIC, "Bad-Key"), "")
    assert str.eq(runtime_vocab.lookup(ov, runtime_vocab.SCOPE_APP, "ui.welcome"), "")
    assert str.eq(runtime_vocab.lookup(ov, runtime_vocab.SCOPE_PUBLIC, "CRISIS.block_text"), "")
}

test "scope_keys returns declaration-ordered keys per scope and empty for invalid scope" {
    let ov = runtime_vocab.apply_overlay(runtime_vocab.base_entries(), empty_overrides())
    let pub_keys = runtime_vocab.scope_keys(ov, runtime_vocab.SCOPE_PUBLIC)
    let app_keys = runtime_vocab.scope_keys(ov, runtime_vocab.SCOPE_APP)
    let admin_keys = runtime_vocab.scope_keys(ov, runtime_vocab.SCOPE_ADMIN)
    assert pub_keys.len() == 4
    assert app_keys.len() == 4
    assert admin_keys.len() == 4
    assert str.eq(pub_keys.get(0), "crisis.block_text")
    assert has_key(pub_keys, "privacy.redacted_notice")
    assert has_key(pub_keys, "guard.deny_topic_text")
    assert has_key(pub_keys, "ui.welcome")
    assert has_key(app_keys, "crisis.escalation_text")
    assert has_key(app_keys, "ui.session_label")
    assert has_key(admin_keys, "guard.deny_topic_audit")
    assert has_key(admin_keys, "ui.console_title")
    assert runtime_vocab.scope_keys(ov, "").len() == 0
    assert runtime_vocab.scope_keys(ov, "unknown").len() == 0
}

test "report_json emits valid redacted counts only, never vocab text or keys" {
    var ov_list = empty_entry_vec()
    ov_list.push(entry(runtime_vocab.SCOPE_PUBLIC, "ui.welcome", "UNIQUE-OVERRIDE-TEXT-9", false))
    ov_list.push(entry(runtime_vocab.SCOPE_PUBLIC, "crisis.block_text", "FORBIDDEN-TEXT-9", false))
    let ov = runtime_vocab.apply_overlay(runtime_vocab.base_entries(), ov_list)
    assert !ov.ok
    let entry_count = ov.entries.len()
    let raw = runtime_vocab.report_json(ov)
    assert json.validate(raw)
    assert str.contains(raw, "\"ok\":false")
    assert str.contains(raw, "\"entry_count\":" + str.from_i64(entry_count))
    assert str.contains(raw, "\"override_count\":3")
    assert str.contains(raw, "\"findings\":1")
    assert !str.contains(raw, "UNIQUE-OVERRIDE-TEXT-9")
    assert !str.contains(raw, "FORBIDDEN-TEXT-9")
    assert !str.contains(raw, "crisis.block_text")
    assert !str.contains(raw, "privacy.redacted_notice")
    assert !str.contains(raw, "ui.welcome")
    assert !str.contains(raw, "Please contact")
    assert !str.contains(raw, "fatal|")

    let clean = runtime_vocab.report_json(
        runtime_vocab.apply_overlay(runtime_vocab.base_entries(), empty_overrides()))
    assert json.validate(clean)
    assert str.contains(clean, "\"ok\":true")
    assert str.contains(clean, "\"findings\":0")
    assert !str.contains(clean, "ui.session_label")
}

test "error codes are registered and redacted in the shared catalog" {
    assert error_codes.valid_code(runtime_vocab.ERR_VOCAB_KEY)
    assert error_codes.valid_code(runtime_vocab.ERR_VOCAB_LOCKED)
    assert error_codes.is_redacted(runtime_vocab.ERR_VOCAB_KEY)
    assert error_codes.is_redacted(runtime_vocab.ERR_VOCAB_LOCKED)
    assert error_codes.http_status(runtime_vocab.ERR_VOCAB_KEY) == 400
    assert error_codes.http_status(runtime_vocab.ERR_VOCAB_LOCKED) == 403
}

test "overrides beyond the 256 bound fail closed without truncating acceptance" {
    var ov_list = empty_entry_vec()
    var i = 0
    while i < 260 {
        ov_list.push(entry(runtime_vocab.SCOPE_PUBLIC,
            str.concat("ui.k", str.from_i64(i)), "Bounded text", false))
        i += 1
    }
    let ov = runtime_vocab.apply_overlay(runtime_vocab.base_entries(), ov_list)
    assert !ov.ok
    assert has_finding(ov, "fatal|vocab_invalid_key|too_many_overrides")
    assert str.eq(runtime_vocab.lookup(ov, runtime_vocab.SCOPE_PUBLIC, "ui.k0"), "Bounded text")
    assert str.eq(runtime_vocab.lookup(ov, runtime_vocab.SCOPE_PUBLIC, "ui.k259"), "")
    assert json.validate(runtime_vocab.report_json(ov))
}
