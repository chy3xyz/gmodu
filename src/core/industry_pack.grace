//! Industry Pack Manifest parsing, fail-closed precheck and install plan.
//!
//! A pack manifest declares the pack identity, required module flags, vocabulary
//! keys, AI deny topics and database tables. `parse_manifest` never panics on
//! malformed input: invalid JSON or missing required sections produce an empty
//! `code`, so `precheck` and `install_plan` stay fail-closed.

use std.json.{JsonDoc, JsonBuilder, validate as json_valid}
use std.str

const KIND_BOOL: i64 = 1
const KIND_INT: i64 = 2
const KIND_STR: i64 = 4
const KIND_ARR: i64 = 5
const KIND_OBJ: i64 = 6

/// Declarative Industry Pack descriptor extracted from a JSON manifest.
pub struct PackManifest {
    pub code: str,
    pub version: str,
    pub name: str,
    pub module_flags: StrVec,
    pub vocab_keys: StrVec,
    pub deny_topics: StrVec,
    pub required_tables: StrVec,
    pub raw_json: str,
}

/// Fail-closed preflight result; `findings` uses `fatal|pack_<reason>|detail`.
pub struct PrecheckReport {
    pub ok: bool,
    pub missing_tables: StrVec,
    pub missing_flags: StrVec,
    pub findings: StrVec,
}

fn copy_str(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s))
    sb.push_str(s)
    sb.finish()
}

fn contains_str(items: StrVec, needle: str) -> bool {
    var i: i64 = 0
    while i < items.len() {
        if str.eq(items.get(i), needle) { return true }
        i += 1
    }
    false
}

fn push_unique(mut out: StrVec, item: str) {
    if str.len(item) == 0 { return }
    if contains_str(out, item) { return }
    out.push(copy_str(item))
}

fn push_fatal(mut findings: StrVec, reason: str, detail: str) {
    findings.push("fatal|pack_" + reason + "|" + detail)
}

fn empty_manifest(raw: str) -> PackManifest {
    PackManifest {
        code: "",
        version: "",
        name: "",
        module_flags: StrVec.new(),
        vocab_keys: StrVec.new(),
        deny_topics: StrVec.new(),
        required_tables: StrVec.new(),
        raw_json: copy_str(raw),
    }
}

/// Pack codes start with `[a-z]` and contain only `[a-z0-9_]`, length 2..=32.
pub fn valid_pack_code(code: str) -> bool {
    let n = str.len(code)
    if n < 2 || n > 32 { return false }
    let first = str.byte_at(code, 0)
    if first < 97 || first > 122 { return false }
    var i: i64 = 1
    while i < n {
        let c = str.byte_at(code, i)
        if !((c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95) {
            return false
        }
        i += 1
    }
    true
}

fn read_str_array(doc: JsonDoc, path: str) -> StrVec {
    var out = StrVec.new()
    if doc.path_kind(path) != KIND_ARR { return out }
    let n = doc.path_len(path)
    var i: i64 = 0
    while i < n {
        let p = path + "." + str.from_i64(i)
        if doc.path_kind(p) == KIND_STR {
            push_unique(mut out, doc.get_path(p))
        }
        i += 1
    }
    out
}

fn parse_module_flags(doc: JsonDoc) -> StrVec {
    var flags = StrVec.new()
    let kind = doc.path_kind("module_flags")
    if kind == KIND_OBJ {
        let keys: StrVec = doc.path_keys("module_flags")
        var i: i64 = 0
        while i < keys.len() {
            let key = keys.get(i)
            let p = "module_flags." + key
            let vk = doc.path_kind(p)
            var enabled = false
            if vk == KIND_BOOL {
                enabled = doc.get_path_bool(p)
            } else if vk == KIND_STR {
                let low = str.to_lower(doc.get_path(p))
                enabled = str.eq(low, "true") || str.eq(low, "1") || str.eq(low, "on")
            } else if vk == KIND_INT {
                enabled = doc.get_path_i64(p) != 0
            }
            if enabled { push_unique(mut flags, key) }
            i += 1
        }
    } else if kind == KIND_ARR {
        let n = doc.path_len("module_flags")
        var i: i64 = 0
        while i < n {
            let p = "module_flags." + str.from_i64(i)
            if doc.path_kind(p) == KIND_STR {
                push_unique(mut flags, doc.get_path(p))
            }
            i += 1
        }
    }
    flags
}

fn parse_vocab_keys(doc: JsonDoc) -> StrVec {
    var keys = StrVec.new()
    if doc.path_kind("vocab") == KIND_OBJ {
        let langs: StrVec = doc.path_keys("vocab")
        var i: i64 = 0
        while i < langs.len() {
            let lang = langs.get(i)
            let p = "vocab." + lang
            let vk = doc.path_kind(p)
            if vk == KIND_OBJ {
                let words: StrVec = doc.path_keys(p)
                var j: i64 = 0
                while j < words.len() {
                    push_unique(mut keys, words.get(j))
                    j += 1
                }
            } else if vk == KIND_STR {
                push_unique(mut keys, lang)
            }
            i += 1
        }
    }
    let explicit = read_str_array(doc, "vocab_keys")
    var i: i64 = 0
    while i < explicit.len() {
        push_unique(mut keys, explicit.get(i))
        i += 1
    }
    keys
}

fn parse_deny_topics(doc: JsonDoc) -> StrVec {
    var topics = read_str_array(doc, "deny_topics")
    if topics.len() == 0 { topics = read_str_array(doc, "compliance.deny_topics") }
    if topics.len() == 0 { topics = read_str_array(doc, "ai.deny_topics") }
    topics
}

/// Parses a pack manifest; any invalid JSON or missing `code`/`version`/
/// `module_flags` section returns a manifest with `code = ""`.
pub fn parse_manifest(raw: str) -> PackManifest {
    if !json_valid(raw) { return empty_manifest(raw) }
    let doc = JsonDoc.parse(raw)
    if !doc.is_valid() || doc.root_kind() != KIND_OBJ { return empty_manifest(raw) }
    let code_kind = doc.path_kind("code")
    let ver_kind = doc.path_kind("version")
    let flags_kind = doc.path_kind("module_flags")
    if code_kind != KIND_STR || ver_kind != KIND_STR { return empty_manifest(raw) }
    if flags_kind != KIND_OBJ && flags_kind != KIND_ARR { return empty_manifest(raw) }

    let code = copy_str(doc.get_path("code"))
    if !valid_pack_code(code) { return empty_manifest(raw) }
    let version = copy_str(doc.get_path("version"))
    if str.len(version) == 0 { return empty_manifest(raw) }

    var name: str = ""
    if doc.path_kind("name") == KIND_STR {
        name = copy_str(doc.get_path("name"))
    } else if doc.path_kind("name") == KIND_OBJ {
        if doc.path_kind("name.zh") == KIND_STR {
            name = copy_str(doc.get_path("name.zh"))
        } else if doc.path_kind("name.en") == KIND_STR {
            name = copy_str(doc.get_path("name.en"))
        }
    }

    PackManifest {
        code: code,
        version: version,
        name: name,
        module_flags: parse_module_flags(doc),
        vocab_keys: parse_vocab_keys(doc),
        deny_topics: parse_deny_topics(doc),
        required_tables: read_str_array(doc, "required_tables"),
        raw_json: copy_str(raw),
    }
}

/// Verifies identity, guardrails, required tables and active module flags.
pub fn precheck(
    take manifest: PackManifest,
    take existing_tables: StrVec,
    take active_flags: StrVec,
) -> PrecheckReport {
    var findings = StrVec.new()
    var missing_tables = StrVec.new()
    var missing_flags = StrVec.new()

    if !valid_pack_code(manifest.code) {
        push_fatal(mut findings, "invalid_code", manifest.code)
    }
    if str.len(manifest.version) == 0 {
        push_fatal(mut findings, "missing_version", manifest.code)
    }
    if manifest.vocab_keys.len() == 0 {
        push_fatal(mut findings, "empty_vocab", manifest.code)
    }
    if manifest.deny_topics.len() == 0 {
        push_fatal(mut findings, "empty_deny_topics", manifest.code)
    }

    var i: i64 = 0
    while i < manifest.required_tables.len() {
        let table = manifest.required_tables.get(i)
        if !contains_str(existing_tables, table) {
            missing_tables.push(copy_str(table))
            push_fatal(mut findings, "missing_table", table)
        }
        i += 1
    }
    i = 0
    while i < manifest.module_flags.len() {
        let flag = manifest.module_flags.get(i)
        if !contains_str(active_flags, flag) {
            missing_flags.push(copy_str(flag))
            push_fatal(mut findings, "missing_flag", flag)
        }
        i += 1
    }

    PrecheckReport {
        ok: findings.len() == 0,
        missing_tables: missing_tables,
        missing_flags: missing_flags,
        findings: findings,
    }
}

/// Returns a stable JSON install plan only when every precheck passed.
pub fn install_plan(take manifest: PackManifest, take report: PrecheckReport) -> str {
    if !report.ok || !valid_pack_code(manifest.code) { return "" }
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("code", manifest.code)
    jb.kv_str("version", manifest.version)
    jb.kv_str("status", "ready")
    jb.key("flags")
    jb.begin_arr()
    var i: i64 = 0
    while i < manifest.module_flags.len() {
        jb.push_str(manifest.module_flags.get(i))
        i += 1
    }
    jb.end_arr()
    jb.key("tables")
    jb.begin_arr()
    i = 0
    while i < manifest.required_tables.len() {
        jb.push_str(manifest.required_tables.get(i))
        i += 1
    }
    jb.end_arr()
    jb.kv_i64("flags_count", manifest.module_flags.len())
    jb.kv_i64("tables_count", manifest.required_tables.len())
    jb.end_obj()
    jb.finish()
}

/// Serializes `PrecheckReport` into valid compact JSON.
pub fn report_json(take report: PrecheckReport) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", report.ok)
    jb.key("missing_tables")
    jb.begin_arr()
    var i: i64 = 0
    while i < report.missing_tables.len() {
        jb.push_str(report.missing_tables.get(i))
        i += 1
    }
    jb.end_arr()
    jb.key("missing_flags")
    jb.begin_arr()
    i = 0
    while i < report.missing_flags.len() {
        jb.push_str(report.missing_flags.get(i))
        i += 1
    }
    jb.end_arr()
    jb.key("findings")
    jb.begin_arr()
    i = 0
    while i < report.findings.len() {
        jb.push_str(report.findings.get(i))
        i += 1
    }
    jb.end_arr()
    jb.end_obj()
    jb.finish()
}
