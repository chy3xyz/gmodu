//! Read-only, tenant-isolated `EntitySpec` generation from SQL DDL.
//!
//! FDE delivery derives a model-visible column allowlist from schema DDL:
//! sensitive columns (credentials, tokens, secrets, hashes, PII) are excluded
//! from `readable` and never enter the agent's read-only tool binding. The
//! binding is always fail-closed `.shadow` with `max_risk = "read"`.

use std.str
use std.json.{JsonBuilder}

/// Model-visible view over one table plus its fail-closed agent binding.
pub struct EntitySpec {
    pub table: str,
    pub columns: StrVec,
    pub readable: StrVec,
    pub sensitive: StrVec,
    pub tenant_col: str,
    pub agent_mode: str,
    pub allow_tools: str,
}

fn copy_str(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s))
    sb.push_str(s)
    sb.finish()
}

fn is_ident_char(c: i64) -> bool {
    (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95
}

/// Matches sensitive column names case-insensitively by substring.
pub fn is_sensitive_col(name: str) -> bool {
    let low = str.to_lower(name)
    str.contains(low, "password") || str.contains(low, "passwd")
        || str.contains(low, "secret") || str.contains(low, "token")
        || str.contains(low, "api_key") || str.contains(low, "apikey")
        || str.contains(low, "private_key") || str.contains(low, "ssn")
        || str.contains(low, "credential") || str.contains(low, "hash")
        || str.contains(low, "access_key") || str.contains(low, "auth_key")
}

/// Matches tenant discriminator column names case-insensitively.
pub fn is_tenant_col(name: str) -> bool {
    let low = str.to_lower(name)
    str.contains(low, "tenant") || str.contains(low, "org_id")
        || str.contains(low, "workspace_id")
}

/// Builds the read-only EntitySpec for `table` and its `cols`.
pub fn build_entity_spec(table: str, cols: StrVec) -> EntitySpec {
    var columns = StrVec.new()
    var readable = StrVec.new()
    var sensitive = StrVec.new()
    var tenant_col: str = ""
    var i: i64 = 0
    while i < cols.len() {
        let col = copy_str(cols.get(i))
        columns.push(col)
        if is_sensitive_col(col) {
            sensitive.push(copy_str(col))
        } else {
            readable.push(copy_str(col))
        }
        if str.len(tenant_col) == 0 && is_tenant_col(col) {
            tenant_col = copy_str(col)
        }
        i += 1
    }
    EntitySpec {
        table: copy_str(table),
        columns: columns,
        readable: readable,
        sensitive: sensitive,
        tenant_col: tenant_col,
        agent_mode: "shadow",
        allow_tools: "read:" + copy_str(table),
    }
}

/// Serializes the stable EntitySpec JSON used by FDE manifests.
pub fn spec_json(spec: EntitySpec) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("table", spec.table)
    jb.key("readable_columns")
    jb.begin_arr()
    var i: i64 = 0
    while i < spec.readable.len() {
        jb.push_str(spec.readable.get(i))
        i += 1
    }
    jb.end_arr()
    jb.key("sensitive_excluded")
    jb.begin_arr()
    i = 0
    while i < spec.sensitive.len() {
        jb.push_str(spec.sensitive.get(i))
        i += 1
    }
    jb.end_arr()
    jb.kv_str("tenant_col", spec.tenant_col)
    jb.kv_str("agent_mode", spec.agent_mode)
    jb.kv_str("allow_tools", spec.allow_tools)
    jb.end_obj()
    jb.finish()
}

/// Serializes the fail-closed agent binding for the EntitySpec.
pub fn agent_binding_json(spec: EntitySpec) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("mode", spec.agent_mode)
    jb.kv_str("allow_tools", spec.allow_tools)
    jb.kv_str("tenant_scope", spec.tenant_col)
    jb.kv_str("max_risk", "read")
    jb.end_obj()
    jb.finish()
}

/// Extracts the leading identifier token from a DDL fragment.
fn first_token(s: str) -> str {
    let t = str.trim(s)
    var start: i64 = 0
    while start < str.len(t) {
        let c = str.byte_at(t, start)
        if c == 34 || c == 96 || c == 91 || c == 32 || c == 9 || c == 10 || c == 13 {
            start += 1
        } else {
            break
        }
    }
    var end: i64 = start
    while end < str.len(t) {
        let c = str.byte_at(t, end)
        if c == 34 || c == 96 || c == 93 || c == 32 || c == 9 || c == 10 || c == 13
            || c == 44 || c == 40 || c == 41 || c == 59 {
            break
        }
        end += 1
    }
    var sb = StringBuilder.new()
    sb.push_slice(t, start, end)
    sb.finish()
}

/// Sanitizes a DDL table identifier to `[a-z0-9_]` with a safe leading byte.
fn clean_table_name(raw: str) -> str {
    let s = str.to_lower(raw)
    var sb = StringBuilder.new()
    var i: i64 = 0
    while i < str.len(s) {
        let c = str.byte_at(s, i)
        if is_ident_char(c) {
            sb.push_byte(c)
        } else {
            sb.push_byte(95)
        }
        i += 1
    }
    let cleaned = sb.finish()
    if str.len(cleaned) == 0 { return "" }
    let c0 = str.byte_at(cleaned, 0)
    if (c0 >= 48 && c0 <= 57) || c0 == 95 { return "t" + cleaned }
    cleaned
}

/// Extracts sanitized, deduplicated table names from `CREATE TABLE` statements.
pub fn parse_schema_tables(sql: str) -> StrVec {
    var tables = StrVec.new()
    let low = str.to_lower(sql)
    let chunks = str.split(low, "create table")
    var i: i64 = 1
    while i < chunks.len() {
        let chunk = chunks.get(i)
        let paren = str.split(chunk, "(")
        if paren.len() < 2 { i += 1; continue }
        let head = str.trim(paren.get(0))
        let head_words = str.split(head, " ")
        var tname: str = ""
        var w: i64 = 0
        while w < head_words.len() {
            let word = str.trim(head_words.get(w))
            if str.len(word) == 0 || str.eq(word, "if") || str.eq(word, "not")
                || str.eq(word, "exists") {
                w += 1
                continue
            }
            tname = clean_table_name(first_token(word))
            break
        }
        if str.len(tname) == 0 { i += 1; continue }

        var dup = false
        var k: i64 = 0
        while k < tables.len() {
            if str.eq(tables.get(k), tname) { dup = true }
            k += 1
        }
        if !dup { tables.push(tname) }
        i += 1
    }
    tables
}
