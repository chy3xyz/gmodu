//! Dialect-neutral pure value helpers for SQL identifier and placeholder rendering.
//!
//! Pure value only: no IO, no network, no `static mut`. All SQL text is built
//! with `StringBuilder.push_str` statements (never keyword literal + `+`).
//! Canonical dialect names are lowercase and matched exactly; fail closed on
//! any unknown dialect, invalid identifier or non-positive placeholder index.

use std.str
use std.json.{JsonBuilder}
use data.repository

pub const DIALECT_POSTGRES: str = "postgres"
pub const DIALECT_SQLITE: str = "sqlite"

pub struct Dialect {
    pub name: str,        // "postgres" | "sqlite", "" on invalid
    pub placeholder: str, // "$" for postgres, "?" for sqlite
}

fn valid_d(d: Dialect) -> bool {
    if str.eq(d.name, DIALECT_POSTGRES) { return str.eq(d.placeholder, "$$") }
    if str.eq(d.name, DIALECT_SQLITE) { return str.eq(d.placeholder, "?") }
    false
}

/// Returns true iff `name` is a canonical supported dialect name.
pub fn valid_dialect(name: str) -> bool {
    str.eq(name, DIALECT_POSTGRES) || str.eq(name, DIALECT_SQLITE)
}

/// Returns the canonical dialect value for `name`, or an empty Dialect.
pub fn for_name(name: str) -> Dialect {
    if str.eq(name, DIALECT_POSTGRES) {
        return Dialect { name: DIALECT_POSTGRES, placeholder: "$$" }
    }
    if str.eq(name, DIALECT_SQLITE) {
        return Dialect { name: DIALECT_SQLITE, placeholder: "?" }
    }
    Dialect { name: "", placeholder: "" }
}

/// Full SQL keyword blacklist (case-insensitive via caller upper-casing).
/// Bounded, static list; no dynamic SQL text is assembled here.
fn is_sql_keyword(word: str) -> bool {
    var words = StrVec.new()
    words.push("SELECT")
    words.push("INSERT")
    words.push("UPDATE")
    words.push("DELETE")
    words.push("DROP")
    words.push("ALTER")
    words.push("CREATE")
    words.push("TRUNCATE")
    words.push("UNION")
    words.push("OR")
    words.push("AND")
    words.push("NOT")
    words.push("NULL")
    words.push("IS")
    words.push("IN")
    words.push("LIKE")
    words.push("ILIKE")
    words.push("BETWEEN")
    words.push("CASE")
    words.push("WHEN")
    words.push("THEN")
    words.push("ELSE")
    words.push("END")
    words.push("FROM")
    words.push("JOIN")
    words.push("ON")
    words.push("AS")
    words.push("BY")
    words.push("GROUP")
    words.push("HAVING")
    words.push("LIMIT")
    words.push("OFFSET")
    words.push("ORDER")
    words.push("RETURNING")
    words.push("GRANT")
    words.push("REVOKE")
    words.push("EXEC")
    words.push("EXECUTE")
    words.push("COPY")
    words.push("WITH")
    words.push("DO")
    words.push("BEGIN")
    words.push("COMMIT")
    words.push("ROLLBACK")
    words.push("LOCK")
    words.push("SET")
    words.push("VALUES")
    words.push("TABLE")
    words.push("INDEX")
    words.push("SCHEMA")
    words.push("DATABASE")
    words.push("TRIGGER")
    words.push("FUNCTION")
    words.push("VIEW")
    words.push("ROLE")
    words.push("USER")
    words.push("PASSWORD")
    words.push("CAST")
    words.push("COALESCE")
    words.push("TRUE")
    words.push("FALSE")
    words.push("ABORT")
    words.push("ACTION")
    words.push("ADD")
    words.push("ALL")
    words.push("ANALYZE")
    words.push("ANY")
    words.push("ARRAY")
    words.push("ASC")
    words.push("ATTACH")
    words.push("AUTOINCREMENT")
    words.push("BEFORE")
    words.push("CASCADE")
    words.push("CHECK")
    words.push("COLLATE")
    words.push("COLUMN")
    words.push("CONFLICT")
    words.push("CONSTRAINT")
    words.push("CROSS")
    words.push("CURRENT_DATE")
    words.push("CURRENT_TIME")
    words.push("CURRENT_TIMESTAMP")
    words.push("DEFAULT")
    words.push("DEFERRABLE")
    words.push("DESC")
    words.push("DETACH")
    words.push("DISTINCT")
    words.push("ESCAPE")
    words.push("EXCEPT")
    words.push("EXISTS")
    words.push("EXPLAIN")
    words.push("FAIL")
    words.push("FILTER")
    words.push("FIRST")
    words.push("FOLLOWING")
    words.push("FOR")
    words.push("FOREIGN")
    words.push("FULL")
    words.push("GENERATED")
    words.push("GLOB")
    words.push("IF")
    words.push("IGNORE")
    words.push("IMMEDIATE")
    words.push("INITIALLY")
    words.push("INNER")
    words.push("INSTEAD")
    words.push("INTERSECT")
    words.push("INTO")
    words.push("ISNULL")
    words.push("KEY")
    words.push("LAST")
    words.push("LEFT")
    words.push("MATERIALIZED")
    words.push("NATURAL")
    words.push("NO")
    words.push("NOTHING")
    words.push("NOTNULL")
    words.push("NULLS")
    words.push("OF")
    words.push("OUTER")
    words.push("OVER")
    words.push("PARTITION")
    words.push("PLAN")
    words.push("PRAGMA")
    words.push("PRECEDING")
    words.push("PRIMARY")
    words.push("QUERY")
    words.push("RAISE")
    words.push("RANGE")
    words.push("RECURSIVE")
    words.push("REFERENCES")
    words.push("REGEXP")
    words.push("REINDEX")
    words.push("RELEASE")
    words.push("RENAME")
    words.push("REPLACE")
    words.push("RESTRICT")
    words.push("RIGHT")
    words.push("ROW")
    words.push("ROWS")
    words.push("SAVEPOINT")
    words.push("TEMP")
    words.push("TEMPORARY")
    words.push("TIES")
    words.push("TO")
    words.push("TRANSACTION")
    words.push("UNBOUNDED")
    words.push("UNIQUE")
    words.push("USING")
    words.push("VACUUM")
    words.push("VIRTUAL")
    words.push("WHERE")
    words.push("WINDOW")
    words.push("WITHOUT")

    var i: i64 = 0
    while i < words.len() {
        if str.eq(word, words.get(i)) { return true }
        i += 1
    }
    false
}

/// Renders a 1-based bound-parameter token for SQL text.
/// Postgres emits runtime `$1`, `$2`, ... (source `"$$"` becomes runtime `$`);
/// SQLite emits unnumbered `?`. Invalid dialect or `index < 1` returns `""`.
pub fn placeholder_at(d: Dialect, index: i64) -> str {
    if !valid_d(d) { return "" }
    if index < 1 { return "" }
    if str.eq(d.name, DIALECT_POSTGRES) {
        var sb = StringBuilder.new()
        sb.push_str("$$")
        sb.push_str(str.from_i64(index))
        return sb.finish()
    }
    "?"
}

/// Validates `ident` via `data.repository.valid_ident` and the SQL keyword
/// blacklist. Returns the bare safe identifier (no quoting) or `""` on failure.
pub fn render_ident(d: Dialect, ident: str) -> str {
    if !valid_d(d) { return "" }
    if !repository.valid_ident(ident) { return "" }
    if is_sql_keyword(str.to_upper(ident)) { return "" }
    var sb = StringBuilder.new()
    sb.push_str(ident)
    sb.finish()
}

/// Emits a non-negative decimal integer literal for LIMIT/OFFSET; negative -> `""`.
pub fn quote_int(v: i64) -> str {
    if v < 0 { return "" }
    str.from_i64(v)
}

/// Emits a redacted JSON report containing only canonical dialect metadata.
/// Never echoes arbitrary input strings (no tenant values, secrets or SQL).
pub fn report_json(d: Dialect) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    let ok = valid_d(d)
    jb.kv_bool("ok", ok)
    jb.kv_bool("valid", ok)
    if ok {
        jb.kv_str("name", d.name)
        jb.kv_str("placeholder", d.placeholder)
    } else {
        jb.kv_str("name", "")
        jb.kv_str("placeholder", "")
    }
    jb.end_obj()
    jb.finish()
}
