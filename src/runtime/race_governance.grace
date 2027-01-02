//! Source-level race governance audit (pure values, no global mutable state).
//!
//! Models the two race-freedom diagnostics of latest Grace (`2be0a9e`):
//! `static_mut_data_race` (global mutable state reachable from a spawned thread) and
//! `captured_mut_data_race` (unsynchronized mutable outer capture in a spawned
//! closure). `move ||` ownership transfer and `std.sync` wrappers are treated
//! as safe. `report_json` emits a JSON summary only, never source line text.

use std.str
use std.json.{JsonBuilder}

pub const ERR_THREAD_STATIC: str = "race_thread_static_mut"
pub const ERR_THREAD_CAPTURE: str = "race_thread_captured_mut"
pub const ERR_UNSAFE_SHARED: str = "race_unsafe_shared"

pub struct RaceFinding {
    pub file: str,
    pub line: i64,
    pub code: str,
    pub detail: str,
}

pub struct RaceReport {
    pub files: i64,
    pub statics: i64,
    pub findings: Vec[RaceFinding],
    pub safe_wrappers: i64,
}

/// Audits one source file. `safe_wrappers` counts occurrences of recognized
/// `std.sync` primitives in code lines (per occurrence, not per file).
pub fn audit_source(path: str, source: str) -> RaceReport {
    var findings = Vec[RaceFinding].new()
    var static_names = StrVec.new()
    var static_lines = Vec[i64].new()
    var safe_wrappers: i64 = 0
    var has_spawn = false
    var shared_brackets: i64 = 0
    var shared_companions: i64 = 0

    let decl_prefix = str.concat("static ", "mut ")
    let lines = str.lines(source)
    var i: i64 = 0
    while i < lines.len() {
        let t = str.trim(lines.get(i))
        if !is_comment_or_blank(t) {
            // Count recognized synchronization primitives per occurrence.
            safe_wrappers += sync_token_count(t)

            let sh = code_occurrences(t, "Shared[")
            shared_brackets += sh
            shared_companions += code_occurrences(t, ".clone()")
            shared_companions += code_occurrences(t, "with_lock")
            shared_companions += code_occurrences(t, "Channel[")

            if is_spawn_line(t) { has_spawn = true }

            // Declaration form: `<decl_prefix><name>: <type> = ...` at line start.
            if str.starts_with(t, decl_prefix) {
                let name = static_decl_name(t)
                let line_no = i + 1
                static_names.push(name)
                static_lines.push(line_no)
            }

            // Non-`move` spawn closure capturing an outer `var` binding.
            if is_spawn_line(t) && !code_has(t, "move ||") {
                let captured = captured_var_in_closure(lines, i, t)
                if str.len(captured) > 0 {
                    findings.push(RaceFinding {
                        file: path.clone(),
                        line: i + 1,
                        code: ERR_THREAD_CAPTURE,
                        detail: "closure captures mutable outer binding " + captured,
                    })
                }
            }
        }
        i += 1
    }

    // Evaluate static declarations once `has_spawn` and `safe_wrappers` are
    // known for the whole file (declarations may follow the spawn line).
    if has_spawn && safe_wrappers == 0 {
        i = 0
        while i < static_names.len() {
            findings.push(RaceFinding {
                file: path.clone(),
                line: static_lines[i],
                code: ERR_THREAD_STATIC,
                detail: decl_prefix + static_names.get(i) + " reachable from spawned thread",
            })
            i += 1
        }
    }

    // Conservative policy: a bare `Shared[` handle with neither `.clone()`,
    // `with_lock`, nor `Channel[` companion access is reported once per file.
    if shared_brackets > 0 && shared_companions == 0 {
        findings.push(RaceFinding {
            file: path.clone(),
            line: 1,
            code: ERR_UNSAFE_SHARED,
            detail: "Shared[ without clone/with_lock/Channel companion access",
        })
    }

    RaceReport {
        files: 1,
        statics: static_names.len(),
        findings: take findings,
        safe_wrappers: safe_wrappers,
    }
}

/// JSON summary: counts plus finding codes only (no source text or details).
pub fn report_json(take rep: RaceReport) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("files", rep.files)
    jb.kv_i64("statics", rep.statics)
    jb.kv_i64("safe_wrappers", rep.safe_wrappers)
    jb.kv_i64("findings", rep.findings.len())
    jb.key("codes")
    jb.begin_arr()
    var i: i64 = 0
    while i < rep.findings.len() {
        jb.push_str(rep.findings[i].code)
        i += 1
    }
    jb.end_arr()
    jb.end_obj()
    jb.finish()
}

fn is_comment_or_blank(t: str) -> bool {
    if str.is_empty(t) { return true }
    str.starts_with(t, "//")
}

fn sync_token_count(t: str) -> i64 {
    var n = code_occurrences(t, "Shared[")
    n += code_occurrences(t, "Mutex[")
    n += code_occurrences(t, "RwLock[")
    n += code_occurrences(t, "AtomicI64")
    n += code_occurrences(t, "AtomicBool")
    n += code_occurrences(t, "Channel[")
    n += code_occurrences(t, "with_lock")
    n += code_occurrences(t, ".read(")
    n += code_occurrences(t, ".write(")
    n
}

fn is_spawn_line(t: str) -> bool {
    code_has(t, "thread.spawn") || code_has(t, "TaskScope.spawn") || code_has(t, ".spawn(")
}

/// Returns the declared identifier of a global mutable declaration.
fn static_decl_name(t: str) -> str {
    var end = str.find(t, ":")
    if end < 11 { end = str.find(t, "=") }
    if end < 11 { end = str.len(t) }
    str.trim(str.slice(t, 11, end))
}

/// True if `needle` occurs outside string literals on the line.
fn code_has(t: str, needle: str) -> bool {
    code_occurrences(t, needle) > 0
}

/// Counts `needle` occurrences in code context (even count of `"` before it).
fn code_occurrences(t: str, needle: str) -> i64 {
    if str.len(needle) == 0 { return 0 }
    var n = 0
    var pos = str.find(t, needle)
    while pos >= 0 {
        if in_code_at(t, pos) { n += 1 }
        pos = str.find_from(t, needle, pos + str.len(needle))
    }
    n
}

fn in_code_at(t: str, pos: i64) -> bool {
    var quotes = 0
    var i = 0
    while i < pos {
        let b = str.byte_at(t, i)
        if b == 34 {
            if i == 0 || str.byte_at(t, i - 1) != 92 { quotes += 1 }
        }
        i += 1
    }
    quotes % 2 == 0
}

/// Returns the name of an outer `var <name>` referenced inside the spawned
/// closure starting at line `idx`, or `""` when no such capture is found.
fn captured_var_in_closure(lines: StrVec, idx: i64, spawn_line: str) -> str {
    var body = spawn_line
    var j = idx + 1
    var closed = false
    while j < lines.len() && j <= idx + 12 && !closed {
        let t = str.trim(lines.get(j))
        body += " " + t
        if str.contains(t, "})") || str.starts_with(t, "}") { closed = true }
        j += 1
    }
    if !code_has(body, "||") { return "" }

    var k = 0
    while k < idx {
        let t = str.trim(lines.get(k))
        if !is_comment_or_blank(t) && str.starts_with(t, "var ") {
            let name = first_ident(str.slice(t, 4, str.len(t)))
            if str.len(name) > 0 && contains_ident(body, name) { return name }
        }
        k += 1
    }
    ""
}

/// Reads an identifier prefix up to `:`, `=`, whitespace or `;`.
fn first_ident(t: str) -> str {
    var end = str.len(t)
    var c = str.find(t, ":")
    if c >= 0 && c < end { end = c }
    c = str.find(t, "=")
    if c >= 0 && c < end { end = c }
    c = str.find(t, " ")
    if c >= 0 && c < end { end = c }
    c = str.find(t, ";")
    if c >= 0 && c < end { end = c }
    str.trim(str.slice(t, 0, end))
}

fn contains_ident(text: str, name: str) -> bool {
    if str.len(name) == 0 { return false }
    var pos = str.find(text, name)
    while pos >= 0 {
        let before = if pos == 0 { -1 } else { str.byte_at(text, pos - 1) }
        let after = str.byte_at(text, pos + str.len(name))
        if !is_ident_byte(before) && !is_ident_byte(after) { return true }
        pos = str.find_from(text, name, pos + str.len(name))
    }
    false
}

fn is_ident_byte(b: i64) -> bool {
    (b >= 97 && b <= 122) || (b >= 65 && b <= 90) || (b >= 48 && b <= 57) || b == 95
}
