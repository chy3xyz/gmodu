//! Golden templates and anti-pattern catalog for AI-first generation (P1-2).
//!
//! `all_patterns()` is a desensitized catalog of 10 patterns (P-01..P-10) built
//! from two real production incidents and recurring AI coding mistakes.
//! `scan_source` implements the 5 high-confidence blocker rules using pure
//! string parsing (Grace has no built-in regex) and marks every finding with
//! `Diagnostic` carrying a rule-derived fix hint and good
//! example. All scanners are bounded and honor `// gmodu:pattern-ignore`.

use std.str
use std.json
use std.json.{JsonBuilder}
use std.fs
use cli.diagnostics
use cli.diagnostics.{Diagnostic}

pub const MAX_LINES_PER_FILE: i64 = 2000
pub const MAX_FINDINGS_PER_FILE: i64 = 200
pub const MAX_FILES: i64 = 1000
pub const MAX_TOTAL_FINDINGS: i64 = 2000
pub const IGNORE_MARK: str = "gmodu:pattern-ignore"

/// One golden/anti-example documentation entry.
pub struct PatternDoc {
    pub id: str,
    pub title: str,
    pub severity: str,
    pub bad_example: str,
    pub good_example: str,
    pub fix_hint: str,
    pub incident: str,
}

/// Full ordered catalog: 2 real incidents plus 8 high-frequency AI errors.
pub fn all_patterns() -> Vec[PatternDoc] {
    var out = Vec[PatternDoc].new()
    out.push(PatternDoc {
        id: "P-01",
        title: "Move owned fields into static mut with take",
        severity: "blocker",
        bad_example: "g_routes = self.routes",
        good_example: "g_routes = take self.routes; scalar Copy fields such as i64 may be assigned directly",
        fix_hint: "Use take when moving an owned field out of self into a g_* static mut; scalar numeric/bool fields are safe direct copies.",
        incident: "07afa74: Router.install used g_routes = self.routes without take, so dropping self freed the buffers held by the global and caused SIGSEGV.",
    })
    out.push(PatternDoc {
        id: "P-02",
        title: "Never bind take parameters to fn(T) callbacks",
        severity: "blocker",
        bad_example: "cb: fn(str) = on_take_value",
        good_example: "cb: fn(Request) -> Response = handler; move owned values explicitly instead of take in fn(T)",
        fix_hint: "Declare fn(T) callbacks without take parameters; transfer ownership through explicit arguments or owned structs.",
        incident: "grace_free double-free via chk_check_fn_ptr_take: a fn(T) function pointer was bound to a callback declaring a take parameter.",
    })
    out.push(PatternDoc {
        id: "P-03",
        title: "Escape Grace SQL placeholders as $$$$1..$$$$9",
        severity: "blocker",
        bad_example: "SELECT * FROM orders WHERE id = $1", // gmodu:pattern-ignore; gmodu:harden-ignore // audit: ignore b32
        good_example: "SELECT * FROM orders WHERE id = $$$$1 AND tenant_id = $$$$2",
        fix_hint: "Write SQL placeholders as $$$$1..$$$$9 in Grace source strings so the compiler emits $1..$9 for postgres.",
        incident: "AI-generated Grace SQL embedded literal $1 in a string; check-sql rejected the statement as an unescaped placeholder.",
    })
    out.push(PatternDoc {
        id: "P-04",
        title: "std.postgres.bind_* indices are 1-based",
        severity: "blocker",
        bad_example: "stmt.bind_str(0, tenant)",
        good_example: "stmt.bind_str(1, tenant).bind_i64(2, id)",
        fix_hint: "Start bind_* indices at 1 to match $$$$1..$$$$9; index 0 is invalid and fails closed.",
        incident: "AI emitted bind_*(0, ...) against 1-based numbered parameters, triggering sql_param_zero failures.",
    })
    out.push(PatternDoc {
        id: "P-05",
        title: "Fail closed on missing tenant instead of a default tenant",
        severity: "blocker",
        bad_example: "WHERE tenant_id = COALESCE(tenant_id, 'default')", // gmodu:pattern-ignore: catalog anti-example
        good_example: "if claims.tenant == \"\" { return Problem.new(403, \"tenant_mismatch\", \"missing tenant\", \"\") }",
        fix_hint: "Reject missing tenant claims with 403; never fall back to a shared default tenant.",
        incident: "Recurring AI mistake: a default tenant fallback in COALESCE allowed cross-tenant reads; blocked by the b33 tenant audit rule.",
    })
    out.push(PatternDoc {
        id: "P-06",
        title: "Parameterize SQL instead of concatenating user input",
        severity: "blocker",
        bad_example: "let sql = \"SELECT * FROM orders WHERE id = \" + user_input", // gmodu:pattern-ignore; gmodu:harden-ignore // audit: ignore b32
        good_example: "let sql = \"SELECT * FROM orders WHERE id = $$1\" with stmt.bind_str(1, user_input)", // audit: ignore b32
        fix_hint: "Use $$$$1..$$$$9 placeholders with bind_* or data.migrate.sql_quote for every external value.",
        incident: "AI frequently concatenates raw request parameters into SQL; the dynamic_sql fatal rule blocks this injection path.",
    })
    out.push(PatternDoc {
        id: "P-07",
        title: "Do not capture static mut in thread.spawn",
        severity: "blocker",
        bad_example: "thread.spawn(|| { g_counter += 1 })",
        good_example: "std.sync.Mutex[shared] with move || captures owned handles, or Shared[Channel] for IPC",
        fix_hint: "Replace static mut capture with std.sync primitives and move || ownership transfer, or use Shared[Channel].",
        incident: "race_governance static_mut_data_race / captured_mut_data_race: thread.spawn capturing static mut causes unsynchronized data races.",
    })
    out.push(PatternDoc {
        id: "P-08",
        title: "Redact tokens, secrets and bodies in report_json",
        severity: "blocker",
        bad_example: "sb.push_str(\"token=\" + token + \"&body=\" + body)",
        good_example: "cli.diagnostics.from_rule with bounded safe_text and token=<redacted> placeholders",
        fix_hint: "Never serialize token/secret/password/body values; build reports through cli.diagnostics redaction.",
        incident: "AI-generated diagnostic renderers echoed raw Authorization headers and key material into CI logs.",
    })
    out.push(PatternDoc {
        id: "P-09",
        title: "Extract complete multi-line pub fn signatures",
        severity: "advisory",
        bad_example: "ctx: \"pub fn query(\" (truncated at the first line of a multi-line signature)",
        good_example: "join continuation lines until ')' and the with-capability suffix, then drop the body",
        fix_hint: "Accumulate multi-line signatures until the closing parenthesis and capability suffix; never include function bodies.",
        incident: "AI context extraction truncated multi-line pub fn declarations, causing wrong-arity calls and contract drift.",
    })
    out.push(PatternDoc {
        id: "P-10",
        title: "Register every static mut slot in runtime.guardrails",
        severity: "blocker",
        bad_example: "static mut g_cache: Dict = 0 // unregistered slot",
        good_example: "policy.allow_slot(\"g_cache\") with HttpServer.workers() == 1 under MAX_SAFE_WORKERS",
        fix_hint: "Register controlled g_* slots in runtime.guardrails allowed_static_slots, or avoid static mut entirely.",
        incident: "Startup guardrail fatal|unbounded_global: an unregistered static mut slot broke the single-worker invariant.",
    })
    out
}

/// Redacts sk- prefixed key material without breaking JSON string syntax.
fn redact(raw: str) -> str {
    let parts = str.split(raw, "sk-")
    var sb = StringBuilder.new()
    var i = 0
    while i < parts.len() {
        if i > 0 {
            sb.push_str("sk-<redacted>")
            let tail = parts.get(i)
            var j = 0
            if str.starts_with(tail, "<redacted>") { j = 10 }
            let n = str.len(tail)
            while j < n && is_token_byte(str.byte_at(tail, j)) { j += 1 }
            sb.push_str(str.slice(tail, j, n))
        } else {
            sb.push_str(parts.get(i))
        }
        i += 1
    }
    sb.finish()
}

fn pattern_by_id(id: str) -> PatternDoc {
    let all = all_patterns()
    var i = 0
    while i < all.len() {
        if str.eq(all[i].id, id) { return all[i] }
        i += 1
    }
    PatternDoc {
        id: "", title: "", severity: "", bad_example: "",
        good_example: "", fix_hint: "", incident: "",
    }
}

fn is_ident_start(c: i64) -> bool {
    (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 95
}

fn is_token_byte(c: i64) -> bool {
    is_ident_start(c) || (c >= 48 && c <= 57) || c == 45
}

fn is_ident_byte(c: i64) -> bool {
    (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95
}

fn valid_ident(s: str) -> bool {
    if str.len(s) == 0 || !is_ident_start(str.byte_at(s, 0)) { return false }
    var i = 1
    while i < str.len(s) {
        if !is_ident_byte(str.byte_at(s, i)) { return false }
        i += 1
    }
    true
}

fn ident_prefix(s: str) -> str {
    var i = 0
    while i < str.len(s) && is_ident_byte(str.byte_at(s, i)) { i += 1 }
    str.slice(s, 0, i)
}

fn is_comment(t: str) -> bool {
    str.starts_with(t, "//") || str.starts_with(t, "/*")
        || str.starts_with(t, "*") || str.starts_with(t, "*/")
}

fn is_scalar_type(t: str) -> bool {
    let x = str.to_lower(t)
    str.eq(x, "i64") || str.eq(x, "i32") || str.eq(x, "i16") || str.eq(x, "i8")
        || str.eq(x, "u64") || str.eq(x, "u32") || str.eq(x, "u16") || str.eq(x, "u8")
        || str.eq(x, "f64") || str.eq(x, "f32") || str.eq(x, "bool")
        || str.eq(x, "char") || str.eq(x, "usize") || str.eq(x, "isize")
}

fn push_unique(mut vec: StrVec, value: str) {
    var i = 0
    while i < vec.len() {
        if str.eq(vec[i], value) { return }
        i += 1
    }
    vec.push(value)
}

fn contains_str(vec: StrVec, want: str) -> bool {
    var i = 0
    while i < vec.len() {
        if str.eq(vec[i], want) { return true }
        i += 1
    }
    false
}

/// Collects struct field names whose declared type is a scalar Copy type.
fn scalar_fields(source: str) -> StrVec {
    var out = StrVec.new()
    let lines = str.split(source, "\n")
    let n = if lines.len() > MAX_LINES_PER_FILE { MAX_LINES_PER_FILE } else { lines.len() }
    var i = 0
    while i < n {
        var body = str.trim(lines.get(i))
        if !is_comment(body) {
            if str.starts_with(body, "pub ") {
                body = str.trim(str.slice(body, 4, str.len(body)))
            }
            let colon = str.find(body, ":")
            if colon > 0 {
                let name = str.trim(str.slice(body, 0, colon))
                if valid_ident(name) {
                    let rest = str.trim(str.slice(body, colon + 1, str.len(body)))
                    if is_scalar_type(ident_prefix(rest)) { push_unique(out, name) }
                }
            }
        }
        i += 1
    }
    out
}

/// Replaces double-quoted string literal contents with spaces so code tokens
/// in documentation strings never trigger a false finding.
fn code_only(t: str) -> str {
    var sb = StringBuilder.new()
    var in_str = false
    var i = 0
    let n = str.len(t)
    while i < n {
        let c = str.byte_at(t, i)
        if c == 92 && in_str && i + 1 < n {
            sb.push_str("  ")
            i += 2
        } else if c == 34 {
            in_str = !in_str
            sb.push_str(" ")
            i += 1
        } else if in_str {
            sb.push_str(" ")
            i += 1
        } else {
            sb.push_str(str.slice(t, i, i + 1))
            i += 1
        }
    }
    sb.finish()
}

/// Extracts the contents of all double-quoted string literals on one line.
fn string_literals(t: str) -> StrVec {
    var out = StrVec.new()
    var sb = StringBuilder.new()
    var in_str = false
    var i = 0
    let n = str.len(t)
    while i < n {
        let c = str.byte_at(t, i)
        if c == 92 && in_str && i + 1 < n {
            sb.push_str(str.slice(t, i, i + 2))
            i += 2
        } else if c == 34 {
            if in_str {
                out.push(sb.finish())
                sb = StringBuilder.new()
            }
            in_str = !in_str
            i += 1
        } else if in_str {
            sb.push_str(str.slice(t, i, i + 1))
            i += 1
        } else {
            i += 1
        }
    }
    out
}

fn contains_word(t: str, word: str) -> bool {
    let n = str.len(t)
    let w = str.len(word)
    if w == 0 || n < w { return false }
    var i = 0
    while i + w <= n {
        if str.eq(str.slice(t, i, i + w), word) {
            let before_ok = i == 0 || !is_ident_byte(str.byte_at(t, i - 1))
            let after_ok = i + w == n || !is_ident_byte(str.byte_at(t, i + w))
            if before_ok && after_ok { return true }
        }
        i += 1
    }
    false
}

fn has_sql_keyword(t: str) -> bool {
    let lower = str.to_lower(t)
    contains_word(lower, "select") || contains_word(lower, "insert")
        || contains_word(lower, "update") || contains_word(lower, "delete")
        || contains_word(lower, "where") || contains_word(lower, "from")
        || contains_word(lower, "values") || contains_word(lower, "set")
        || contains_word(lower, "join") || contains_word(lower, "into")
        || contains_word(lower, "with")
}

/// True when a string literal holds $1..$9 not escaped as $$$$1..$$$$9.
fn has_unescaped_placeholder(t: str) -> bool {
    let lits = string_literals(t)
    var i = 0
    while i < lits.len() {
        let lit = lits.get(i)
        var j = 0
        let n = str.len(lit)
        while j < n {
            if str.byte_at(lit, j) == 36 {
                let escaped = j > 0 && str.byte_at(lit, j - 1) == 36
                let numbered = j + 1 < n && str.byte_at(lit, j + 1) >= 48
                    && str.byte_at(lit, j + 1) <= 57
                if !escaped && numbered { return true }
            }
            j += 1
        }
        i += 1
    }
    false
}

/// Returns the self-field name for a `g_* = self.field` code assignment.
fn field_move_target(code: str) -> str {
    let t = str.trim(code)
    if !str.starts_with(t, "g_") { return "" }
    if str.contains(str.to_lower(t), "take") { return "" }
    let eq = str.find(t, "=")
    if eq <= 2 { return "" }
    let lhs = str.trim(str.slice(t, 0, eq))
    let rhs = str.trim(str.slice(t, eq + 1, str.len(t)))
    if !valid_ident(lhs) || !str.starts_with(lhs, "g_") { return "" }
    if !str.starts_with(rhs, "self.") { return "" }
    let field = str.trim(str.slice(rhs, 5, str.len(rhs)))
    if !valid_ident(field) { return "" }
    field
}

/// True for `bind_*(0, ...)` in executable code (1-based indices required).
fn has_zero_based_bind(code: str) -> bool {
    let lc = str.to_lower(code)
    let n = str.len(lc)
    var pos = str.find(lc, "bind_")
    while pos >= 0 {
        var j = pos + 5
        while j < n && is_ident_byte(str.byte_at(lc, j)) { j += 1 }
        while j < n && (str.byte_at(lc, j) == 32 || str.byte_at(lc, j) == 9) { j += 1 }
        if j < n && str.byte_at(lc, j) == 40 {
            j += 1
            while j < n && (str.byte_at(lc, j) == 32 || str.byte_at(lc, j) == 9) { j += 1 }
            if j + 1 < n && str.byte_at(lc, j) == 48
                && (str.byte_at(lc, j + 1) == 44 || str.byte_at(lc, j + 1) == 41) {
                return true
            }
        }
        pos = str.find_from(lc, "bind_", pos + 5)
    }
    false
}

fn has_default_tenant(t: str) -> bool {
    let lower = str.to_lower(t)
    if !str.contains(lower, "coalesce(tenant_id") { return false }
    has_sql_keyword(lower) || str.contains(lower, "'default'")
        || str.contains(lower, "\"default\"") || str.starts_with(lower, "coalesce")
}

fn push_bounded(mut out: Vec[Diagnostic], take d: Diagnostic) {
    if out.len() < MAX_FINDINGS_PER_FILE { out.push(d) }
}

fn mk_diag(path: str, line: i64, take rule: str, take pid: str, take message: str) -> Diagnostic {
    var d = diagnostics.from_rule(path, line, rule, message)
    let p = pattern_by_id(pid)
    if str.len(p.id) > 0 {
        d.fix_hint = redact(p.fix_hint)
        d.good_example = redact(p.good_example)
    }
    d
}

/// Bounded static scan of one source string; returns normalized diagnostics.
pub fn scan_source(path: str, source: str) -> Vec[Diagnostic] {
    var out = Vec[Diagnostic].new()
    let lines = str.split(source, "\n")
    let n = if lines.len() > MAX_LINES_PER_FILE { MAX_LINES_PER_FILE } else { lines.len() }
    let scalars = scalar_fields(source)
    var spawn_line: i64 = -1
    var has_static = false
    var has_sync = false
    var i = 0
    while i < n {
        let raw = str.trim(lines.get(i))
        if !is_comment(raw) && !str.contains(raw, IGNORE_MARK) {
            let lineno = i + 1
            let code = code_only(raw)
            let field = field_move_target(code)
            if str.len(field) > 0 && !contains_str(scalars, field) {
                push_bounded(out, mk_diag(path, lineno, "pat_field_move_without_take", "P-01",
                    "pat_field_move_without_take: owned self.field assigned to g_* without take (P-01)"))
            }
            if has_sql_keyword(raw) && has_unescaped_placeholder(raw) {
                push_bounded(out, mk_diag(path, lineno, "pat_unescaped_placeholder", "P-03",
                    "pat_unescaped_placeholder: SQL string uses unescaped $1..$9 instead of $$$$1..$$$$9 (P-03)"))
            }
            if has_zero_based_bind(code) {
                push_bounded(out, mk_diag(path, lineno, "pat_zero_based_bind", "P-04",
                    "pat_zero_based_bind: bind_* index 0 is invalid; numbered parameters start at 1 (P-04)"))
            }
            if has_default_tenant(raw) {
                push_bounded(out, mk_diag(path, lineno, "pat_default_tenant", "P-05",
                    "pat_default_tenant: COALESCE(tenant_id, ...) falls back to a shared tenant (P-05)"))
            }
            if str.contains(code, "thread.spawn") && spawn_line < 0 { spawn_line = lineno }
            if str.starts_with(code, "static mut") { has_static = true }
            if str.contains(code, "std.sync") || str.contains(code, "move ||") { has_sync = true }
        }
        i += 1
    }
    if spawn_line > 0 && has_static && !has_sync {
        push_bounded(out, mk_diag(path, spawn_line, "pat_thread_static_mut", "P-07",
            "pat_thread_static_mut: thread.spawn with static mut requires std.sync or move || (P-07)"))
    }
    out
}

/// Bounded recursive scan of `<root>/src/**/*.grace` (at most 1000 files).
pub fn check_all(root: str) -> Vec[Diagnostic] with fs.Read {
    var out = Vec[Diagnostic].new()
    let files = fs.walk_dir(fs.path_join(root, "src"))
    let limit = if files.len() > MAX_FILES { MAX_FILES } else { files.len() }
    var i = 0
    while i < limit && out.len() < MAX_TOTAL_FINDINGS {
        let p = files.get(i)
        if str.ends_with(p, ".grace") {
            let found = scan_source(p, fs.read_text(p))
            var j = 0
            while j < found.len() && out.len() < MAX_TOTAL_FINDINGS {
                out.push(found[j])
                j += 1
            }
        }
        i += 1
    }
    out
}

/// Desensitized JSON catalog of all patterns.
pub fn catalog_json() -> str {
    let all = all_patterns()
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("count", all.len())
    jb.key("patterns")
    jb.begin_arr()
    var i = 0
    while i < all.len() {
        let p = all[i]
        jb.begin_obj()
        jb.kv_str("id", redact(p.id))
        jb.kv_str("title", redact(p.title))
        jb.kv_str("severity", redact(p.severity))
        jb.kv_str("bad_example", redact(p.bad_example))
        jb.kv_str("good_example", redact(p.good_example))
        jb.kv_str("fix_hint", redact(p.fix_hint))
        jb.kv_str("incident", redact(p.incident))
        jb.end_obj()
        i += 1
    }
    jb.end_arr()
    jb.end_obj()
    redact(jb.finish())
}

/// Renders one pattern as stable text; unknown ids return `unknown_pattern: <id>`.
pub fn pattern_text(id: str) -> str {
    let p = pattern_by_id(id)
    if str.len(p.id) == 0 { return "unknown_pattern: " + redact(id) }
    var sb = StringBuilder.new()
    sb.push_str("id: " + redact(p.id) + "\n")
    sb.push_str("title: " + redact(p.title) + "\n")
    sb.push_str("severity: " + redact(p.severity) + "\n")
    sb.push_str("bad_example: " + redact(p.bad_example) + "\n")
    sb.push_str("good_example: " + redact(p.good_example) + "\n")
    sb.push_str("fix_hint: " + redact(p.fix_hint) + "\n")
    sb.push_str("incident: " + redact(p.incident))
    sb.finish()
}

/// Desensitized JSON rendering of diagnostics.
pub fn report_json(diags: Vec[Diagnostic]) -> str {
    redact(diagnostics.report_json(diags))
}
