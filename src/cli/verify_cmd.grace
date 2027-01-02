//! Targeted verification for AI-generated changes (`gmodu verify --changed <files>`).
//!
//! Runs bounded static gates on changed files only, and optionally invokes the
//! Grace compiler `check` plus the matching `tests/<base>_tests.grace` test for
//! those files alone. Every finding is normalized into `cli.diagnostics.Diagnostic`
//! with `file`, `line`, `rule`, `severity`, `fix_hint` and `good_example`; all
//! rendered output is redacted so credentials never leak into reports.

use std.fs
use std.json.{JsonBuilder}
use std.str
use std.sys
use cli.diagnostics
use cli.diagnostics.{Diagnostic}
use data.check_sql

pub const MAX_CHANGED: i64 = 32
pub const MAX_DIAGNOSTICS: i64 = 200
pub const MAX_LINES_PER_FILE: i64 = 2000
pub const MAX_TEXT_LINES: i64 = 40

pub struct VerifyReport {
    pub ok: bool,
    pub files: StrVec,
    pub gates: StrVec,
    pub diagnostics: Vec[Diagnostic],
}

/// Bounded fan-out of gate names for a changed file set. Pure and deterministic.
pub fn plan_for(root: str, changed: StrVec) -> StrVec {
    let _ = str.len(root)
    var gates = StrVec.new()
    let n = if changed.len() < MAX_CHANGED { changed.len() } else { MAX_CHANGED }
    if n == 0 {
        gates.push("missing_changed_files")
        return gates
    }
    var has_grace = false
    var has_test = false
    var i = 0
    while i < n {
        let p = changed.get(i)
        if str.ends_with(p, ".grace") {
            has_grace = true
            if str.ends_with(p, "_tests.grace") || str.contains(p, "/tests/")
                || str.starts_with(p, "tests/") {
                has_test = true
            }
        }
        i += 1
    }
    gates.push("layer_import")
    gates.push("dynamic_sql")
    gates.push("hardcoded_secret")
    gates.push("sql_placeholder_gap")
    if has_grace { gates.push("grace_check") }
    if has_test { gates.push("grace_test") }
    gates
}

fn is_alnum(c: i64) -> bool {
    (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
}

/// Removes full `sk-<alnum>` credential bodies from any rendered report text.
/// Also strips trailing credential bodies left behind by upstream `sk-` prefix
/// redaction, so neither the key nor its suffix can leak into JSON or logs.
pub fn redact_secrets(text: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(text))
    let n = str.len(text)
    let marker = "sk-<redacted>"
    let marker_len = str.len(marker)
    var i = 0
    while i < n {
        if i + 2 < n && str.byte_at(text, i) == 115
            && str.byte_at(text, i + 1) == 107 && str.byte_at(text, i + 2) == 45 {
            var run = 0
            var j = i + 3
            while j < n {
                let c = str.byte_at(text, j)
                if is_alnum(c) {
                    run += 1
                    j += 1
                } else {
                    break
                }
            }
            if run >= 12 {
                sb.push_str(marker)
                i = j
                continue
            }
        }
        if i + marker_len < n && str.eq(str.slice(text, i, i + marker_len), marker) {
            var run = 0
            var j = i + marker_len
            while j < n {
                let c = str.byte_at(text, j)
                if is_alnum(c) {
                    run += 1
                    j += 1
                } else {
                    break
                }
            }
            if run >= 12 {
                sb.push_str(marker)
                i = j
                continue
            }
        }
        sb.push_slice(text, i, i + 1)
        i += 1
    }
    sb.finish()
}

fn clone_str(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s))
    sb.push_str(s)
    sb.finish()
}

fn append_diag(mut out: Vec[Diagnostic], take d: Diagnostic) {
    if out.len() < MAX_DIAGNOSTICS {
        out.push(d)
    }
}

fn append_all(mut out: Vec[Diagnostic], take more: Vec[Diagnostic]) {
    var i = 0
    while i < more.len() && out.len() < MAX_DIAGNOSTICS {
        out.push(more[i])
        i += 1
    }
}

fn push_unique_gate(mut gates: StrVec, gate: str) {
    var i = 0
    while i < gates.len() {
        if str.eq(gates.get(i), gate) { return }
        i += 1
    }
    gates.push(gate)
}

fn owner_layer(path: str) -> str {
    if str.contains(path, "/core/") || str.starts_with(path, "core/") { return "core" }
    if str.contains(path, "/api/") || str.starts_with(path, "api/") { return "api" }
    if str.contains(path, "/data/") || str.starts_with(path, "data/") { return "data" }
    if str.contains(path, "/runtime/") || str.starts_with(path, "runtime/") { return "runtime" }
    if str.contains(path, "/ai/") || str.starts_with(path, "ai/") { return "ai" }
    if str.contains(path, "/cli/") || str.starts_with(path, "cli/") { return "cli" }
    ""
}

fn is_layer_ref(body: str, layer: str) -> bool {
    str.eq(body, layer) || str.starts_with(body, layer + ".") || str.starts_with(body, layer + ".*")
}

fn imported_layer(line: str) -> str {
    let t = str.trim(line)
    if !str.starts_with(t, "use ") { return "" }
    let words = str.split(t, " ")
    if words.len() < 2 { return "" }
    let body = words.get(1)
    if is_layer_ref(body, "core") { return "core" }
    if is_layer_ref(body, "api") { return "api" }
    if is_layer_ref(body, "data") { return "data" }
    if is_layer_ref(body, "runtime") { return "runtime" }
    if is_layer_ref(body, "ai") { return "ai" }
    ""
}

/// Layer matrix: core <- {api,data,runtime} <- ai <- cli / examples.
fn layer_allows(from: str, to: str) -> bool {
    if str.len(to) == 0 || str.eq(from, to) || str.eq(from, "cli") { return true }
    if str.eq(from, "core") { return false }
    if str.eq(from, "api") || str.eq(from, "data") || str.eq(from, "runtime") {
        return str.eq(to, "core")
    }
    if str.eq(from, "ai") {
        return str.eq(to, "core") || str.eq(to, "data") || str.eq(to, "runtime")
    }
    false
}

fn looks_like_secret(line: str) -> bool {
    let n = str.len(line)
    var i = 0
    while i + 3 < n {
        if str.byte_at(line, i) == 115 && str.byte_at(line, i + 1) == 107
            && str.byte_at(line, i + 2) == 45 {
            var run = 0
            var j = i + 3
            while j < n {
                if is_alnum(str.byte_at(line, j)) {
                    run += 1
                    j += 1
                } else {
                    break
                }
            }
            if run >= 12 { return true }
        }
        i += 1
    }
    false
}

fn has_dynamic_sql(line: str) -> bool {
    let u = str.to_upper(line)
    if !(str.contains(u, "\"SELECT ") || str.contains(u, "\"INSERT ")
        || str.contains(u, "\"UPDATE ") || str.contains(u, "\"DELETE ")) {
        return false
    }
    str.contains(u, " +") && !str.contains(u, "SQL_QUOTE")
        && !str.contains(u, "STR.FROM_I64")
}

/// Pure static gate scanner for one source string; produces normalized diagnostics.
pub fn scan_source(path: str, source: str) -> Vec[Diagnostic] {
    var diags = Vec[Diagnostic].new()
    let from = owner_layer(path)
    let lines = str.lines(source)
    let line_cap = if lines.len() < MAX_LINES_PER_FILE { lines.len() } else { MAX_LINES_PER_FILE }
    var li = 0
    while li < line_cap {
        let line = lines.get(li)
        let line_no = li + 1
        let trimmed = str.trim(line)
        let to = imported_layer(trimmed)
        if str.len(from) > 0 && str.len(to) > 0 && !layer_allows(from, to) {
            append_diag(diags, diagnostics.from_rule(
                path, line_no, "layer_import",
                "forbidden layer import: " + from + " -> " + to))
        }
        let comment = str.starts_with(trimmed, "//")
        let exempt = str.contains(trimmed, "gmodu:harden-ignore")
        if !comment && !exempt {
            if has_dynamic_sql(trimmed) {
                append_diag(diags, diagnostics.from_rule(
                    path, line_no, "dynamic_sql",
                    "dynamic SQL string concatenation"))
            }
            if looks_like_secret(trimmed) {
                append_diag(diags, diagnostics.from_rule(
                    path, line_no, "hardcoded_secret",
                    "hardcoded credential detected (redacted)"))
            }
        }
        li += 1
    }
    let sql_rep = check_sql.check_source(path, source)
    var i = 0
    while i < sql_rep.issues.len() && diags.len() < MAX_DIAGNOSTICS {
        let iss = sql_rep.issues[i]
        append_diag(diags, diagnostics.from_rule(
            path, iss.line, "sql_placeholder_gap",
            iss.code + ": " + iss.detail))
        i += 1
    }
    diags
}

fn resolve_path(root: str, path: str) -> str {
    if str.len(path) == 0 { return "" }
    if str.starts_with(path, "/") || str.len(root) == 0 { return clone_str(path) }
    fs.path_join(root, path)
}

fn base_dir(root: str, path: str) -> str {
    if str.len(root) > 0 && !str.eq(root, ".") { return clone_str(root) }
    let idx = str.find(path, "/src/")
    if idx > 0 { return clone_str(str.slice(path, 0, idx)) }
    if str.starts_with(path, "src/") { return "." }
    "."
}

fn has_blocker(diags: Vec[Diagnostic]) -> bool {
    var i = 0
    while i < diags.len() {
        if str.eq(diags[i].severity, diagnostics.SEVERITY_BLOCKER) { return true }
        i += 1
    }
    false
}

/// Targeted verification: static checks on changed files, then optional
/// compiler check and matching test for changed `.grace` files only.
/// Resolves a related test file for `<root>/src/<layer>/<stem>.grace`.
/// Supports both `<stem>_tests.grace` and `<layer>_<stem>_tests.grace`, then
/// a bounded suffix scan so layered test names are still discovered.
fn find_test_for(root: str, full: str, stem: str) -> str with fs.Read {
    let tdir = fs.path_join(base_dir(root, full), "tests")
    let direct = fs.path_join(tdir, stem + "_tests.grace")
    if fs.exists(direct) { return direct }
    let parts = str.split(full, "/")
    var i = 0
    while i + 1 < parts.len() {
        if str.eq(parts.get(i), "src") {
            let layered = fs.path_join(tdir, parts.get(i + 1) + "_" + stem + "_tests.grace")
            if fs.exists(layered) { return layered }
        }
        i += 1
    }
    let entries = fs.walk_dir(tdir)
    let suffix = "_" + stem + "_tests.grace"
    let plain = stem + "_tests.grace"
    var j = 0
    while j < entries.len() {
        let name = entries.get(j)
        if str.ends_with(name, suffix) || str.ends_with(name, plain) {
            return name
        }
        j += 1
    }
    ""
}

pub fn verify_changed(root: str, changed: StrVec, grace_bin: str) -> VerifyReport with fs.Read {
    var gates = plan_for(root, changed)
    var files_out = StrVec.new()
    var diags = Vec[Diagnostic].new()
    let n = if changed.len() < MAX_CHANGED { changed.len() } else { MAX_CHANGED }
    if n == 0 {
        append_diag(diags, diagnostics.from_rule(
            "", 0, "missing_changed_files",
            "--changed is empty; fail closed and list at least one changed file"))
        return VerifyReport {
            ok: false,
            files: files_out,
            gates: gates,
            diagnostics: diags,
        }
    }
    var i = 0
    while i < n {
        let p = changed.get(i)
        files_out.push(p)
        let full = resolve_path(root, p)
        if !fs.exists(full) {
            append_diag(diags, diagnostics.from_rule(
                p, 0, "missing_changed_file", "changed file does not exist"))
        } else {
            append_all(diags, scan_source(p, fs.read_text(full)))
            if str.len(grace_bin) > 0 && str.ends_with(p, ".grace") {
                push_unique_gate(gates, "grace_check")
                var argv = StrVec.new()
                argv.push(grace_bin)
                argv.push("check")
                argv.push(full)
                let rc = sys.exec_capture(argv)
                let parsed = diagnostics.parse_compiler_stderr(sys.last_stderr())
                let blocked = rc != 0 && !has_blocker(parsed)
                append_all(diags, parsed)
                if blocked {
                    append_diag(diags, diagnostics.from_rule(
                        p, 0, "compiler_error",
                        "grace check failed with exit code " + str.from_i64(rc)))
                }
                let stem = fs.path_stem(full)
                if str.len(stem) > 0 {
                    let test_path = find_test_for(root, full, stem)
                    if str.len(test_path) > 0 {
                        push_unique_gate(gates, "grace_test")
                        var targv = StrVec.new()
                        targv.push(grace_bin)
                        targv.push("test")
                        targv.push("--checked-arith")
                        targv.push(test_path)
                        let trc = sys.exec_capture(targv)
                        let tparsed = diagnostics.parse_compiler_stderr(sys.last_stderr())
                        let tblocked = trc != 0 && !has_blocker(tparsed)
                        append_all(diags, tparsed)
                        if tblocked {
                            append_diag(diags, diagnostics.from_rule(
                                test_path, 0, "compiler_error",
                                "grace test failed with exit code " + str.from_i64(trc)))
                        }
                    }
                }
            }
        }
        i += 1
    }
    VerifyReport {
        ok: !has_blocker(diags),
        files: files_out,
        gates: gates,
        diagnostics: diags,
    }
}

pub fn report_json(rep: VerifyReport) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", rep.ok)
    jb.key("files")
    jb.begin_arr()
    var i = 0
    while i < rep.files.len() {
        jb.push_str(redact_secrets(rep.files.get(i)))
        i += 1
    }
    jb.end_arr()
    jb.key("gates")
    jb.begin_arr()
    i = 0
    while i < rep.gates.len() {
        jb.push_str(redact_secrets(rep.gates.get(i)))
        i += 1
    }
    jb.end_arr()
    jb.kv_raw("diagnostics", diagnostics.to_json_array(rep.diagnostics))
    jb.end_obj()
    redact_secrets(jb.finish())
}

/// Bounded human-readable rendering: header plus at most MAX_TEXT_LINES diagnostics.
pub fn report_text(rep: VerifyReport) -> str {
    var sb = StringBuilder.new()
    sb.push_str("verify: ok=")
    if rep.ok { sb.push_str("true") } else { sb.push_str("false") }
    sb.push_str(" files=")
    sb.push_i64(rep.files.len())
    sb.push_str(" gates=")
    sb.push_str(redact_secrets(rep.gates.join(",")))
    sb.push_str(" diagnostics=")
    sb.push_i64(rep.diagnostics.len())
    if rep.diagnostics.len() > 0 {
        sb.push_str("\n")
        sb.push_str(redact_secrets(diagnostics.report_text(rep.diagnostics, MAX_TEXT_LINES)))
    }
    redact_secrets(sb.finish())
}
