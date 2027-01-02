// Tests for P1-2 golden pattern catalog and anti-pattern scanner.

use std.str
use std.json
use std.fs
use cli.diagnostics
use cli.patterns

fn count_rule(diags: Vec[diagnostics.Diagnostic], rule: str) -> i64 {
    var n: i64 = 0
    var i = 0
    while i < diags.len() {
        if str.eq(diags[i].rule, rule) { n += 1 }
        i += 1
    }
    n
}

fn expected_ids() -> StrVec {
    var ids = StrVec.new()
    ids.push("P-01")
    ids.push("P-02")
    ids.push("P-03")
    ids.push("P-04")
    ids.push("P-05")
    ids.push("P-06")
    ids.push("P-07")
    ids.push("P-08")
    ids.push("P-09")
    ids.push("P-10")
    ids
}

test "catalog covers P-01..P-10 with non-empty incident and valid desensitized JSON" {
    let all = patterns.all_patterns()
    assert all.len() >= 10
    let want = expected_ids()
    var i = 0
    while i < want.len() {
        let id = want.get(i)
        var found = false
        var j = 0
        while j < all.len() {
            if str.eq(all[j].id, id) {
                found = true
                assert str.len(all[j].title) > 0
                assert str.len(all[j].severity) > 0
                assert str.len(all[j].bad_example) > 0
                assert str.len(all[j].good_example) > 0
                assert str.len(all[j].fix_hint) > 0
                assert str.len(all[j].incident) > 0
                let txt = patterns.pattern_text(id)
                assert str.contains(txt, "id: " + id)
                assert str.contains(txt, "incident: ")
            }
            j += 1
        }
        assert found
        i += 1
    }
    let cat = patterns.catalog_json()
    assert json.validate(cat)
    assert str.contains(cat, "\"count\":10")
    assert str.contains(cat, "07afa74")
    assert str.contains(cat, "grace_free")
    assert !str.contains(cat, "sk-live0123456789") // gmodu:harden-ignore: redaction fixture
    assert str.eq(patterns.pattern_text("P-99"), "unknown_pattern: P-99")
}

test "pat_field_move_without_take hits owned field move, ignores take and scalars" {
    let bad = "static mut g_routes: Vec[str] = 0\n" +
        "pub struct Router {\n" +
        "    pub routes: Vec[str],\n" +
        "    pub max_body_bytes: i64,\n" +
        "}\n" +
        "pub fn install(take self) {\n" +
        "    g_routes = self.routes\n" +
        "}\n"
    let diags = patterns.scan_source("src/api/router.grace", bad)
    assert count_rule(diags, "pat_field_move_without_take") == 1
    assert diags[0].line == 7
    assert str.eq(diags[0].severity, diagnostics.SEVERITY_BLOCKER)
    assert str.contains(diags[0].fix_hint, "take")
    assert str.contains(diags[0].good_example, "take")

    let good = "pub struct Router {\n" +
        "    pub routes: Vec[str],\n" +
        "    pub max_body_bytes: i64,\n" +
        "}\n" +
        "pub fn install(take self) {\n" +
        "    g_routes = take self.routes\n" +
        "    g_max_body = self.max_body_bytes\n" +
        "    g_secret = \"literal\"\n" +
        "    // g_routes = self.routes\n" +
        "}\n"
    assert patterns.scan_source("src/api/ok.grace", good).len() == 0
}

test "pat_unescaped_placeholder hits raw $1 in SQL, ignores escaped $$1" {
    let bad = "pub fn load() {\n" +
        "    let sql = \"SELECT * FROM orders WHERE id = $$1\"\n" + // gmodu:harden-ignore: anti-example fixture
        "}\n"
    let diags = patterns.scan_source("src/data/bad.grace", bad)
    assert count_rule(diags, "pat_unescaped_placeholder") == 1
    assert diags[0].line == 2
    assert str.contains(diags[0].good_example, "$$$$1")

    let good = "pub fn load() {\n" +
        "    let sql = \"SELECT * FROM orders WHERE id = $$$$1 AND tenant_id = $$$$2\"\n" + // gmodu:harden-ignore: anti-example fixture
        "    // let old = \"SELECT * FROM orders WHERE id = $$1\"\n" + // gmodu:harden-ignore: anti-example fixture
        "}\n"
    assert patterns.scan_source("src/data/good.grace", good).len() == 0
}

test "pat_zero_based_bind hits index 0 only" {
    let bad = "pub fn load() {\n" +
        "    let _ = stmt.bind_str(0, tenant)\n" +
        "}\n"
    let diags = patterns.scan_source("src/data/bad.grace", bad)
    assert count_rule(diags, "pat_zero_based_bind") == 1
    assert diags[0].line == 2
    assert str.contains(diags[0].fix_hint, "1")

    let good = "pub fn load() {\n" +
        "    let _ = stmt.bind_str(1, tenant).bind_i64(2, limit)\n" +
        "}\n"
    assert patterns.scan_source("src/data/good.grace", good).len() == 0
}

test "pat_default_tenant hits COALESCE tenant fallback only" {
    let bad = "pub fn load() {\n" +
        "    let sql = \"WHERE tenant_id = COALESCE(tenant_id, 'default')\"\n" +
        "}\n"
    let diags = patterns.scan_source("src/data/bad.grace", bad)
    assert count_rule(diags, "pat_default_tenant") == 1
    assert diags[0].line == 2

    let good = "pub fn load() {\n" +
        "    if claims.tenant == \"\" { return false }\n" +
        "    let sql = \"WHERE tenant_id = $$$$1\"\n" +
        "}\n"
    assert patterns.scan_source("src/data/good.grace", good).len() == 0
}

test "pat_thread_static_mut hits spawn with static mut and no sync wrapper" {
    let bad = "static mut g_counter: i64 = 0\n" +
        "pub fn start() {\n" +
        "    thread.spawn(|| { g_counter += 1 })\n" +
        "}\n"
    let diags = patterns.scan_source("src/runtime/bad.grace", bad)
    assert count_rule(diags, "pat_thread_static_mut") == 1
    assert diags[0].line == 3

    let sync_ok = "static mut g_counter: i64 = 0\n" +
        "pub fn start() {\n" +
        "    thread.spawn(move || { std.sync.lock() })\n" +
        "}\n"
    assert patterns.scan_source("src/runtime/sync.grace", sync_ok).len() == 0

    let spawn_only = "pub fn start() {\n" +
        "    thread.spawn(|| { let x: i64 = 1 })\n" +
        "}\n"
    assert patterns.scan_source("src/runtime/spawn.grace", spawn_only).len() == 0

    let static_only = "static mut g_counter: i64 = 0\n" +
        "pub fn bump() { g_counter += 1 }\n"
    assert patterns.scan_source("src/runtime/static.grace", static_only).len() == 0
}

test "gmodu:pattern-ignore exempts a reviewed line" {
    let src = "pub fn load() {\n" +
        "    let _ = stmt.bind_str(0, tenant) // gmodu:pattern-ignore: reviewed fixture\n" +
        "    let sql = \"SELECT * FROM orders WHERE id = $$1\" // gmodu:pattern-ignore\n" + // gmodu:harden-ignore: anti-example fixture
        "}\n" +
        "pub fn install(take self) {\n" +
        "    g_routes = self.routes // gmodu:pattern-ignore\n" +
        "}\n"
    assert patterns.scan_source("src/ignored.grace", src).len() == 0
}

test "scanners stay bounded on oversized input" {
    var sb = StringBuilder.new()
    var i = 0
    while i < 2100 {
        sb.push_str("    let _ = stmt.bind_str(0, tenant)\n")
        i += 1
    }
    let diags = patterns.scan_source("src/data/flood.grace", sb.finish())
    assert diags.len() <= patterns.MAX_FINDINGS_PER_FILE
    assert diags.len() == 200
    assert diags[0].line == 1
    assert diags[199].line == 200

    var sb2 = StringBuilder.new()
    var j = 0
    while j < 2100 {
        sb2.push_str("    let ok: i64 = 1\n")
        j += 1
    }
    sb2.push_str("    let _ = stmt.bind_str(0, tenant)\n")
    assert patterns.scan_source("src/data/beyond.grace", sb2.finish()).len() == 0
}

test "check_all scans template fixtures and the current repository with zero blockers" {
    let root = fs.make_temp_dir("gmodu_pat_")
    assert root != ""
    assert fs.mkdir_all(fs.path_join(root, "src/core"))
    assert fs.write_text(fs.path_join(root, "src/core/bad.grace"),
        "let sql = \"SELECT * FROM orders WHERE id = $$1\"\n" + // gmodu:harden-ignore: anti-example fixture
        "let _ = stmt.bind_str(0, tenant)\n")
    defer { assert fs.remove_all(root) }
    let found = patterns.check_all(root)
    assert count_rule(found, "pat_unescaped_placeholder") == 1
    assert count_rule(found, "pat_zero_based_bind") == 1

    let repo = patterns.check_all(".")
    var i = 0
    while i < repo.len() {
        assert str.eq(repo[i].severity, diagnostics.SEVERITY_BLOCKER)
        i += 1
    }
    assert repo.len() == 0
}

test "report_json is valid JSON and redacts key material" {
    var diags = Vec[diagnostics.Diagnostic].new()
    diags.push(diagnostics.from_rule("src/ai/key.grace", 7, "pat_default_tenant",
        "raw sk-live0123456789abcdef leaked")) // gmodu:pattern-ignore; gmodu:harden-ignore: redaction fixture
    let raw = patterns.report_json(diags)
    assert json.validate(raw)
    assert !str.contains(raw, "sk-live0123456789abcdef") // gmodu:pattern-ignore; gmodu:harden-ignore: redaction fixture
    assert str.contains(raw, "sk-<redacted>")
    assert str.contains(raw, "\"fix_hint\"")
    assert str.contains(raw, "\"good_example\"")
}

test "all five blocker rules fire once on a combined anti-example fixture" {
    let bad = "static mut g_routes: Vec[str] = 0\n" +
        "pub struct S { pub routes: Vec[str] }\n" +
        "pub fn install(take self) {\n" +
        "    g_routes = self.routes\n" +
        "    let sql = \"SELECT * FROM orders WHERE id = $$1\"\n" + // gmodu:harden-ignore: anti-example fixture
        "    let _ = stmt.bind_str(0, tenant)\n" +
        "    let bad = \"WHERE tenant_id = COALESCE(tenant_id, 'default')\"\n" +
        "    thread.spawn(|| { g_routes.push(\"x\") })\n" +
        "}\n"
    let diags = patterns.scan_source("src/all_bad.grace", bad)
    assert diags.len() == 5
    assert count_rule(diags, "pat_field_move_without_take") == 1
    assert count_rule(diags, "pat_unescaped_placeholder") == 1
    assert count_rule(diags, "pat_zero_based_bind") == 1
    assert count_rule(diags, "pat_default_tenant") == 1
    assert count_rule(diags, "pat_thread_static_mut") == 1
    var i = 0
    while i < diags.len() {
        assert str.eq(diags[i].severity, diagnostics.SEVERITY_BLOCKER)
        assert str.len(diags[i].fix_hint) > 0
        assert str.len(diags[i].good_example) > 0
        i += 1
    }
}
