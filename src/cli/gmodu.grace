//! gmodu CLI — architecture gate and built-in self-test.
//!
//! Subcommands:
//!   gmodu doctor <dir>   scan module import boundaries (layer architecture)
//!   gmodu harden <dir>   scan for dynamic SQL concatenation / hardcoded keys
//!   gmodu ci <dir>       run doctor + harden + built-in invariants
//!   gmodu check          print the framework's own preflight contract
//!   gmodu scaffold <sql> [--name app] [--out dir]
//!                        generate layered module skeleton from CREATE TABLE SQL
//!   gmodu policy <bundle.json | demo>
//!                        verify an Ed25519 signed policy bundle or run demo
//!   gmodu check-sql <dir> static SQL placeholder/injection check
//!   gmodu entity-spec <sql> emit read-only tenant-scoped EntitySpec & agent binding
//!   gmodu scaffold-full <sql> [--name app] [--out dir]
//!                        generate compilable layered Grace modules
//!   gmodu context <dir> [--module name] [--format json|compact|text]
//!                        extract public module contract summaries
//!   gmodu explain-rule <id | --list>
//!                        explain an audit rule with examples and fix hints
//!   gmodu ci <dir> [--json]  run all gates (JSON report and bounded log)
//!   gmodu scaffold-spec <schema.sql> [--manifest pack.json] [--name app] [--out dir]
//!                        generate compilable scope routes, module skeleton and test stub
//!   gmodu property-tests <dir> [--changed csv] [--catalog] [--out dir]
//!                        generate runnable fail-closed property test suite
//!   gmodu compliance <pack.json> [--catalog] [--role r --action a --topic t] [--format json]
//!                        validate and inject machine-readable domain compliance policy
//!   gmodu selftest       run all built-in core invariants
//!   gmodu help           show usage

use std.cli.{Cli}
use std.fs
use std.json
use std.sqlite.{Sqlite}
use std.str
use std.sys
use std.time
use core.module.{ModuleGraph, ModuleSpec}
use core.error_codes
use core.budget
use core.compliance_policy
use core.eventbus.{EventBus, Event}
use api.route
use api.jwt
use api.rbac.{RbacCatalog}
use api.middleware.{RateLimiter}
use data.migrate
use data.outbox
use data.cache.{ShardedCache}
use runtime.worker.{WorkerMailbox}
use runtime.race_governance
use cli.scaffold.{ScaffoldPlan, parse_tables, render_module, render_agents_md}
use cli.scaffold_full.{FullPlan, parse_schema, render_model, render_repository, render_api, render_package}
use cli.entity_spec
use cli.context
use cli.ai_bundle
use cli.diagnostics
use cli.verify_cmd
use cli.contract_check
use cli.budget_check
use cli.patterns
use cli.contract_hash
use cli.scaffold_spec
use cli.property_tests
use cli.policy_pack
use cli.rules
use cli.audit_rules
use cli.ci_report
use data.check_sql
use ai.guard
use ai.audit
use ai.evalsuite
use ai.policy_bundle

const GMODU_VERSION: str = "0.8.0"

fn owner_layer(path: str) -> str {
    if str.contains(path, "/core/") { return "core" }
    if str.contains(path, "/api/") { return "api" }
    if str.contains(path, "/data/") { return "data" }
    if str.contains(path, "/runtime/") { return "runtime" }
    if str.contains(path, "/ai/") { return "ai" }
    if str.contains(path, "/cli/") { return "cli" }
    ""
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

fn is_layer_ref(body: str, layer: str) -> bool {
    str.eq(body, layer) || str.starts_with(body, layer + ".") || str.starts_with(body, layer + ".*")
}

fn is_test_import(line: str) -> bool {
    let t = str.trim(line)
    if !str.starts_with(t, "use ") { return false }
    let words = str.split(t, " ")
    if words.len() < 2 { return false }
    let body = words.get(1)
    str.eq(body, "tests") || str.starts_with(body, "tests.") || str.starts_with(body, "tests.*")
}

fn layer_allows(from: str, to: str) -> bool {
    if str.len(to) == 0 || str.eq(from, to) || str.eq(from, "cli") { return true }
    if str.eq(from, "core") { return false }
    if str.eq(from, "api") { return str.eq(to, "core") }
    if str.eq(from, "data") { return str.eq(to, "core") }
    if str.eq(from, "runtime") { return str.eq(to, "core") }
    if str.eq(from, "ai") {
        return str.eq(to, "core") || str.eq(to, "data") || str.eq(to, "runtime")
    }
    false
}

fn doctor(root: str) -> i64 with fs.Read {
    let files = fs.walk_dir(root)
    var scanned: i64 = 0
    var findings = StrVec.new()
    var fi: i64 = 0
    while fi < files.len() {
        let path = files.get(fi)
        if str.ends_with(path, ".grace") {
            let from = owner_layer(path)
            if str.len(from) > 0 {
                scanned += 1
                let lines = fs.read_lines(path)
                var li: i64 = 0
                while li < lines.len() {
                    let line = lines.get(li)
                    if is_test_import(line) {
                        findings.push("fatal|src_imports_tests|" + path + "|production module must not import tests")
                    }
                    let to = imported_layer(line)
                    if str.len(to) > 0 && !layer_allows(from, to) {
                        findings.push("fatal|layer_violation|" + path + "|" + from + " -> " + to)
                    }
                    li += 1
                }
            }
        }
        fi += 1
    }
    println("gmodu doctor: scanned " + str.from_i64(scanned) + " files, " + str.from_i64(findings.len()) + " findings")
    var i: i64 = 0
    while i < findings.len() {
        println(findings.get(i))
        i += 1
    }
    if findings.len() > 0 { return 1 }
    0
}

/// Source-level race governance aligned with latest Grace
/// (`static_mut_data_race` / `captured_mut_data_race`).
fn race_governance_dir(root: str) -> i64 with fs.Read {
    let files = fs.walk_dir(root)
    var scanned: i64 = 0
    var total: i64 = 0
    var fi: i64 = 0
    while fi < files.len() {
        let path = files.get(fi)
        if str.ends_with(path, ".grace") {
            let src = fs.read_text(path)
            let rep = race_governance.audit_source(path, src)
            scanned += 1
            total += rep.findings.len()
            var j: i64 = 0
            while j < rep.findings.len() {
                let f = rep.findings[j]
                println("fatal|race_governance|" + f.file + "|" + str.from_i64(f.line) + "|" + f.code)
                j += 1
            }
        }
        fi += 1
    }
    println("gmodu race-governance: scanned " + str.from_i64(scanned) + " files, " + str.from_i64(total) + " findings")
    if total > 0 { return 1 }
    0
}

fn looks_like_secret(line: str) -> bool {
    let n = str.len(line)
    var i: i64 = 0
    while i + 3 < n {
        if str.byte_at(line, i) == 115 && str.byte_at(line, i + 1) == 107 && str.byte_at(line, i + 2) == 45 {
            var run: i64 = 0
            var j: i64 = i + 3
            while j < n {
                let c = str.byte_at(line, j)
                if (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) {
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

fn harden(root: str) -> i64 with fs.Read {
    let files = fs.walk_dir(root)
    var scanned: i64 = 0
    var findings = StrVec.new()
    var fi: i64 = 0
    while fi < files.len() {
        let path = files.get(fi)
        if str.ends_with(path, ".grace") {
            scanned += 1
            let lines = fs.read_lines(path)
            var li: i64 = 0
            while li < lines.len() {
                let line = lines.get(li)
                let trimmed = str.trim(line)
                if !str.starts_with(trimmed, "//") && !str.contains(trimmed, "gmodu:harden-ignore") {
                    if str.contains(trimmed, "\"SELECT ") || str.contains(trimmed, "\"INSERT ")
                        || str.contains(trimmed, "\"UPDATE ") || str.contains(trimmed, "\"DELETE ") {
                        if str.contains(trimmed, " +")
                            && !str.contains(trimmed, "sql_quote")
                            && !str.contains(trimmed, "str.from_i64") {
                            findings.push("fatal|dynamic_sql|" + path + "|use sql_quote / bound parameters")
                        }
                    }
                    if looks_like_secret(trimmed) {
                        findings.push("fatal|hardcoded_secret|" + path + "|load secrets from env")
                    }
                    if str.starts_with(trimmed, "extern \"C\"") {
                        findings.push("fatal|untagged_ffi|" + path + "|use extern (trusted: native) or (sandbox: wasm)")
                    }
                }
                li += 1
            }
        }
        fi += 1
    }
    println("gmodu harden: scanned " + str.from_i64(scanned) + " files, " + str.from_i64(findings.len()) + " blocking findings")
    var i: i64 = 0
    while i < findings.len() {
        println(findings.get(i))
        i += 1
    }
    if findings.len() > 0 { return 1 }
    0
}

fn selftest() -> i64 {
    // 1. Module graph
    var graph = ModuleGraph.new()
    graph.add(ModuleSpec.new("core", "foundation"))
    graph.add(ModuleSpec.new("api", "http").depends("core"))
    graph.add(ModuleSpec.new("app", "entry").depends("api").depends("core"))
    assert graph.validate()
    assert graph.order.get(0) == "core"
    assert graph.order.get(2) == "app"

    var bad = ModuleGraph.new()
    bad.add(ModuleSpec.new("a", "").depends("b"))
    bad.add(ModuleSpec.new("b", "").depends("a"))
    assert !bad.validate()

    // 2. Routes
    assert str.len(route.validate_path("/api/orders/:id")) == 0
    assert str.len(route.validate_path("/api//bad")) > 0
    assert str.len(route.validate_path("/api/*rest/extra")) > 0

    // 3. JWT + RBAC + tenant
    let secret = "gmodu-test-secret"
    let tok = jwt.sign(secret, "u-1", "t-1", "admin", "order:cancel", "web", 3600, 1000)
    let vr = jwt.verify(tok, secret, "web", 1001)
    assert vr.ok && str.eq(vr.claims.sub, "u-1")
    assert !jwt.verify(tok, "wrong", "web", 1001).ok
    assert !jwt.verify(tok, secret, "web", 5000).ok

    var cat = RbacCatalog.new()
    cat.grant("admin", "order:cancel")
    assert str.len(cat.check(vr.claims, "order:cancel", "admin", "t-1")) == 0
    assert str.eq(cat.check(vr.claims, "order:cancel", "admin", "t-2"), "tenant_mismatch")
    assert str.eq(cat.check(vr.claims, "billing:refund", "", "t-1"), "forbidden")

    // 4. Rate limiter
    var rl = RateLimiter.new(2, 100)
    assert rl.allow(0) && rl.allow(0) && !rl.allow(0)
    assert rl.allow(100)

    // 5. SQLite + migration + outbox + event bus
    var db = Sqlite.open_memory()
    assert migrate.apply(db, 1, "init", "CREATE TABLE orders(id INTEGER PRIMARY KEY, title TEXT)")
    assert migrate.current_version(db) == 1
    assert migrate.apply(db, 1, "init", "CREATE TABLE orders(id INTEGER PRIMARY KEY)")

    var bus = EventBus.new(4)
    var received = StrVec.new()
    bus.on("order.created", |ev| { let _ = received.push(ev.payload) })
    assert db.begin_immediate()
    assert db.exec("INSERT INTO orders(id,title) VALUES(1," + migrate.sql_quote("book") + ")")
    assert outbox.enqueue(db, "order.created", "1", "{\"id\":1}")
    assert db.commit()
    assert outbox.pending_count(db) == 1
    assert outbox.drain_to_bus(db, bus, 10) == 1
    assert outbox.pending_count(db) == 0
    assert received.len() == 1

    // 6. Bounded cache
    var cache = ShardedCache.new(4, 1)
    assert cache.put("a", "1", 1000, 0)
    assert str.eq(cache.get("a", 10), "1")
    assert str.len(cache.get("a", 2000)) == 0

    // 7. Bounded worker mailbox
    var mb = WorkerMailbox.new(2)
    assert mb.send("m1") && mb.send("m2") && !mb.send("m3")
    assert str.eq(mb.recv(), "m1")
    assert mb.send("m3")
    assert mb.supervise(2, true)
    assert mb.supervise(2, true)
    assert !mb.supervise(2, true)

    // 8. Fail-closed AI guard + redact
    var g = guard.Guard.new(guard.MODE_ENFORCE)
    g.allow_tool("db.query")
    g.allow_tool("db.write")
    let p_read = guard.Proposal.new("p1", "db.query", guard.RISK_READ, "orders", "select")
    let p_write = guard.Proposal.new("p2", "db.write", guard.RISK_WRITE, "orders", "insert")
    assert g.evaluate(p_read, 1000).allow
    assert !g.evaluate(p_write, 1000).allow
    g.grant("p2", 2000)
    assert g.evaluate(p_write, 1000).allow
    assert !g.evaluate(p_write, 3000).allow

    var sh = guard.Guard.new(guard.MODE_SHADOW)
    sh.allow_tool("db.write")
    assert str.eq(sh.evaluate(p_write, 1000).verdict, guard.VERDICT_SHADOW)
    assert str.eq(audit.redact("Authorization: Bearer abc123 sk-live99 password=hunter2"), "Authorization: [REDACTED] [REDACTED] password=[REDACTED]")

    // 9. EvalSuite + policy diff
    let trace = "{\"name\":\"p2\",\"tool\":\"db.write\",\"risk\":\"write\",\"target\":\"orders\",\"args\":\"{}\",\"approved\":false,\"expect\":\"shadow\"}"
    assert str.contains(evalsuite.replay_trace(trace, guard.MODE_SHADOW, g.allow_tools, 1000), "\"failed\":0")
    assert str.contains(evalsuite.policy_diff(trace, guard.MODE_SHADOW, guard.MODE_ENFORCE, g.allow_tools, 1000), "\"escalated\":1")

    println("gmodu selftest: all 9 invariant groups passed")
    0
}

fn scaffold_from_sql(sql_path: str, app_name: str, out_dir: str) -> i64 with fs.Read + fs.Write {
    let sql = fs.read_text(sql_path)
    let tables1 = parse_tables(sql)
    if tables1.len() == 0 {
        eprintln("gmodu scaffold: no CREATE TABLE statements found in " + sql_path)
        return 1
    }
    let tables2 = parse_tables(sql)
    var b1 = StringBuilder.with_capacity(str.len(app_name))
    b1.push_str(app_name)
    var b2 = StringBuilder.with_capacity(str.len(app_name))
    b2.push_str(app_name)
    var plan1 = ScaffoldPlan.new(b1.finish(), tables1)
    var plan2 = ScaffoldPlan.new(b2.finish(), tables2)
    let module_text = render_module(take plan1)
    let agents_text = render_agents_md(take plan2)
    if str.len(out_dir) > 0 {
        if !fs.mkdir_all(out_dir) {
            eprintln("gmodu scaffold: cannot create " + out_dir)
            return 1
        }
        let src_dir = fs.path_join(out_dir, "src")
        if !fs.mkdir_all(src_dir) {
            eprintln("gmodu scaffold: cannot create " + src_dir)
            return 1
        }
        let mpath = fs.path_join(src_dir, "modules.grace")
        let apath = fs.path_join(out_dir, "AGENTS.md")
        if !fs.write_text(mpath, module_text) || !fs.write_text(apath, agents_text) {
            eprintln("gmodu scaffold: write failed")
            return 1
        }
        println("gmodu scaffold: wrote " + mpath + " and " + apath)
    } else {
        print(module_text)
        print("\n--- AGENTS.md ---\n")
        print(agents_text)
    }
    0
}

fn policy_demo() -> i64 {
    var seed = Bytes.new()
    var i: i64 = 0
    while i < 32 {
        seed.push(i + 1)
        i += 1
    }
    let p = policy_bundle.Policy {
        mode: guard.MODE_SHADOW,
        allow_tools: "db.read|orders.cancel",
        max_risk: "destructive",
        expires_at: 4102444800,
    }
    let sp = policy_bundle.sign_policy(p, seed)
    let text = policy_bundle.to_bundle_json(sp)
    let parsed = policy_bundle.from_bundle_json(text)
    if !policy_bundle.verify_policy(parsed) {
        eprintln("gmodu policy demo: self-verification failed")
        return 1
    }
    println(text)
    println("gmodu policy demo: Ed25519 signature verified")
    0
}

fn policy_check(path: str) -> i64 with fs.Read {
    let text = fs.read_text(path)
    let sp = policy_bundle.from_bundle_json(text)
    if !policy_bundle.verify_policy(sp) {
        eprintln("gmodu policy: INVALID or tampered bundle: " + path)
        return 1
    }
    println("gmodu policy: VERIFIED mode=" + sp.policy.mode + " tools=" + sp.policy.allow_tools)
    0
}

fn check_sql_dir(dir: str) -> i64 with fs.Read {
    let files = fs.walk_dir(dir)
    var total: i64 = 0
    var issues: i64 = 0
    var i: i64 = 0
    while i < files.len() {
        let path = files.get(i)
        if str.ends_with(path, ".grace") && !str.starts_with(path, "tests/") && !str.contains(path, "/tests/") {
            total += 1
            let rep = check_sql.check_source(path, fs.read_text(path))
            issues += rep.issues.len()
            var j: i64 = 0
            while j < rep.issues.len() {
                let iss = rep.issues[j]
                println(iss.code + "|" + iss.file + ":" + str.from_i64(iss.line) + "|" + iss.detail)
                j += 1
            }
        }
        i += 1
    }
    println("gmodu check-sql: " + str.from_i64(total) + " files, " + str.from_i64(issues) + " issues")
    if issues > 0 { return 1 }
    0
}

fn scaffold_full_from_sql(sql_path: str, app_name: str, out_dir: str) -> i64 with fs.Read + fs.Write {
    let sql = fs.read_text(sql_path)
    let tables1 = parse_schema(sql)
    if tables1.len() == 0 {
        eprintln("gmodu scaffold-full: no CREATE TABLE statements found in " + sql_path)
        return 1
    }
    let tables2 = parse_schema(sql)
    let tables3 = parse_schema(sql)
    let tables4 = parse_schema(sql)
    var n1 = StringBuilder.with_capacity(str.len(app_name))
    n1.push_str(app_name)
    var n2 = StringBuilder.with_capacity(str.len(app_name))
    n2.push_str(app_name)
    var n3 = StringBuilder.with_capacity(str.len(app_name))
    n3.push_str(app_name)
    var n4 = StringBuilder.with_capacity(str.len(app_name))
    n4.push_str(app_name)
    var p1 = FullPlan.new(n1.finish(), tables1)
    var p2 = FullPlan.new(n2.finish(), tables2)
    var p3 = FullPlan.new(n3.finish(), tables3)
    var p4 = FullPlan.new(n4.finish(), tables4)
    let model = render_model(take p1)
    let repo = render_repository(take p2)
    let api = render_api(take p3)
    let pkg = render_package(take p4)
    if str.len(out_dir) > 0 {
        let core_dir = fs.path_join(out_dir, "src/core")
        let data_dir = fs.path_join(out_dir, "src/data")
        let api_dir = fs.path_join(out_dir, "src/api")
        if !fs.mkdir_all(core_dir) || !fs.mkdir_all(data_dir) || !fs.mkdir_all(api_dir) {
            eprintln("gmodu scaffold-full: cannot create directories under " + out_dir)
            return 1
        }
        if !fs.write_text(fs.path_join(core_dir, "models.grace"), model)
            || !fs.write_text(fs.path_join(data_dir, "repositories.grace"), repo)
            || !fs.write_text(fs.path_join(api_dir, "health.grace"), api)
            || !fs.write_text(fs.path_join(out_dir, "package.grace"), pkg) {
            eprintln("gmodu scaffold-full: write failed")
            return 1
        }
        println("gmodu scaffold-full: wrote compilable Grace modules to " + out_dir)
    } else {
        print("--- package.grace ---\n" + pkg)
        print("--- src/core/models.grace ---\n" + model)
        print("--- src/data/repositories.grace ---\n" + repo)
        print("--- src/api/health.grace ---\n" + api)
    }
    println("gmodu scaffold-full: generated modules import gmodu layers (data.migrate, api.route); place them inside a gmodu package/workspace")
    0
}

fn entity_spec_cmd(sql_path: str) -> i64 with fs.Read {
    let sql = fs.read_text(sql_path)
    let tables = parse_schema(sql)
    if tables.len() == 0 {
        eprintln("gmodu entity-spec: no CREATE TABLE statements found in " + sql_path)
        return 1
    }
    var out = StrVec.new()
    var i: i64 = 0
    while i < tables.len() {
        let t = tables[i]
        var cols = StrVec.new()
        var j: i64 = 0
        while j < t.cols.len() {
            cols.push(t.cols.get(j))
            j += 1
        }
        let spec = entity_spec.build_entity_spec(t.name, cols)
        out.push(entity_spec.spec_json(spec))
        out.push(entity_spec.agent_binding_json(spec))
        i += 1
    }
    println(out.join("\n"))
    0
}

fn run_grace_tests() -> i64 with fs.Read {
    var raw = sys.env("GRACE_BIN") ?? sys.env("GRACE_TEST_BIN") ?? ""
    if str.len(raw) == 0 {
        raw = "../grace/build/grace"
        if !fs.exists(raw) { raw = "./build/grace" }
    }
    let gbin = fs.abs_path(raw)
    let files = fs.walk_dir("tests")
    var total: i64 = 0
    var failed: i64 = 0
    var i: i64 = 0
    while i < files.len() {
        let f = files.get(i)
        if str.ends_with(f, ".grace") {
            var argv = StrVec.new()
            argv.push(gbin)
            argv.push("test")
            argv.push("--checked-arith")
            argv.push(f)
            let rc = sys.exec_capture(argv)
            total += 1
            if rc != 0 {
                failed += 1
                println("FAIL " + f + ": " + sys.last_stderr())
            }
        }
        i += 1
    }
    println("gmodu ci tests: " + str.from_i64(total) + " files, " + str.from_i64(failed) + " failed")
    if total == 0 || failed > 0 { return 1 }
    0
}

fn audit_rules_dir(dir: str) -> i64 with fs.Read {
    let files = fs.walk_dir(dir)
    var reports = Vec[audit_rules.AuditReport].new()
    var total: i64 = 0
    var i: i64 = 0
    while i < files.len() {
        let path = files.get(i)
        if str.ends_with(path, ".grace") && !str.contains(path, "/tests/")
            && !str.ends_with(path, "src/cli/rules.grace")
            && !str.ends_with(path, "src/cli/audit_rules.grace") {
            total += 1
            reports.push(audit_rules.scan_source(path, fs.read_text(path)))
        }
        i += 1
    }
    let merged = audit_rules.merge_reports(take reports)
    var msg = StringBuilder.new()
    msg.push_str("gmodu audit-rules: ")
    msg.push_str(str.from_i64(total))
    msg.push_str(" files, ")
    msg.push_str(str.from_i64(merged.blockers))
    msg.push_str(" blockers, ")
    msg.push_str(str.from_i64(merged.advisories))
    msg.push_str(" advisories")
    println(msg.finish())
    if merged.findings.len() > 0 {
        println(audit_rules.report_text(merged, 20))
    }
    if merged.blockers > 0 { return 1 }
    0
}

fn context_cmd(root: str, take module: str, format: str) -> i64 with fs.Read {
    if str.len(module) == 0 {
        let mods = context.list_modules(root)
        var i: i64 = 0
        while i < mods.len() {
            println(mods.get(i))
            i += 1
        }
        return 0
    }
    let c = context.scan_module(root, module)
    if str.eq(format, "json") {
        println(context.contract_json(c))
    } else if str.eq(format, "compact") {
        println(context.contract_compact(c))
    } else {
        println(context.contract_json(c))
    }
    0
}

fn explain_cmd(arg: str) -> i64 {
    if str.len(arg) == 0 || str.eq(arg, "--list") {
        println(rules.list_json())
        return 0
    }
    println(rules.explain(arg))
    if str.starts_with(rules.explain(arg), "unknown_rule: ") { return 1 }
    0
}

fn grace_bin_path() -> str with fs.Read {
    var raw = sys.env("GRACE_BIN") ?? sys.env("GRACE_TEST_BIN") ?? ""
    if str.len(raw) == 0 {
        raw = "../grace/build/grace"
        if !fs.exists(raw) { raw = "./build/grace" }
    }
    fs.abs_path(raw)
}

fn contract_check_dir(root: str) -> i64 with fs.Read {
    let rep = contract_check.check_all(root)
    println("gmodu contract-check: " + str.from_i64(rep.files) + " files, " +
        str.from_i64(rep.annotated) + " annotated, " + str.from_i64(rep.findings.len()) + " findings")
    var blockers: i64 = 0
    var i: i64 = 0
    while i < rep.findings.len() {
        if str.eq(rep.findings[i].severity, diagnostics.SEVERITY_BLOCKER) { blockers += 1 }
        i += 1
    }
    if blockers > 0 {
        println(diagnostics.report_text(rep.findings, 40))
        return 1
    }
    0
}

fn ai_bundle_cmd(target: str, format: str, out_path: str) -> i64 with fs.Read + fs.Write {
    let b = ai_bundle.scan_all(target)
    let body = if str.eq(format, "json") { ai_bundle.contracts_json(b) } else { ai_bundle.context_md(b) }
    if str.len(out_path) > 0 {
        if !fs.write_text(out_path, body) {
            eprintln("gmodu ai-bundle: write failed: " + out_path)
            return 1
        }
        println("gmodu ai-bundle: wrote " + out_path + " digest=" + b.digest)
        return 0
    }
    print(body)
    0
}

fn errors_cmd(format: str) -> i64 {
    let findings = error_codes.validate_catalog()
    if str.eq(format, "json") {
        println(error_codes.catalog_json())
    } else {
        println("gmodu errors: " + str.from_i64(error_codes.all_errors().len()) +
            " registered codes, " + str.from_i64(findings.len()) + " findings")
    }
    if findings.len() > 0 { return 1 }
    0
}

fn changed_vec(csv: str) -> StrVec {
    var out = StrVec.new()
    let parts = str.split(csv, ",")
    var i = 0
    while i < parts.len() {
        let p = str.trim(parts.get(i))
        if str.len(p) > 0 { out.push(p) }
        i += 1
    }
    out
}

fn verify_entry(target: str, changed_csv: str, grace_bin: str, format: str) -> i64 with fs.Read {
    let rep = verify_cmd.verify_changed(target, changed_vec(changed_csv), grace_bin)
    if str.eq(format, "json") {
        println(verify_cmd.report_json(rep))
    } else {
        println(verify_cmd.report_text(rep))
    }
    if rep.ok { return 0 }
    1
}

fn grace_version() -> str with fs.Read {
    let env_ver = sys.env("GRACE_VERSION") ?? ""
    if str.len(env_ver) > 0 { return env_ver }
    let gbin = grace_bin_path()
    if !fs.exists(gbin) { return "" }
    var argv = StrVec.new()
    argv.push(gbin)
    argv.push("--version")
    if sys.exec_capture(argv) != 0 { return "" }
    let words = str.split(sys.last_stdout(), " ")
    var i = 0
    while i < words.len() {
        let w = str.trim(words.get(i))
        if str.len(w) > 0 && str.contains(w, ".") {
            let c = str.byte_at(w, 0)
            if c >= 48 && c <= 57 { return w }
        }
        i += 1
    }
    ""
}

fn budget_dir(root: str, format: str, catalog: bool) -> i64 with fs.Read {
    if catalog {
        if str.eq(format, "json") { println(budget.catalog_json()) }
        else { println("gmodu budget catalog: " + str.from_i64(budget.all_budgets().len()) + " rules") }
        return 0
    }
    let rep = budget_check.check_all(root)
    var blockers: i64 = 0
    var advisories: i64 = 0
    var i: i64 = 0
    while i < rep.findings.len() {
        if str.eq(rep.findings[i].severity, diagnostics.SEVERITY_BLOCKER) { blockers += 1 }
        else { advisories += 1 }
        i += 1
    }
    if str.eq(format, "json") {
        println(budget_check.report_json(rep))
    } else {
        println("gmodu budget: " + str.from_i64(budget.all_budgets().len()) +
            " rules, " + str.from_i64(rep.files) + " files, " +
            str.from_i64(blockers) + " blockers, " + str.from_i64(advisories) + " advisories")
        if rep.findings.len() > 0 { println(budget_check.report_text(rep, 40)) }
    }
    if blockers > 0 { return 1 }
    0
}

fn patterns_dir(root: str, format: str, catalog: bool) -> i64 with fs.Read {
    if catalog {
        if str.eq(format, "json") { println(patterns.catalog_json()) }
        else { println("gmodu patterns catalog: " + str.from_i64(patterns.all_patterns().len()) + " patterns") }
        return 0
    }
    let diags = patterns.check_all(root)
    var blockers: i64 = 0
    var i: i64 = 0
    while i < diags.len() {
        if str.eq(diags[i].severity, diagnostics.SEVERITY_BLOCKER) { blockers += 1 }
        i += 1
    }
    if str.eq(format, "json") {
        println(patterns.report_json(diags))
    } else {
        println("gmodu patterns: " + str.from_i64(patterns.all_patterns().len()) +
            " patterns, " + str.from_i64(diags.len()) + " findings")
        if diags.len() > 0 { println(diagnostics.report_text(diags, 40)) }
    }
    if blockers > 0 { return 1 }
    0
}

fn contract_hash_cmd(target: str, expected: str, format: str) -> i64 with fs.Read {
    let d = contract_hash.compute(target, grace_version(), expected)
    if str.eq(format, "json") { println(contract_hash.to_json(d)) }
    else { println(contract_hash.report_text(d)) }
    if d.compatible { return 0 }
    1
}

fn scaffold_spec_cmd(sql_path: str, manifest_path: str, app_name: str, out_dir: str) -> i64 with fs.Read + fs.Write {
    if !fs.exists(sql_path) {
        eprintln("gmodu scaffold-spec: schema not found: " + sql_path)
        return 1
    }
    let sql = fs.read_text(sql_path)
    var manifest = ""
    if str.len(manifest_path) > 0 {
        if !fs.exists(manifest_path) {
            eprintln("gmodu scaffold-spec: manifest not found: " + manifest_path)
            return 1
        }
        manifest = fs.read_text(manifest_path)
    }
    let plan = scaffold_spec.plan_from_spec(sql, manifest, app_name)
    println(scaffold_spec.report_json(plan))
    if plan.findings.len() > 0 { return 1 }
    if str.len(out_dir) == 0 { return 0 }
    let written = scaffold_spec.write_plan(plan, out_dir)
    println(written)
    if str.starts_with(written, "error|") { return 1 }
    0
}

fn property_tests_cmd(root: str, changed: str, out_dir: str, catalog: bool, format: str) -> i64 with fs.Read + fs.Write {
    if catalog {
        if str.eq(format, "json") { println(property_tests.catalog_json()) }
        else { println("gmodu property-tests catalog: " + str.from_i64(property_tests.all_properties().len()) + " properties") }
        return 0
    }
    var list = StrVec.new()
    if str.len(changed) > 0 { list = str.split(changed, ",") }
    let suite = property_tests.build_suite(root, list)
    if str.eq(format, "json") {
        println(property_tests.report_json(suite))
    } else {
        println("gmodu property-tests: " + str.from_i64(suite.files) +
            " files, " + str.from_i64(suite.cases.len()) +
            " cases, " + str.from_i64(suite.findings.len()) + " findings")
    }
    if str.len(out_dir) > 0 {
        let path = property_tests.write_suite(suite, out_dir)
        println(path)
        if str.starts_with(path, "error|") { return 1 }
    }
    var blockers: i64 = 0
    var i: i64 = 0
    while i < suite.findings.len() {
        if str.eq(suite.findings[i].severity, diagnostics.SEVERITY_BLOCKER) { blockers += 1 }
        i += 1
    }
    if blockers > 0 { return 1 }
    0
}

fn compliance_cmd(pack_path: str, role: str, action: str, topic: str, catalog: bool, format: str) -> i64 with fs.Read {
    if catalog {
        if str.eq(format, "json") { println(compliance_policy.catalog_json()) }
        else { println("gmodu compliance catalog: " + str.from_i64(compliance_policy.all_rules().len()) + " rules") }
        return 0
    }
    let rule_findings = compliance_policy.validate_rules()
    if rule_findings.len() > 0 {
        eprintln("gmodu compliance: " + str.from_i64(rule_findings.len()) + " invalid policy rules")
        return 1
    }
    if !fs.exists(pack_path) {
        eprintln("gmodu compliance: pack not found: " + pack_path)
        return 1
    }
    let p = policy_pack.check_pack(policy_pack.parse_pack(fs.read_text(pack_path)))
    if p.findings.len() > 0 { return 1 }
    if str.len(role) > 0 {
        let eff_action = if str.len(action) == 0 { compliance_policy.ACTION_ASSESSMENT } else { action }
        var topics = StrVec.new()
        if str.len(topic) > 0 { topics.push(topic) }
        let d = compliance_policy.evaluate(role, eff_action,
            topics, p.required_flags.clone(), false, 0)
        let allowed = d.allowed
        println(compliance_policy.decision_json(d))
        let ctx = policy_pack.inject_context(p, role, eff_action)
        println(ctx)
        if !allowed { return 1 }
        return 0
    }
    if str.eq(format, "json") { println(policy_pack.report_json(p)) }
    else {
        println("gmodu compliance: pack=" + p.pack_code + " version=" + p.version +
            " deny_topics=" + str.from_i64(p.deny_topics.len()) +
            " flags=" + str.from_i64(p.required_flags.len()) +
            " approvals=" + str.from_i64(p.approvals.len()) +
            " findings=" + str.from_i64(p.findings.len()))
    }
    0
}

fn compliance_gate(root: str) -> i64 with fs.Read {
    let rule_findings = compliance_policy.validate_rules()
    if rule_findings.len() > 0 {
        eprintln("gmodu compliance-policy: " + str.from_i64(rule_findings.len()) + " invalid rules")
        return 1
    }
    let pack_path = fs.path_join(fs.path_join(root, "examples/healing_mvp"), "pack_healing.json")
    if !fs.exists(pack_path) {
        eprintln("gmodu compliance-policy: missing " + pack_path)
        return 1
    }
    let p = policy_pack.check_pack(policy_pack.parse_pack(fs.read_text(pack_path)))
    if p.findings.len() > 0 {
        eprintln(policy_pack.report_json(p))
        return 1
    }
    let ctx = policy_pack.inject_context(p, "admin", compliance_policy.ACTION_ASSESSMENT)
    if !json.validate(ctx) {
        eprintln("gmodu compliance-policy: invalid injected policy context")
        return 1
    }
    0
}

fn main() -> i64 with fs.Read + fs.Write {
    var cmd = Cli.new("gmodu", GMODU_VERSION, "Grace modular monolith & fail-closed AI framework")
    cmd.opt("name", "n", "app", "Application name for scaffold")
    cmd.opt("out", "o", "", "Output directory (default: print to stdout)")
    cmd.opt("format", "f", "text", "Output format (json|compact|text)")
    cmd.opt("module", "m", "", "Module name for context command")
    cmd.opt("changed", "c", "", "Comma-separated changed file paths for verify")
    cmd.opt("expect", "e", "", "Expected contract digest for contract-hash")
    cmd.opt("manifest", "p", "", "Industry Pack Manifest JSON for scaffold-spec")
    cmd.opt("role", "r", "", "Role for compliance policy evaluation")
    cmd.opt("action", "a", "", "Action for compliance policy evaluation")
    cmd.opt("topic", "t", "", "Topic to evaluate against deny_topics")
    cmd.flag("catalog", "l", "Print rule/budget/pattern/property catalog")
    cmd.flag("json", "j", "Emit JSON CI report")
    let _ = cmd.parse()
    if cmd.wants_help() {
        print(cmd.help_text())
        return 0
    }
    if cmd.wants_version() {
        println("gmodu " + GMODU_VERSION)
        return 0
    }
    let sub = cmd.subcommand()
    let target = if cmd.pos_count() > 1 { cmd.pos(1) } else { "." }
    if str.eq(sub, "doctor") { return doctor(target) }
    if str.eq(sub, "harden") { return harden(target) }
    if str.eq(sub, "ci") {
        let d = doctor(target)
        let h = harden(target)
        let s = selftest()
        let t = run_grace_tests()
        let q = check_sql_dir(target)
        let a = audit_rules_dir(target)
        let r = race_governance_dir(target)
        let c = contract_check_dir(target)
        let b = budget_dir(target, "text", false)
        let p = patterns_dir(target, "text", false)
        let cp = compliance_gate(target)
        var rep = ci_report.new()
        rep.add("doctor", d == 0, "layer import boundary")
        rep.add("harden", h == 0, "dynamic SQL / secrets / FFI")
        rep.add("selftest", s == 0, "built-in invariants")
        rep.add("tests", t == 0, "grace test --checked-arith")
        rep.add("check-sql", q == 0, "SQL placeholder and injection check")
        rep.add("audit-rules", a == 0, "b32/b33/b34/b35 audit rules")
        rep.add("race", r == 0, "latest Grace race-freedom governance")
        rep.add("contract-annotations", c == 0, "declarative invariant annotations")
        rep.add("resource-budget", b == 0, "bounded resources and timeout gates")
        rep.add("golden-patterns", p == 0, "incident-derived golden/anti-pattern rules")
        rep.add("compliance-policy", cp == 0, "domain crisis/deny-topic/approval policy pack")
        let final_rep = rep.finalize()
        if cmd.has("json") {
            println(ci_report.to_json(final_rep))
            return ci_report.exit_code(final_rep)
        }
        if ci_report.exit_code(final_rep) != 0 {
            println(ci_report.limited_log(final_rep, 40))
            return 1
        }
        println("gmodu ci: PASS")
        return 0
    }
    if str.eq(sub, "check") {
        println("gmodu check: layer architecture = core <- {api,data,runtime} <- ai <- cli")
        println("gmodu check: pre-serve gates = module graph + route catalog + capability firewall")
        println("gmodu check: P1 = singleflight + outbox retry/DLQ + supervisor/HotBus/pool + OpenAPI schema")
        println("gmodu check: P2 = Redis RESP + ClusterView/dlock + Ed25519 policy bundle + gRPC/OTLP wire + scaffold")
        println("gmodu check: P3 = Raft cluster/snapshot + gRPC server + OTLP sampling + context/explain-rule/ci --json")
        return 0
    }
    if str.eq(sub, "scaffold") {
        let sql_path = if cmd.pos_count() > 1 { cmd.pos(1) } else { "" }
        if str.len(sql_path) == 0 {
            eprintln("usage: gmodu scaffold <schema.sql> [--name app] [--out dir]")
            return 1
        }
        return scaffold_from_sql(sql_path, cmd.get("name"), cmd.get("out"))
    }
    if str.eq(sub, "policy") {
        let arg = if cmd.pos_count() > 1 { cmd.pos(1) } else { "demo" }
        if str.eq(arg, "demo") { return policy_demo() }
        let path = if str.eq(arg, "check") && cmd.pos_count() > 2 { cmd.pos(2) } else { arg }
        return policy_check(path)
    }
    if str.eq(sub, "check-sql") { return check_sql_dir(target) }
    if str.eq(sub, "scaffold-full") {
        let sql_path = if cmd.pos_count() > 1 { cmd.pos(1) } else { "" }
        if str.len(sql_path) == 0 {
            eprintln("usage: gmodu scaffold-full <schema.sql> [--name app] [--out dir]")
            return 1
        }
        return scaffold_full_from_sql(sql_path, cmd.get("name"), cmd.get("out"))
    }
    if str.eq(sub, "entity-spec") {
        let sql_path = if cmd.pos_count() > 1 { cmd.pos(1) } else { "" }
        if str.len(sql_path) == 0 {
            eprintln("usage: gmodu entity-spec <schema.sql>")
            return 1
        }
        return entity_spec_cmd(sql_path)
    }
    if str.eq(sub, "context") { return context_cmd(target, cmd.get("module"), cmd.get("format")) }
    if str.eq(sub, "ai-bundle") {
        return ai_bundle_cmd(target, cmd.get("format"), cmd.get("out"))
    }
    if str.eq(sub, "errors") { return errors_cmd(cmd.get("format")) }
    if str.eq(sub, "verify") {
        return verify_entry(target, cmd.get("changed"), grace_bin_path(), cmd.get("format"))
    }
    if str.eq(sub, "budget") {
        return budget_dir(target, cmd.get("format"), cmd.has("catalog"))
    }
    if str.eq(sub, "patterns") {
        return patterns_dir(target, cmd.get("format"), cmd.has("catalog"))
    }
    if str.eq(sub, "contract-hash") {
        return contract_hash_cmd(target, cmd.get("expect"), cmd.get("format"))
    }
    if str.eq(sub, "scaffold-spec") {
        let sql_path = if cmd.pos_count() > 1 { cmd.pos(1) } else { "" }
        if str.len(sql_path) == 0 {
            eprintln("usage: gmodu scaffold-spec <schema.sql> [--manifest pack.json] [--name app] [--out dir]")
            return 1
        }
        return scaffold_spec_cmd(sql_path, cmd.get("manifest"), cmd.get("name"), cmd.get("out"))
    }
    if str.eq(sub, "property-tests") {
        return property_tests_cmd(target, cmd.get("changed"), cmd.get("out"),
            cmd.has("catalog"), cmd.get("format"))
    }
    if str.eq(sub, "compliance") {
        let arg = if cmd.pos_count() > 1 { cmd.pos(1) } else { "examples/healing_mvp/pack_healing.json" }
        return compliance_cmd(arg, cmd.get("role"), cmd.get("action"), cmd.get("topic"),
            cmd.has("catalog"), cmd.get("format"))
    }
    if str.eq(sub, "explain-rule") {
        let arg = if cmd.pos_count() > 1 { cmd.pos(1) } else { "" }
        return explain_cmd(arg)
    }
    if str.eq(sub, "selftest") { return selftest() }
    println("unknown subcommand '" + sub + "'; try 'gmodu --help'")
    1
}
