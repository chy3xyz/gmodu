//! Static rule catalog and human-readable explanations for gmodu gates.
//!
//! Pure in-memory documentation for the rules enforced by `gmodu doctor`,
//! `gmodu harden`, `gmodu check-sql`, startup guardrails and tenant/auth gates.
//! Each entry records severity, exact condition, bad/good examples, ignore
//! syntax and a concrete fix hint.

use std.str
use std.json.{JsonBuilder}

/// Documentation record for one static rule.
pub struct RuleDoc {
    pub id: str,
    pub severity: str,
    pub summary: str,
    pub exact_condition: str,
    pub bad_example: str,
    pub good_example: str,
    pub ignore_syntax: str,
    pub fix_hint: str,
}

/// Returns the full ordered catalog of documented rules (12 entries).
pub fn all_rules() -> Vec[RuleDoc] {
    var rules = Vec[RuleDoc].new()
    rules.push(RuleDoc {
        id: "b32",
        severity: "fatal",
        summary: "Tenant-scoped statement is missing a WHERE predicate on the tenant column.",
        exact_condition: "SELECT/UPDATE/DELETE targets a tenant-scoped table and has WHERE id without a tenant predicate; framework gmodu_* metadata tables are exempt.",
        bad_example: "SELECT * FROM orders WHERE id = ?",
        good_example: "SELECT * FROM orders WHERE tenant_id = ? AND id = ?",
        ignore_syntax: "// audit: ignore b32 or // tenant: global on the reviewed line",
        fix_hint: "Add an explicit tenant_id equality predicate bound to the verified JWT tenant claim before any other filter.",
    })
    rules.push(RuleDoc {
        id: "b33",
        severity: "advisory",
        summary: "Query falls back to a default tenant when the tenant claim is absent.",
        exact_condition: "SQL or repository code uses COALESCE(tenant_id, <default>) or an empty/default tenant substitution instead of rejecting the request.",
        bad_example: "WHERE tenant_id = COALESCE(?, 'default')",
        good_example: "if claims.tenant == \"\" { return Problem.new(403, \"tenant_mismatch\", \"missing tenant\", \"\") }",
        ignore_syntax: "// audit: ignore b33 on the reviewed line",
        fix_hint: "Fail closed on a missing tenant claim; never share a default tenant across customers.",
    })
    rules.push(RuleDoc {
        id: "b34",
        severity: "advisory",
        summary: "JWT-protected route declares no permission or roles in RouteMeta.",
        exact_condition: "RouteSpec.new registers a route whose RouteMeta.auth is jwt while both permission and roles are empty.",
        bad_example: "RouteSpec.new(\"POST\", \"/orders\", handler, RouteMeta.new())",
        good_example: "RouteSpec.new(\"POST\", \"/orders\", handler, RouteMeta.new().with_permission(\"order:create\"))",
        ignore_syntax: "// audit: ignore b34 or explicit .permission = \"\"",
        fix_hint: "Attach with_permission or with_roles so the RBAC catalog can enforce least privilege.",
    })
    rules.push(RuleDoc {
        id: "b35",
        severity: "advisory",
        summary: "HTTP response serializes raw entity fields instead of a response DTO.",
        exact_condition: "Response.json or a JSON builder receives a persistence row/model containing tenant_id, password_hash or internal columns without explicit projection.",
        bad_example: "Response.json(row.to_json())",
        good_example: "Response.json(OrderView { id: row.id, title: row.title }.to_json())",
        ignore_syntax: "// audit: ignore b35 on the reviewed line",
        fix_hint: "Project onto a dedicated response struct and never expose internal columns or secrets.",
    })
    rules.push(RuleDoc {
        id: "dynamic_sql",
        severity: "fatal",
        summary: "SQL statement is assembled by string concatenation.",
        exact_condition: "A non-comment line containing a quoted SQL keyword (SELECT/INSERT/UPDATE/DELETE) is concatenated with + without sql_quote or bound parameters.",
        bad_example: "\"SELECT * FROM orders WHERE id = \" + user_input", // gmodu:harden-ignore: rule documentation example
        good_example: "\"SELECT * FROM orders WHERE id = \" + sql_quote(user_input)",
        ignore_syntax: "gmodu:harden-ignore: static SQL arithmetic",
        fix_hint: "Use bound placeholders or data.migrate.sql_quote for every external value.",
    })
    rules.push(RuleDoc {
        id: "hardcoded_secret",
        severity: "fatal",
        summary: "Hardcoded API key or secret token found in source.",
        exact_condition: "A non-comment line contains an sk- prefix followed by at least 12 alphanumeric characters (gmodu harden secret heuristic).",
        bad_example: "const KEY: str = \"sk-live0123456789abcdef\"", // gmodu:harden-ignore: rule documentation example
        good_example: "let key = sys.env(\"GMODU_API_KEY\") ?? \"\"",
        ignore_syntax: "gmodu:harden-ignore: non-production test fixture",
        fix_hint: "Load credentials from environment or ai.keyring, and rotate any committed secret.",
    })
    rules.push(RuleDoc {
        id: "untagged_ffi",
        severity: "fatal",
        summary: "Untagged extern C declaration bypasses the FFI capability gate.",
        exact_condition: "A source line starts with extern \"C\" without an explicit (trusted: native) or (sandbox: wasm) tag.",
        bad_example: "extern \"C\" fn malloc(size: u64) -> u64",
        good_example: "extern (sandbox: wasm) \"C\" fn compute(ptr: i64) -> i64",
        ignore_syntax: "gmodu:harden-ignore: audited native binding",
        fix_hint: "Declare an explicit trust/sandbox tag and keep package.grace ffi set to .Deny by default.",
    })
    rules.push(RuleDoc {
        id: "layer_import",
        severity: "fatal",
        summary: "Import violates the gmodu layered architecture.",
        exact_condition: "doctor sees owner_layer(from) -> imported_layer(to) rejected by layer_allows: core imports no internal layer; api/data/runtime import core; ai imports core/data/runtime; cli imports any layer.",
        bad_example: "use data.migrate in src/core/order.grace",
        good_example: "use core.problem in src/data/orders.grace",
        ignore_syntax: "No inline ignore in gmodu doctor; fix the import direction",
        fix_hint: "Move the dependency down a layer or define an interface in core and run gmodu doctor.",
    })
    rules.push(RuleDoc {
        id: "bounded_global",
        severity: "fatal",
        summary: "Unregistered static mut slot permits unsynchronized shared state.",
        exact_condition: "WorkerPolicy checks a used static mut slot absent from allowed_static_slots, or configured workers exceeds MAX_SAFE_WORKERS (1).",
        bad_example: "static mut g_cache: Dict[str, str] = Dict.new() // unregistered",
        good_example: "policy.allow_slot(\"g_cache\") with HttpServer.workers() == 1",
        ignore_syntax: "WorkerPolicy.allow_slot(slot) registration, not an inline comment",
        fix_hint: "Register each controlled slot explicitly or replace it with a bounded owned handle.",
    })
    rules.push(RuleDoc {
        id: "unbounded_cache",
        severity: "advisory",
        summary: "Cache or in-memory map grows without capacity or TTL bounds.",
        exact_condition: "A cache/map lacks a finite capacity and eviction or TTL, or ShardedCache is constructed with capacity <= 0.",
        bad_example: "ShardedCache.new(4, 0)",
        good_example: "ShardedCache.new(4, 256) with put(key, val, ttl_ms, now_ms)",
        ignore_syntax: "gmodu:harden-ignore: bounded by external lifecycle",
        fix_hint: "Set a finite capacity and TTL so memory cannot grow with untrusted input.",
    })
    rules.push(RuleDoc {
        id: "sql_placeholder_gap",
        severity: "fatal",
        summary: "Numbered SQL placeholders have a gap, duplicate, zero or mixed styles.",
        exact_condition: "check_placeholder_balance returns sql_param_zero, sql_param_gap or sql_mixed_placeholders for a SQL literal.",
        bad_example: "mixed placeholder styles: WHERE tenant_id = ? AND id = $$3",
        good_example: "SELECT * FROM orders WHERE tenant_id = ? AND id = ?",
        ignore_syntax: "No inline ignore in gmodu check-sql; fix the statement",
        fix_hint: "Use one placeholder style with contiguous numbering matching the bound argument list.",
    })
    rules.push(RuleDoc {
        id: "weak_secret",
        severity: "advisory",
        summary: "Secret fails the minimum entropy and length policy.",
        exact_condition: "ai.kms classifies a loaded kid|secret entry as weak (too short or low entropy) and returns kms_weak_secret.",
        bad_example: "kms-live|password123",
        good_example: "kms-live|<32+ random bytes provisioned via ai.keyring>",
        ignore_syntax: "gmodu:harden-ignore: non-production fixture only",
        fix_hint: "Generate at least 32 random bytes per secret and store it in ai.keyring.",
    })
    rules
}

/// Case-insensitive rule lookup; returns the catalog index or `-1`.
pub fn find_rule(id: str) -> i64 {
    let want = str.to_lower(id)
    let docs = all_rules()
    var i = 0
    while i < docs.len() {
        if str.eq(str.to_lower(docs[i].id), want) { return i }
        i += 1
    }
    -1
}

/// Renders all six explanation fields plus id and severity as stable text.
pub fn explain(id: str) -> str {
    let idx = find_rule(id)
    if idx < 0 { return "unknown_rule: " + id }
    let docs = all_rules()
    let r = docs[idx]
    var sb = StringBuilder.new()
    sb.push_str("rule: " + r.id + "\n")
    sb.push_str("severity: " + r.severity + "\n")
    sb.push_str("summary: " + r.summary + "\n")
    sb.push_str("exact_condition: " + r.exact_condition + "\n")
    sb.push_str("bad_example: " + r.bad_example + "\n")
    sb.push_str("good_example: " + r.good_example + "\n")
    sb.push_str("ignore_syntax: " + r.ignore_syntax + "\n")
    sb.push_str("fix_hint: " + r.fix_hint + "\n")
    sb.finish()
}

/// Renders `{"rules":[{"id":...,"severity":...,"summary":...},...]}`.
pub fn list_json() -> str {
    let docs = all_rules()
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.key("rules")
    jb.begin_arr()
    var i = 0
    while i < docs.len() {
        let r = docs[i]
        jb.begin_obj()
        jb.kv_str("id", r.id)
        jb.kv_str("severity", r.severity)
        jb.kv_str("summary", r.summary)
        jb.end_obj()
        i += 1
    }
    jb.end_arr()
    jb.end_obj()
    jb.finish()
}
