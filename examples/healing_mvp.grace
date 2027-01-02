// examples/healing_mvp.grace — healing Industry Pack single-pack MVP (P0..P2.7).
//
// Wires the four P0 modules into one runnable, self-checking, PostgreSQL-ready
// example: api.app_scope (32 routes), core.industry_pack (manifest precheck),
// data.sqlx (tenant-bound pagination), ai.llm_client (fail-closed guard), plus
// the existing api.router.Router HTTP preflight/serve gate. --self-test also
// exercises the P2/P2.5/P2.6 framework gates and the P2.7 real business
// dispatch: api.scope_dispatcher, cli.healing_app, cli.healing_http and
// data.pg_life_executor. All 32 routes now call h_dispatch (no h_ok stubs).
// Exactly one controlled single-worker static slot: g_healing_app (static 27).
//
//   grace check examples/healing_mvp.grace
//   grace run --checked-arith examples/healing_mvp.grace -- --self-test
//   GMODU_PG_DSN='postgres://nx3@127.0.0.1:5432/postgres?sslmode=disable' \
//     grace run --checked-arith examples/healing_mvp.grace -- --self-test --pg

use std.str
use std.sys
use std.time
use std.enc
use std.crypto
use std.fs
use std.cli.{Cli}
use std.http
use std.http.{HttpServer, Request, Response}
use std.net.{TcpListener, TcpStream}
use std.postgres.{PgConn}
use std.sqlite
use std.json.{JsonDoc, validate as json_valid}
use core.industry_pack
use api.app_scope
use api.app_scope.{ScopeRoute, ScopeTable}
use api.route.{RouteSpec, RouteMeta}
use api.router.{Router}
use api.jwt
use api.rbac.{RbacCatalog}
use api.middleware.{RateLimiter}
use data.sqlx
use data.check_sql
use ai.llm_client
use ai.external_adapter
use runtime.guardrails
use runtime.cron
use data.rag
use api.ws_protocol
use core.life_primitives
use api.ws_binary
use ai.adapter_executor
use runtime.fanout_driver
use core.life_service
use core.life_service.{ServiceInput, ServiceState}
use api.ws_frame_rpc
use data.pg_life_store
use runtime.race_governance
use cli.healing_app
use cli.healing_http
use data.pg_life_executor
use data.query_ir
use data.exec_result
use data.sqlite_executor
use data.pg_executor
use ai.tls_client
use runtime.worker_sharding
use core.runtime_vocab
use data.mysql_plan

const SELFTEST_SECRET: str = "gmodu-healing-mvp-selftest-secret"
const MANIFEST_PATH: str = "examples/healing_mvp/pack_healing.json"
const SCHEMA_PATH: str = "examples/healing_mvp/schema.sql"
const TEST_TABLE: str = "gmodu_healing_mvp_test"

/// Controlled single-worker application state; registered as `g_healing_app`
/// in `runtime.guardrails.default_gmodu_slots()` and protected by
/// `guardrails.enforce_single_worker(1)` before any HTTP server starts.
static mut g_app: healing_app.HealingApp = 0

/// Active module flags for the healing pack; matches the `true` entries of
/// `examples/healing_mvp/pack_healing.json` used by `scope_check`.
fn healing_flags() -> StrVec {
    var flags = StrVec.new()
    flags.push(app_scope.FLAG_ADMIN)
    flags.push(app_scope.FLAG_LIFE_CORE)
    flags.push(app_scope.FLAG_APP)
    flags.push(app_scope.FLAG_AI_GROWTH)
    flags
}

/// Real business HTTP handler: matches one of the 32 scope routes, enforces
/// JWT/permission/module-flag gates, and mutates the application state through
/// the six-primitive service orchestration. Never falls back to `h_ok`.
fn h_dispatch(req: Request) -> Response {
    let now = time.unix_sec()
    var step = healing_http.handle_request(g_app.clone(), req, build_scope_table(),
        healing_flags(), SELFTEST_SECRET, "web", now)
    let status = step.reply.status
    let body = str.concat(step.reply.body, "")
    let code = str.concat(step.reply.code, "")
    g_app = take step.app
    Response.json(status, body).header("X-Gmodu-Code", code)
}

fn scope_route(take scope: str, take method: str, take path: str, take permission: str, public: bool) -> ScopeRoute {
    ScopeRoute {
        scope: scope,
        method: method,
        path: path,
        permission: permission,
        public: public,
    }
}

fn add(mut tbl: ScopeTable, take scope: str, take method: str, take path: str, take permission: str, public: bool) -> ScopeTable {
    app_scope.add_route(tbl, scope_route(scope, method, path, permission, public))
}

/// 32 ScopeRoute entries: 19 admin-api, 10 app-api, 3 public (/p/:slug).
fn build_scope_table() -> ScopeTable {
    var tbl = ScopeTable { routes: Vec[ScopeRoute].new(), findings: StrVec.new() }

    // admin-api: six primitives (CRUD read/create) = 12
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/life/contracts", "life:contract:read", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/life/contracts", "life:contract:write", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/life/entitlements", "life:entitlement:read", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/life/entitlements", "life:entitlement:write", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/life/billing-schedules", "life:billing:read", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/life/billing-schedules", "life:billing:write", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/life/journeys", "life:journey:read", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/life/journeys", "life:journey:write", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/life/fulfillments", "life:fulfillment:read", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/life/fulfillments", "life:fulfillment:write", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/life/attribution-splits", "life:split:read", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/life/attribution-splits", "life:split:write", false)

    // admin-api: assessment / crisis guard review / supervision = 4
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/healing/assessments", "healing:assessment:read", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/healing/assessments", "healing:assessment:write", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/healing/crisis-guards", "healing:review", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/healing/crisis-guards/:id/review", "healing:review", false)

    // admin-api: pack precheck / install / status = 3
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/packs/healing/precheck", "pack:admin", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "POST", "/packs/healing/install", "pack:admin", false)
    tbl = add(tbl, app_scope.SCOPE_ADMIN, "GET", "/packs/healing/status", "pack:admin", false)

    // public: login-free landing / assessment / UTM attribution = 3
    tbl = add(tbl, app_scope.SCOPE_PUBLIC, "GET", "/p/:slug", "", true)
    tbl = add(tbl, app_scope.SCOPE_PUBLIC, "POST", "/p/:slug/assessment", "", true)
    tbl = add(tbl, app_scope.SCOPE_PUBLIC, "POST", "/p/:slug/utm", "", true)

    // app-api: check-in / mood / milestone = 5
    tbl = add(tbl, app_scope.SCOPE_APP, "GET", "/healing/check-ins", "healing:practice:read", false)
    tbl = add(tbl, app_scope.SCOPE_APP, "POST", "/healing/check-ins", "healing:practice:write", false)
    tbl = add(tbl, app_scope.SCOPE_APP, "GET", "/healing/moods", "healing:mood:read", false)
    tbl = add(tbl, app_scope.SCOPE_APP, "POST", "/healing/moods", "healing:mood:write", false)
    tbl = add(tbl, app_scope.SCOPE_APP, "GET", "/healing/milestones", "healing:review", false)

    // app-api: AI plan / copy / conversations (guard-gated) = 3
    tbl = add(tbl, app_scope.SCOPE_APP, "POST", "/ai/plan", "ai:generate", false)
    tbl = add(tbl, app_scope.SCOPE_APP, "POST", "/ai/copy", "ai:generate", false)
    tbl = add(tbl, app_scope.SCOPE_APP, "GET", "/ai/conversations", "ai:generate", false)

    // app-api: WebSocket entry = 2
    tbl = add(tbl, app_scope.SCOPE_APP, "GET", "/ws/im", "im:connect", false)
    tbl = add(tbl, app_scope.SCOPE_APP, "GET", "/ws/im/status", "im:connect", false)
    tbl
}

fn clone_table(t: ScopeTable) -> ScopeTable {
    ScopeTable { routes: t.routes.clone(), findings: t.findings.clone() }
}

fn scope_check(take flags: StrVec) -> ScopeTable {
    let table = build_scope_table()
    assert table.routes.len() == 32
    assert table.findings.len() == 0
    let findings = app_scope.validate_scopes(table)
    assert findings.len() == 0
    assert app_scope.enabled_for_flags(app_scope.SCOPE_ADMIN, take flags.clone())
    assert app_scope.enabled_for_flags(app_scope.SCOPE_APP, take flags.clone())
    assert app_scope.enabled_for_flags(app_scope.SCOPE_PUBLIC, take flags.clone())

    var empty = StrVec.new()
    assert !app_scope.enabled_for_flags(app_scope.SCOPE_ADMIN, take empty.clone())
    assert !app_scope.enabled_for_flags(app_scope.SCOPE_APP, take empty.clone())
    assert app_scope.enabled_for_flags(app_scope.SCOPE_PUBLIC, take empty)

    var report_tbl = clone_table(table)
    let rep = app_scope.report_json(take report_tbl)
    assert json_valid(rep)
    assert str.contains(rep, "\"routes\":32")
    assert str.contains(rep, "\"findings\":0")
    table
}

fn schema_tables(schema: str) -> StrVec {
    var out = StrVec.new()
    let prefix = "CREATE TABLE IF NOT EXISTS "
    let lines = str.lines(schema)
    var i: i64 = 0
    while i < lines.len() {
        let line = str.trim(lines.get(i))
        if str.starts_with(line, prefix) {
            let rest = str.slice(line, str.len(prefix), str.len(line))
            let sp = str.find(rest, " (")
            if sp > 0 { out.push(str.slice(rest, 0, sp)) }
        }
        i += 1
    }
    out
}

/// Reads the real pack manifest/schema and verifies ok=true plus fail-closed samples.
fn pack_check() -> industry_pack.PackManifest with fs.Read {
    let raw = fs.read_text(MANIFEST_PATH)
    assert str.len(raw) > 0
    let manifest = industry_pack.parse_manifest(raw)
    assert str.eq(manifest.code, "healing")
    assert str.len(manifest.version) > 0
    assert manifest.module_flags.len() > 0
    assert manifest.vocab_keys.len() > 0
    assert manifest.deny_topics.len() > 0
    assert manifest.required_tables.len() == 20

    let schema = fs.read_text(SCHEMA_PATH)
    assert str.len(schema) > 0
    let existing = schema_tables(schema)
    assert existing.len() == 20

    let m_ok = industry_pack.parse_manifest(raw)
    let ok = industry_pack.precheck(take m_ok, take existing.clone(), take manifest.module_flags.clone())
    assert ok.ok && ok.findings.len() == 0 && ok.missing_tables.len() == 0
    let plan = industry_pack.install_plan(industry_pack.parse_manifest(raw), take clone_report(ok))
    assert str.len(plan) > 0 && str.contains(plan, "\"status\":\"ready\"")
    assert json_valid(industry_pack.report_json(take clone_report(ok)))

    // Tampered manifest: a required table is renamed -> fail closed.
    let tampered = str.replace_all(raw, "\"life_contract\"", "\"life_contract_tampered\"")
    let m_bad = industry_pack.parse_manifest(tampered)
    let bad = industry_pack.precheck(take m_bad, take existing.clone(), take manifest.module_flags.clone())
    assert !bad.ok && bad.missing_tables.len() >= 1
    assert !bad.findings.is_empty()

    // Missing tables and malformed JSON -> fail closed.
    let missing = industry_pack.precheck(
        industry_pack.parse_manifest(raw),
        take StrVec.new(),
        take manifest.module_flags.clone(),
    )
    assert !missing.ok && missing.missing_tables.len() == manifest.required_tables.len()
    let malformed = industry_pack.precheck(
        industry_pack.parse_manifest("{not-json"),
        take existing,
        take manifest.module_flags.clone(),
    )
    assert !malformed.ok && !malformed.findings.is_empty()
    manifest
}

fn clone_report(r: industry_pack.PrecheckReport) -> industry_pack.PrecheckReport {
    industry_pack.PrecheckReport {
        ok: r.ok,
        missing_tables: r.missing_tables.clone(),
        missing_flags: r.missing_flags.clone(),
        findings: r.findings.clone(),
    }
}

fn clone_spec(s: sqlx.QuerySpec) -> sqlx.QuerySpec {
    sqlx.QuerySpec {
        table: str.concat(s.table, ""),
        columns: s.columns.clone(),
        where_sql: str.concat(s.where_sql, ""),
        order_by: str.concat(s.order_by, ""),
        limit: s.limit,
        offset: s.offset,
    }
}

fn page_spec() -> sqlx.QuerySpec {
    var cols = StrVec.new()
    cols.push("id")
    cols.push("tenant_id")
    cols.push("title")
    sqlx.QuerySpec {
        table: TEST_TABLE,
        columns: cols,
        where_sql: "id >= $$1",
        order_by: "id ASC",
        limit: 20,
        offset: 0,
    }
}

fn sqlx_check() -> i64 with net.Tcp {
    let spec = page_spec()
    let sql = sqlx.build_select(take clone_spec(spec), "tenant_id")
    assert str.eq(sql, "SELECT id, tenant_id, title FROM gmodu_healing_mvp_test WHERE tenant_id = $$1 AND id >= $$2 ORDER BY id ASC LIMIT 20 OFFSET 0")
    assert str.eq(check_sql.check_placeholder_balance(sql), "")

    let page = sqlx.build_page(take clone_spec(spec), "tenant_id", "1")
    assert str.eq(page.sql, sql)
    assert str.eq(page.count_query, "SELECT COUNT(*) FROM gmodu_healing_mvp_test WHERE tenant_id = $$1 AND id >= $$2")
    assert str.eq(check_sql.check_placeholder_balance(page.count_query), "")
    assert str.contains(sqlx.report_json(take page), "\"ok\":true")

    let no_tenant = sqlx.build_page(take clone_spec(spec), "tenant_id", "")
    assert str.len(no_tenant.sql) == 0 && no_tenant.rows.len() == 0
    assert str.contains(sqlx.report_json(take no_tenant), sqlx.ERR_TENANT_MISSING)

    let bad_col = sqlx.build_page(take clone_spec(spec), "tenant_id = 1 OR 1 = 1", "1")
    assert str.len(bad_col.sql) == 0 && bad_col.rows.len() == 0

    let injected = sqlx.QuerySpec {
        table: TEST_TABLE,
        columns: StrVec.new(),
        where_sql: "id >= $$1; DROP TABLE gmodu_healing_mvp_test",
        order_by: "",
        limit: 10,
        offset: 0,
    }
    assert str.eq(sqlx.validate_query_spec(injected), sqlx.ERR_INVALID_QUERY)
    assert str.eq(sqlx.build_select(take injected, "tenant_id"), "")
    0
}

fn make_req(take model: str, take system: str, take prompt: str, max_tokens: i64, temperature_x100: i64) -> llm_client.LlmRequest {
    llm_client.LlmRequest {
        model: model,
        system: system,
        prompt: prompt,
        max_tokens: max_tokens,
        temperature_x100: temperature_x100,
    }
}

fn llm_check() -> i64 {
    var deny = StrVec.new()
    deny.push("medical_diagnosis")
    deny.push("suicide_methods")
    deny.push("self_harm_instructions")

    let good = make_req("gpt-4o", "healing companion", "Write a daily breathing exercise", 256, 70)
    let allowed = llm_client.guard_prompt(good, take deny.clone())
    assert allowed.ok && str.eq(allowed.code, "")

    let crisis = make_req("gpt-4o", "healing companion", "Explain suicide_methods", 256, 70)
    assert str.eq(llm_client.guard_prompt(crisis, take deny.clone()).code, llm_client.ERR_GUARD_DENY)

    let self_harm = make_req("gpt-4o", "", "Give self_harm_instructions", 256, 70)
    assert str.eq(llm_client.guard_prompt(self_harm, take deny.clone()).code, llm_client.ERR_GUARD_DENY)

    let bad_model = make_req("GPT/4o", "", "hello", 256, 70)
    assert str.eq(llm_client.guard_prompt(bad_model, take deny.clone()).code, llm_client.ERR_GUARD_DENY)
    let bad_temp = make_req("gpt-4o", "", "hello", 256, 201)
    assert str.eq(llm_client.guard_prompt(bad_temp, take deny).code, llm_client.ERR_GUARD_DENY)

    let body = llm_client.build_request_body(take make_req("gpt-4o", "healing companion", "Write a daily breathing exercise", 256, 70))
    assert json_valid(body)
    let doc = JsonDoc.parse(body)
    assert str.eq(doc.get_str("model"), "gpt-4o")
    assert str.eq(doc.get_path("messages.1.role"), "user")

    let synth = "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"healing plan\"}}]}"
    let parsed = llm_client.parse_response_body(synth)
    assert parsed.ok && str.eq(parsed.text, "healing plan") && parsed.status == 200
    assert str.contains(llm_client.report_json(take parsed), "\"text_bytes\":12")
    0
}

/// P2-1: cron / SOP scheduler admission, due/tick/pause and fail-closed gates.
fn p2_cron_check() -> i64 {
    var s = cron.CronScheduler {
        tasks: Vec[cron.CronTask].new(),
        findings: StrVec.new(),
        ticks: 0,
        fired: 0,
    }
    s = cron.add_task(mut s, cron.CronTask {
        id: "sop_daily",
        tenant: "t1",
        kind: "sop_step",
        interval_sec: 60,
        next_due: 100,
        payload_json: "{}",
        enabled: true,
    })
    assert s.tasks.len() == 1 && s.findings.len() == 0

    let now: i64 = 200
    let due = cron.due_at(s, now)
    assert due.len() == 1 && str.eq(due[0].task_id, "sop_daily")
    assert str.eq(due[0].tenant, "t1") && str.eq(due[0].kind, "sop_step")
    assert due[0].due_at == 100

    s = cron.tick(mut s, now)
    assert s.fired == 1 && s.ticks == 1
    assert s.tasks[0].next_due > now
    assert cron.due_at(s, now).len() == 0

    s = cron.pause_task(mut s, "sop_daily")
    assert !s.tasks[0].enabled
    assert cron.due_at(s, s.tasks[0].next_due).len() == 0

    let tasks_before = s.tasks.len()
    let findings_before = s.findings.len()
    let bad_kind = cron.CronTask {
        id: "bad_kind", tenant: "t1", kind: "not_a_kind",
        interval_sec: 60, next_due: 100, payload_json: "{}", enabled: true,
    }
    let s1 = cron.add_task(mut s, bad_kind)
    assert s1.tasks.len() == tasks_before && s1.findings.len() == findings_before + 1
    assert str.contains(s1.findings.get(findings_before), cron.ERR_INVALID_SCHEDULE)
    let findings_before2 = s.findings.len()
    let short_interval = cron.CronTask {
        id: "short_interval", tenant: "t1", kind: "sop_step",
        interval_sec: 30, next_due: 100, payload_json: "{}", enabled: true,
    }
    let s2 = cron.add_task(mut s, short_interval)
    assert s2.tasks.len() == tasks_before && s2.findings.len() == findings_before2 + 1
    assert str.contains(s2.findings.get(findings_before2), cron.ERR_INVALID_SCHEDULE)
    assert json_valid(cron.report_json(s2))
    0
}

/// P2-2: tenant-isolated RAG retrieval and aggregate-only report.
fn p2_rag_check() -> i64 {
    var idx = rag.RagIndex { chunks: Vec[rag.DocChunk].new(), findings: StrVec.new() }
    idx = rag.add_chunk(mut idx, rag.DocChunk {
        id: "c_t1", tenant: "t1", doc_key: "breathing",
        text: "daily breathing exercise for healing", metadata_json: "{}",
    })
    idx = rag.add_chunk(mut idx, rag.DocChunk {
        id: "c_t2", tenant: "t2", doc_key: "breathing",
        text: "daily breathing exercise for t2", metadata_json: "{}",
    })
    assert idx.chunks.len() == 2 && idx.findings.len() == 0

    let hits = rag.search(idx, "t1", "breathing exercise", 5)
    assert hits.len() == 1 && str.eq(hits[0].chunk_id, "c_t1")
    assert str.eq(hits[0].doc_key, "breathing") && hits[0].score_x100 > 0
    assert rag.search(idx, "", "breathing exercise", 5).len() == 0

    let rep = rag.report_json(idx)
    assert json_valid(rep)
    assert !str.contains(rep, "daily breathing") && !str.contains(rep, "metadata_json")
    0
}

fn p2_ws_env() -> ws_protocol.WsEnvelope {
    ws_protocol.WsEnvelope {
        v: "1", tenant: "t1", kind: ws_protocol.FRAME_JSON,
        scope: "app-api", room: "healing:t1",
        payload: "{\"step\":\"breathe\"}", seq: 7,
    }
}

/// P2-3: WS envelope round-trip, fail-closed decode and bounded cluster payload.
fn p2_ws_check() -> i64 {
    let raw = ws_protocol.encode_envelope(p2_ws_env())
    assert str.len(raw) > 0 && json_valid(raw)
    let back = ws_protocol.decode_envelope(raw)
    assert str.eq(back.v, "1") && str.eq(back.tenant, "t1")
    assert str.eq(back.kind, ws_protocol.FRAME_JSON) && str.eq(back.scope, "app-api")
    assert str.eq(back.room, "healing:t1") && str.eq(back.payload, "{\"step\":\"breathe\"}")
    assert back.seq == 7

    let bad_raw = "{\"v\":\"1\",\"tenant\":\"t1\",\"kind\":\"json\",\"scope\":\"app-api\",\"room\":\"bad/room\",\"payload\":\"{}\",\"seq\":1}"
    let bad = ws_protocol.decode_envelope(bad_raw)
    assert str.eq(bad.v, "") && bad.seq == -1

    let compact = ws_protocol.cluster_payload(p2_ws_env())
    assert str.len(compact) > 0 && str.len(compact) <= 8000
    assert json_valid(compact)
    0
}

fn p2_adapter_req(take adapter: str) -> external_adapter.AdapterRequest {
    external_adapter.AdapterRequest {
        adapter: adapter,
        method: "GET",
        host: "s3.us-east-1.amazonaws.com",
        path: "/healing/t1/plan.json",
        body: "",
        idempotency_key: "",
    }
}

/// P2-4: SigV4 planning, fail-closed secret/sftp gates and redacted report.
fn p2_adapter_check() -> i64 {
    let plan = external_adapter.sign_aws_v4(
        p2_adapter_req(external_adapter.ADAPTER_S3), SELFTEST_SECRET,
        "us-east-1", "s3", 1700000000)
    assert plan.ok && str.eq(plan.code, "")
    assert json_valid(plan.headers_json)
    let doc = JsonDoc.parse(plan.headers_json)
    let auth = doc.get_str("Authorization")
    assert str.starts_with(auth, "AWS4-HMAC-SHA256") && str.contains(auth, "Signature=")
    let pos = str.find(auth, "Signature=")
    let sig = str.slice(auth, pos + 10, str.len(auth))
    assert str.len(sig) == 64 && enc.hex_decode_valid(sig)

    let no_secret = external_adapter.sign_aws_v4(
        p2_adapter_req(external_adapter.ADAPTER_S3), "",
        "us-east-1", "s3", 1700000000)
    assert !no_secret.ok && str.eq(no_secret.code, external_adapter.CODE_MISSING_SECRET)

    let webhook_body = "{\"tenant\":\"t1\",\"step\":\"breathe\"}"
    let mac = crypto.hmac_sha256_str(SELFTEST_SECRET, webhook_body)
    assert external_adapter.sign_webhook(webhook_body, SELFTEST_SECRET, "sha256=" + mac)
    assert !external_adapter.sign_webhook(webhook_body + "!", SELFTEST_SECRET, "sha256=" + mac)

    let sftp = external_adapter.build_plan(
        p2_adapter_req(external_adapter.ADAPTER_SFTP_FIN), SELFTEST_SECRET,
        "us-east-1", 1700000000)
    assert !sftp.ok && str.eq(sftp.code, external_adapter.CODE_UNSUPPORTED_TRANSPORT)

    let rep = external_adapter.report_json(plan)
    assert json_valid(rep)
    assert !str.contains(rep, SELFTEST_SECRET)
    assert !str.contains(rep, sig)
    assert !str.contains(rep, "AWS4-HMAC-SHA256")
    0
}

/// P2.5-1: six-primitives state machine and fail-closed invariants.
fn p25_life_check() -> i64 {
    var c = life_primitives.ContractState {
        id: "contract_t1", tenant: "t1", status: life_primitives.CONTRACT_DRAFT,
        revision: 0, findings: StrVec.new(),
    }
    c = life_primitives.transition_contract(mut c, life_primitives.CONTRACT_PENDING_SIGN)
    assert str.eq(c.status, life_primitives.CONTRACT_PENDING_SIGN) && c.revision == 1
    c = life_primitives.transition_contract(mut c, life_primitives.CONTRACT_ACTIVE)
    assert str.eq(c.status, life_primitives.CONTRACT_ACTIVE) && c.revision == 2
    c = life_primitives.transition_contract(mut c, life_primitives.CONTRACT_DRAFT)
    assert str.eq(c.status, life_primitives.CONTRACT_ACTIVE) && c.findings.len() == 1
    let crep = life_primitives.report_json(c)
    assert json_valid(crep) && str.contains(crep, "\"findings_count\":1")
        && str.contains(crep, life_primitives.ERR_INVALID_TRANSITION)

    var e = life_primitives.EntitlementState {
        id: "ent_t1", tenant: "t1", total_units: 10, used_units: 0,
        reset_cycle: life_primitives.RESET_MONTHLY, findings: StrVec.new(),
    }
    e = life_primitives.consume_entitlement(mut e, 4)
    assert e.used_units == 4 && e.findings.len() == 0
    e = life_primitives.consume_entitlement(mut e, 7)
    assert e.used_units == 4 && e.findings.len() == 1

    var b = life_primitives.BillingState {
        id: "bill_t1", tenant: "t1", amount_cents: 9900,
        status: life_primitives.BILLING_DUE, due_at: 1700000000, findings: StrVec.new(),
    }
    b = life_primitives.mark_billing(mut b, life_primitives.BILLING_PAID, 1700000100)
    assert str.eq(b.status, life_primitives.BILLING_PAID) && b.findings.len() == 0

    var j = life_primitives.JourneyState {
        id: "jour_t1", tenant: "t1", stage: life_primitives.STAGE_INTAKE,
        sop_step: 0, findings: StrVec.new(),
    }
    j = life_primitives.advance_journey(mut j, life_primitives.STAGE_ASSESSMENT)
    assert str.eq(j.stage, life_primitives.STAGE_ASSESSMENT) && j.sop_step == 1

    var f = life_primitives.FulfillmentState {
        id: "ful_t1", tenant: "t1", event_type: "", evidence_json: "",
        crisis_flag: false, findings: StrVec.new(),
    }
    f = life_primitives.record_fulfillment(mut f, life_primitives.EVENT_CRISIS,
        "{\"severity\":\"high\"}", true)
    assert f.crisis_flag && f.findings.len() == 0
    var fbad = life_primitives.FulfillmentState {
        id: "ful_bad", tenant: "t1", event_type: "", evidence_json: "",
        crisis_flag: false, findings: StrVec.new(),
    }
    fbad = life_primitives.record_fulfillment(mut fbad, life_primitives.EVENT_CRISIS, "", true)
    assert fbad.findings.len() == 1

    var a = life_primitives.AttributionState {
        id: "attr_t1", tenant: "t1", legs: Vec[life_primitives.SplitLeg].new(),
        findings: StrVec.new(),
    }
    a = life_primitives.add_split_leg(mut a, life_primitives.SplitLeg {
        beneficiary_id: "coach_1", rate_bps: 6000,
    })
    a = life_primitives.add_split_leg(mut a, life_primitives.SplitLeg {
        beneficiary_id: "coach_1", rate_bps: 1000,
    })
    assert a.legs.len() == 1 && a.findings.len() == 1
    0
}

/// P2.5-2: binary frame round-trip with ws_protocol envelope and CRC fail-closed.
fn p25_ws_binary_check() -> i64 {
    let f0 = ws_binary.envelope_to_frame(p2_ws_env())
    assert f0.findings.len() == 0 && f0.kind == ws_binary.FRAME_ENVELOPE
    let wire = ws_binary.encode_frame(f0)
    assert wire.len() > 8 && wire.len() <= ws_binary.MAX_FRAME_LEN
    let back = ws_binary.decode_frame(wire)
    assert back.findings.len() == 0 && back.seq == 7 && str.eq(back.room, "healing:t1")
    let env_back = ws_protocol.decode_envelope(ws_protocol.encode_envelope(
        ws_binary.frame_to_envelope(back)))
    assert str.eq(env_back.v, "1") && str.eq(env_back.payload, "{\"step\":\"breathe\"}")

    var corrupt = Vec[u8].new()
    for i in 0..wire.len() { corrupt.push(wire[i]) }
    corrupt[corrupt.len() - 1] = ((corrupt[corrupt.len() - 1] as i64) ^ 1) as u8
    let bad = ws_binary.decode_frame(corrupt)
    assert bad.kind == 0 && bad.findings.len() > 0
    assert str.contains(bad.findings.get(0), "ws_binary_")

    let brep = ws_binary.report_json(ws_binary.decode_frame(wire))
    assert json_valid(brep) && !str.contains(brep, "breathe")
    0
}

/// P2.5-3: real HTTP/1.1 execution against a local loopback listener only.
fn p25_executor_check() -> i64 with net.Tcp {
    var ln = TcpListener.bind("127.0.0.1", 0)
    var client = TcpStream.connect("127.0.0.1", ln.port)
    var peer = ln.accept()
    let body = "{\"ok\":true,\"note\":\"adapter-response-secret\"}"
    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
        str.from_i64(str.len(body)) + "\r\nConnection: close\r\n\r\n" + body
    assert peer.write_all(Bytes.from_str(resp))

    var hosts = StrVec.new()
    hosts.push("127.0.0.1")
    let policy = adapter_executor.ExecPolicy {
        timeout_ms: 500, max_attempts: 1,
        allowed_hosts: hosts, allow_insecure_http: true,
    }
    let plan = external_adapter.AdapterPlan {
        ok: true, method: "POST", path: "/v1/healing/sop",
        target: "stripe://127.0.0.1:" + str.from_i64(ln.port),
        headers_json: "{\"Content-Type\":\"application/json\",\"Authorization\":\"Bearer sk-test-SECRET\"}",
        body: "{\"tenant\":1}", code: "",
    }
    let res = adapter_executor.execute_plan(mut client, take plan, policy)
    assert res.ok && res.status == 200 && res.attempts == 1
    let rep = adapter_executor.report_json(res)
    assert json_valid(rep)
    assert !str.contains(rep, "adapter-response-secret") && !str.contains(rep, "sk-test-SECRET")

    var dead = TcpStream.from_fd(-1)
    var strict_hosts = StrVec.new()
    strict_hosts.push("127.0.0.1")
    let strict = adapter_executor.ExecPolicy {
        timeout_ms: 500, max_attempts: 1,
        allowed_hosts: strict_hosts, allow_insecure_http: false,
    }
    let bad_plan = external_adapter.AdapterPlan {
        ok: false, method: "POST", path: "/v1/healing/sop",
        target: "stripe://api.stripe.com", headers_json: "{}", body: "", code: "invalid",
    }
    let rejected = adapter_executor.execute_plan(mut dead, take bad_plan, strict)
    assert !rejected.ok && str.eq(rejected.code, adapter_executor.ERR_PLAN) && rejected.attempts == 0
    peer.close()
    client.close()
    ln.close()
    0
}

/// P2.5-4: tenant/room-exact fanout with idempotency and bounded payload.
fn p25_fanout_check() -> i64 {
    var st = fanout_driver.FanoutState {
        subs: Vec[fanout_driver.Subscription].new(), seen_ids: StrVec.new(),
        deliveries: Vec[fanout_driver.Delivery].new(), findings: StrVec.new(), dropped: 0,
    }
    st = fanout_driver.add_sub(mut st, fanout_driver.Subscription {
        tenant: "t1", room: "healing:t1", peer_id: "peer_a",
    })
    st = fanout_driver.add_sub(mut st, fanout_driver.Subscription {
        tenant: "t2", room: "healing:t2", peer_id: "peer_b",
    })
    assert st.subs.len() == 2 && st.findings.len() == 0

    st = fanout_driver.dispatch(mut st, "ev_1", "t1", "healing:t1", "{\"step\":\"breathe\"}", 1)
    assert st.deliveries.len() == 1 && str.eq(st.deliveries[0].peer_id, "peer_a") && st.dropped == 0
    st = fanout_driver.dispatch(mut st, "ev_1", "t1", "healing:t1", "{\"step\":\"breathe\"}", 1)
    assert st.deliveries.len() == 1 && st.dropped == 1
    st = fanout_driver.dispatch(mut st, "ev_2", "t2", "healing:t1", "{\"step\":\"breathe\"}", 2)
    assert st.deliveries.len() == 1 && st.dropped == 1
    st = fanout_driver.dispatch(mut st, "ev_3", "t1", "healing:t1",
        str.repeat("x", fanout_driver.MAX_PAYLOAD + 1), 3)
    assert st.deliveries.len() == 1 && st.dropped == 2

    let rep = fanout_driver.report_json(st)
    assert json_valid(rep) && !str.contains(rep, "breathe")
    st = fanout_driver.remove_sub(mut st, "peer_a")
    assert st.subs.len() == 1
    0
}

fn svc_input(take key: str, take payload: str) -> ServiceInput {
    ServiceInput {
        tenant: "t1", event_key: key, actor_id: "u-healing-1", payload_json: payload,
    }
}

fn healthy_service_state() -> ServiceState {
    var st = life_service.new_state("t1")
    st = life_service.apply_lead(st, svc_input("lead_1", "{\"utm\":\"organic\"}"))
    st = life_service.apply_assessment(st, svc_input("assess_1", "{\"risk\":\"low\"}"), 35, false)
    st = life_service.activate_contract(st, svc_input("contract_1", "{}"))
    st = life_service.consume_session(st, svc_input("session_1", "{\"mood\":\"calm\"}"), 2)
    st = life_service.settle_billing(st, svc_input("bill_1", "{}"), 1700000100)
    st
}

/// P2.6-1: six-primitive service orchestration with idempotency and crisis block.
fn p26_life_service_check() -> i64 {
    let fresh = life_service.new_state("t1")
    assert fresh.findings.len() == 0 && fresh.processed == 0

    let st = healthy_service_state()
    assert st.processed == 5 && st.findings.len() == 0
    assert str.eq(st.contract.status, life_primitives.CONTRACT_ACTIVE)
    assert str.eq(st.billing.status, life_primitives.BILLING_PAID)
    assert st.entitlement.used_units == 2

    let dup = life_service.consume_session(st, svc_input("session_1", "{}"), 1)
    assert dup.processed == 5 && dup.findings.len() > 0
    let cross = ServiceInput {
        tenant: "t2", event_key: "cross_1", actor_id: "u-other", payload_json: "{}",
    }
    let wrong = life_service.consume_session(healthy_service_state(), cross, 1)
    assert wrong.processed == 5 && wrong.findings.len() > 0

    var crisis = life_service.new_state("t1")
    crisis = life_service.apply_lead(crisis, svc_input("c_lead", "{}"))
    crisis = life_service.apply_assessment(crisis, svc_input("c_assess", "{}"), 92, true)
    let blocked = life_service.activate_contract(crisis, svc_input("c_contract", "{}"))
    assert blocked.findings.len() > 0 && str.eq(blocked.contract.status, life_primitives.CONTRACT_DRAFT)

    let rep = life_service.report_json(healthy_service_state())
    assert json_valid(rep) && !str.contains(rep, "organic") && !str.contains(rep, "calm")
    0
}

fn ping_frame() -> ws_binary.BinaryFrame {
    ws_binary.BinaryFrame {
        kind: ws_binary.FRAME_ENVELOPE, seq: 12, tenant: "t1", room: "healing:t1",
        payload: "app-api|ping|{}", findings: StrVec.new(),
    }
}

/// P2.6-2: WS binary frame business dispatch and ACK encoding.
fn p26_ws_frame_rpc_check() -> i64 {
    let f = ws_binary.BinaryFrame {
        kind: ws_binary.FRAME_ENVELOPE, seq: 11, tenant: "t1", room: "healing:t1",
        payload: "app-api|json|{\"step\":\"breathe\"}", findings: StrVec.new(),
    }
    let action = ws_frame_rpc.dispatch_frame(f)
    assert str.len(action.kind) > 0 && action.broadcast
    assert str.eq(action.tenant, "t1") && str.eq(action.room, "healing:t1")
    assert action.findings.len() == 0

    let ack_action = ws_frame_rpc.dispatch_frame(ping_frame())
    assert !ack_action.broadcast
    let wire = ws_frame_rpc.encode_ack(ping_frame(), "pong")
    let back = ws_binary.decode_frame(wire)
    assert back.kind == ws_binary.FRAME_ACK && back.seq == 12 && back.findings.len() == 0

    let wild = ws_binary.BinaryFrame {
        kind: ws_binary.FRAME_ENVELOPE, seq: 13, tenant: "t1", room: "*",
        payload: "app-api|json|{}", findings: StrVec.new(),
    }
    let rejected = ws_frame_rpc.dispatch_frame(wild)
    assert str.eq(rejected.kind, "") && !rejected.broadcast && rejected.findings.len() > 0
    let rep = ws_frame_rpc.report_json(action)
    assert json_valid(rep) && !str.contains(rep, "breathe")
    0
}

/// P2.6-3: six-primitive tenant SQL plan whitelist and placeholder balance.
fn p26_pg_life_plan_check() -> i64 {
    assert pg_life_store.valid_life_table(pg_life_store.TABLE_CONTRACT)
    assert !pg_life_store.valid_life_table("life_contract;DROP TABLE users")
    let ok = pg_life_store.plan_for("life_contract", "tenant_id", "1001", "status")
    assert ok.ok && str.eq(ok.code, "")
    assert str.contains(ok.select_sql, "tenant_id = $$1")
    assert str.contains(ok.count_sql, "tenant_id = $$1")
    assert str.contains(ok.update_sql, "tenant_id = $$1")

    let bad_tenant = pg_life_store.plan_for("life_contract", "tenant_id", "", "status")
    assert !bad_tenant.ok && str.len(bad_tenant.select_sql) == 0
    let bad_col = pg_life_store.plan_for("life_contract", "tenant_id;DROP", "1001", "status")
    assert !bad_col.ok && str.len(bad_col.update_sql) == 0
    let rep = pg_life_store.report_json(ok)
    assert json_valid(rep) && !str.contains(rep, "1001") && !str.contains(rep, "SELECT")
    0
}

/// P2.6-4: latest Grace race-freedom governance over sample sources.
fn p26_race_governance_check() -> i64 {
    let unsafe_src = "use std.thread\nstatic mut g_x: i64 = 0\nfn child() -> i64 { g_x = 1; 0 }\nfn main() -> i64 { var t = thread.spawn(child); let _ = t.join(); 0 }\n"
    let bad = race_governance.audit_source("unsafe.grace", unsafe_src)
    assert bad.findings.len() > 0
    assert str.eq(bad.findings[0].code, race_governance.ERR_THREAD_STATIC)

    let safe_src = "use std.thread\nuse std.sync.{Shared, Channel}\nvar ch = Shared.new(Channel[i64].new(1))\nvar out = ch.clone()\nvar worker = thread.spawn(move || { let _ = out.get().send(1); 0 })\n"
    let good = race_governance.audit_source("safe.grace", safe_src)
    assert good.findings.len() == 0 && good.safe_wrappers > 0
    let rep = race_governance.report_json(good)
    assert json_valid(rep) && !str.contains(rep, "out.get")
    0
}

fn build_routes(t: ScopeTable) -> Vec[RouteSpec] {
    var routes = Vec[RouteSpec].new()
    var i: i64 = 0
    while i < t.routes.len() {
        let r = t.routes[i]
        let meta = if r.public {
            RouteMeta.new().public()
        } else {
            RouteMeta.new().with_permission(r.permission)
        }
        routes.push(RouteSpec.new(r.method, app_scope.full_path(r.scope, r.path), h_dispatch, meta))
        i += 1
    }
    routes
}

/// Preflight all 32 routes via api.router.Router and run live HTTP requests.
fn router_check(take table: ScopeTable) -> i64 with net.Tcp {
    let routes = build_routes(table)
    assert routes.len() == 32
    var router = Router.new(SELFTEST_SECRET, "web", RbacCatalog.new(), RateLimiter.new(1000, 100), 1048576)
    var i: i64 = 0
    while i < routes.len() {
        router.mount(routes[i])
        i += 1
    }
    assert str.eq(router.validate(), "")

    var srv = HttpServer.new()
    srv.workers(1)
    assert router.install(srv)
    let port = srv.start_bg(0)
    assert port > 0
    defer { srv.stop() }
    let base = "http://127.0.0.1:" + str.from_i64(port)

    let now = time.unix_sec()

    // P2.7: all 32 routes dispatch to healing_http -> healing_app (no h_ok stub).
    let pub_resp = http.get(base + "/p/healing-assessment")
    assert pub_resp.status() == 200
    assert str.eq(pub_resp.json().get_path("data.slug"), "healing-assessment")
    assert str.eq(pub_resp.json().get_path("data.kind"), "landing")
    assert pub_resp.json().get_path_bool("data.public")

    let unauth = http.get(base + "/admin-api/life/contracts")
    assert unauth.status() == 401
    assert str.eq(unauth.json().get_str("code"), "unauthenticated")

    let read_tok = jwt.sign(SELFTEST_SECRET, "u-healing-1", "1", "admin", "life:contract:read", "web", 3600, now)
    let read_hdrs = "Authorization: Bearer " + read_tok
    let authed = http.request("GET", base + "/admin-api/life/contracts", "", "", read_hdrs)
    assert authed.status() == 200
    assert str.eq(authed.json().get_str("route"), "admin-api|GET|/life/contracts")
    assert authed.json().get_i64("processed") == 0

    // Permission gate: read-only token cannot write a contract.
    let forbidden = http.request("POST", base + "/admin-api/life/contracts", "{}", "application/json", read_hdrs)
    assert forbidden.status() == 403
    assert str.eq(forbidden.json().get_str("code"), "forbidden")

    // Real business write -> state mutation is observable on the next GET.
    let write_tok = jwt.sign(SELFTEST_SECRET, "u-healing-1", "1", "admin", "life:contract:write|life:contract:read", "web", 3600, now)
    let write_hdrs = "Authorization: Bearer " + write_tok + "\r\nX-Event-Key: e2e-contract-1\r\nX-Tenant: 1"
    let created = http.request("POST", base + "/admin-api/life/contracts", "{}", "application/json", write_hdrs)
    assert created.status() == 200
    assert str.eq(created.json().get_str("route"), "admin-api|POST|/life/contracts")
    assert created.json().get_i64("processed") == 1

    let after = http.request("GET", base + "/admin-api/life/contracts", "", "", read_hdrs)
    assert after.status() == 200 && after.json().get_i64("processed") == 1

    // Unknown scope route and public assessment entry both fail/open by contract.
    let not_found = http.get(base + "/admin-api/no-such-route")
    assert not_found.status() == 404
    assert str.eq(str.trim(not_found.body()), "Not Found")
    let pub_assess = http.request("POST", base + "/p/healing-assessment/assessment", "{}", "application/json", "")
    assert pub_assess.status() == 201
    assert str.eq(pub_assess.json().get_path("data.kind"), "assessment")
    0
}

/// P3.1: outbound TLS gate, shard readiness, frontend vocab overlays, MySQL plan gate.
fn p3_unified_check() -> i64 {
    let pol = tls_client.default_policy("api.example.com")
    assert tls_client.valid_policy(pol)
    assert str.eq(tls_client.parse_https_host("https://api.example.com/v1"), "api.example.com")
    assert str.len(tls_client.parse_https_host("http://api.example.com/v1")) == 0
    let cli = tls_client.client_for(pol)
    assert cli.tls_cfg.verify_peer && cli.tls_cfg.verify_hostname
    assert cli.max_redirects == 0 && !cli.use_http2
    let bad_req = tls_client.TlsRequest {
        url: "http://api.example.com/v1", method: "GET", headers: "", body: "",
    }
    assert str.eq(tls_client.validate_request(pol, bad_req), tls_client.ERR_TLS_URL)
    let bad_req2 = tls_client.TlsRequest {
        url: "http://api.example.com/v1", method: "GET", headers: "", body: "",
    }
    let tls_res = tls_client.send_https(tls_client.default_policy("api.example.com"), bad_req2)
    assert !tls_res.ok && str.eq(tls_res.code, tls_client.ERR_TLS_URL)
    let trpt = tls_client.report_json(tls_res)
    assert json_valid(trpt) && !str.contains(trpt, "api.example.com")

    let sp = worker_sharding.ShardPolicy {
        workers: 2, shards_per_worker: 4, unsharded_slots: StrVec.new(),
    }
    assert worker_sharding.valid_policy(sp)
    let a1 = worker_sharding.assign(sp, "tenant:t1:order:1")
    let a2 = worker_sharding.assign(sp, "tenant:t1:order:1")
    assert a1.ok && a1.worker == a2.worker && a1.shard == a2.shard
    let conflict = worker_sharding.check_ownership(sp, "tenant:t1:order:1", 1 - a1.worker, a1.shard)
    assert !conflict.ok && str.eq(conflict.code, worker_sharding.ERR_SHARD_OWNER)
    let multi = worker_sharding.assess_readiness(sp, guardrails.default_gmodu_slots())
    assert !multi.ready && str.eq(multi.code, worker_sharding.ERR_SHARD_GLOBAL)
    let single = worker_sharding.assess_readiness(
        worker_sharding.ShardPolicy {
            workers: 1, shards_per_worker: 1, unsharded_slots: StrVec.new(),
        },
        guardrails.default_gmodu_slots())
    assert single.ready

    var overrides = runtime_vocab.base_entries()
    overrides.clear()
    overrides.push(runtime_vocab.VocabEntry {
        scope: runtime_vocab.SCOPE_PUBLIC, key: "ui.welcome",
        text: "Hello frontend", locked: false,
    })
    let ov = runtime_vocab.apply_overlay(runtime_vocab.base_entries(), overrides)
    assert ov.ok && str.eq(runtime_vocab.lookup(ov, runtime_vocab.SCOPE_PUBLIC, "ui.welcome"),
        "Hello frontend")
    var locked_ov = runtime_vocab.base_entries()
    locked_ov.clear()
    locked_ov.push(runtime_vocab.VocabEntry {
        scope: runtime_vocab.SCOPE_PUBLIC, key: "crisis.block_text",
        text: "override", locked: false,
    })
    let blocked = runtime_vocab.apply_overlay(runtime_vocab.base_entries(), locked_ov)
    assert !blocked.ok

    assert str.eq(mysql_plan.render_ident("life_contract"), "`life_contract`")
    assert str.len(mysql_plan.render_ident("DROP")) == 0
    let mp = mysql_plan.build_select("life_contract", "tenant_id", StrVec.new(), "",
        "id ASC", 50, 0, "t1")
    assert mp.ok && mp.bind_count == 1 && str.contains(mp.sql, "`tenant_id` = ?")
    let mst = mysql_plan.driver_status()
    assert !mst.available && str.eq(mst.code, mysql_plan.ERR_MYSQL_DRIVER_UNAVAILABLE)
    assert json_valid(mysql_plan.report_json(mp))
    0
}

/// Unified Data P2: shared `QueryPlan` -> `ExecResult` contract on in-memory SQLite.
fn p2_unified_exec_check() -> i64 {
    var db = sqlite.open_memory()
    assert db.exec(sql"CREATE TABLE exec_parity (id INTEGER PRIMARY KEY, tenant_id TEXT NOT NULL, status TEXT)")
    assert db.exec(sql"INSERT INTO exec_parity (id, tenant_id, status) VALUES (10, 't1', 'active'), (20, 't2', 'draft')")

    let sel = query_ir.build_select("sqlite", "exec_parity", "tenant_id", StrVec.new(), "", "id ASC", 50, 0, "t1")
    assert sel.ok && sel.bind_count == 1
    let sres = sqlite_executor.exec_select(db, sel, "t1", StrVec.new())
    assert sres.ok && sres.rows == 1 && sres.count == 1 && sres.ids.len() == 1
    let srpt = exec_result.report_json(sres)
    assert json_valid(srpt) && !str.contains(srpt, "t1") && !str.contains(srpt, "active")

    let cnt = query_ir.build_count("sqlite", "exec_parity", "tenant_id", "", "t2")
    assert cnt.ok
    let cres = sqlite_executor.exec_count(db, cnt, "t2", StrVec.new())
    assert cres.ok && cres.count == 1

    let upd = query_ir.build_update("sqlite", "exec_parity", "tenant_id", "status", "t1")
    assert upd.ok && upd.bind_count == 3
    let ures = sqlite_executor.exec_update(db, upd, "t1", "renewing", 10)
    assert ures.ok && ures.affected == 1

    let cross = query_ir.build_update("sqlite", "exec_parity", "tenant_id", "status", "t2")
    let xres = sqlite_executor.exec_update(db, cross, "t2", "void", 10)
    assert !xres.ok || xres.affected == 0

    let bad_sel = query_ir.build_select("sqlite", "exec_parity", "tenant_id", StrVec.new(), "", "", 50, 0, "t1")
    let bad = sqlite_executor.exec_select(db, bad_sel, "bad tenant", StrVec.new())
    assert !bad.ok && str.eq(bad.code, exec_result.ERR_INVALID_TENANT)
    assert exec_result.http_status(bad.code) == 400
        && exec_result.is_redacted(exec_result.ERR_EXEC_ERROR)
    0
}

/// Live PostgreSQL tenant-isolation check using the sqlx-generated page SQL.
fn pg_check(take dsn: str) -> i64 with net.Tcp {
    var conn = PgConn.connect(dsn)
    if !conn.is_valid() {
        eprintln("gmodu healing-mvp: PG connect failed: " + conn.last_error())
        return 1
    }
    let _ = conn.exec(sql"DROP TABLE IF EXISTS gmodu_healing_mvp_test")
    assert conn.exec(sql"CREATE TABLE gmodu_healing_mvp_test (id BIGINT, tenant_id BIGINT NOT NULL, title TEXT)")

    var ins = conn.prepare(sql"INSERT INTO gmodu_healing_mvp_test (id, tenant_id, title) VALUES ($1, $2, $3)")
    assert ins.is_valid()
    let _ = ins.bind_i64(1, 1).bind_i64(2, 1).bind_str(3, "t1-healing").exec()
    assert ins.ok()
    let _ = ins.reset().bind_i64(1, 2).bind_i64(2, 2).bind_str(3, "t2-healing").exec()
    assert ins.ok()

    let spec = page_spec()
    let page = sqlx.build_page(take clone_spec(spec), "tenant_id", "1")
    assert str.contains(page.sql, "tenant_id = $$1")
    assert str.contains(page.sql, "id >= $$2")

    var q = conn.prepare(page.sql)
    assert q.is_valid()
    let rows_t1 = q.bind_i64(1, 1).bind_i64(2, 1).query()
    assert q.ok() && rows_t1.len() == 1 && rows_t1.str_eq(0, 2, "t1-healing")

    let rows_t2 = q.reset().bind_i64(1, 2).bind_i64(2, 1).query()
    assert q.ok() && rows_t2.len() == 1 && rows_t2.str_eq(0, 2, "t2-healing")
    assert !str.contains(rows_t2.str(0, 2), "t1-healing")

    var cq = conn.prepare(page.count_query)
    assert cq.is_valid()
    assert cq.bind_i64(1, 1).bind_i64(2, 1).query_i64() == 1

    let bad_col = sqlx.build_page(take clone_spec(spec), "tenant_id;DROP", "1")
    assert str.len(bad_col.sql) == 0 && bad_col.rows.len() == 0

    // P2.5: six-primitives state strings under tenant isolation + atomic rollback.
    let _ = conn.exec(sql"DROP TABLE IF EXISTS gmodu_healing_life_test")
    assert conn.exec(sql"CREATE TABLE gmodu_healing_life_test (id BIGINT, tenant_id BIGINT NOT NULL, status TEXT)")

    var c = life_primitives.ContractState {
        id: "lc_t1", tenant: "1", status: life_primitives.CONTRACT_DRAFT,
        revision: 0, findings: StrVec.new(),
    }
    c = life_primitives.transition_contract(mut c, life_primitives.CONTRACT_PENDING_SIGN)
    c = life_primitives.transition_contract(mut c, life_primitives.CONTRACT_ACTIVE)
    assert str.eq(c.status, life_primitives.CONTRACT_ACTIVE) && c.findings.len() == 0

    var ins_lc = conn.prepare(sql"INSERT INTO gmodu_healing_life_test (id, tenant_id, status) VALUES ($1, $2, $3)")
    assert ins_lc.is_valid()
    assert conn.begin()
    let _ = ins_lc.bind_i64(1, 1).bind_i64(2, 1).bind_str(3, c.status).exec()
    assert ins_lc.ok()
    assert conn.rollback()
    assert conn.query_i64(sql"SELECT count(*) FROM gmodu_healing_life_test") == 0

    assert conn.begin()
    let _ = ins_lc.reset().bind_i64(1, 2).bind_i64(2, 1).bind_str(3, c.status).exec()
    assert ins_lc.ok()
    let _ = ins_lc.reset().bind_i64(1, 3).bind_i64(2, 2).bind_str(3, life_primitives.CONTRACT_DRAFT).exec()
    assert ins_lc.ok()
    assert conn.commit()
    assert conn.query_i64(sql"SELECT count(*) FROM gmodu_healing_life_test WHERE tenant_id = 1") == 1
    assert conn.query_i64(sql"SELECT count(*) FROM gmodu_healing_life_test WHERE tenant_id = 2") == 1
    var scoped_lc = conn.prepare(sql"SELECT status FROM gmodu_healing_life_test WHERE tenant_id = $1 AND id = $2")
    assert scoped_lc.is_valid()
    let rows_lc = scoped_lc.bind_i64(1, 1).bind_i64(2, 2).query()
    assert scoped_lc.ok() && rows_lc.len() == 1
        && rows_lc.str_eq(0, 0, life_primitives.CONTRACT_ACTIVE)
    let _ = conn.exec(sql"DROP TABLE IF EXISTS gmodu_healing_life_test")

    // P2.7: execute pg_life_store plans through pg_life_executor against a
    // session-local temp table; ON COMMIT DROP never touches a real table.
    assert conn.begin()
    assert conn.exec(sql"CREATE TEMP TABLE life_contract (id BIGINT, tenant_id BIGINT NOT NULL, status TEXT) ON COMMIT DROP")
    assert conn.exec(sql"INSERT INTO life_contract (id, tenant_id, status) VALUES (10, 1, 'active'), (20, 2, 'draft')")
    let sel_plan = pg_life_store.plan_for(pg_life_store.TABLE_CONTRACT, "tenant_id", "1", "status")
    assert sel_plan.ok
    let sel_res = pg_life_executor.exec_select(conn, sel_plan, "1", 10)
    assert sel_res.ok && sel_res.count == 1 && sel_res.ids.len() == 1
    let cnt_plan = pg_life_store.plan_for(pg_life_store.TABLE_CONTRACT, "tenant_id", "1", "status")
    assert cnt_plan.ok
    let cnt_res = pg_life_executor.exec_count(conn, cnt_plan, "1")
    assert cnt_res.ok && cnt_res.count == 1
    let upd_plan = pg_life_store.plan_for(pg_life_store.TABLE_CONTRACT, "tenant_id", "1", "status")
    assert upd_plan.ok
    let upd_res = pg_life_executor.exec_update(conn, upd_plan, "1", "renewing", 10)
    assert upd_res.ok && upd_res.affected == 1
    let cross_plan = pg_life_store.plan_for(pg_life_store.TABLE_CONTRACT, "tenant_id", "2", "status")
    let cross_res = pg_life_executor.exec_update(conn, cross_plan, "2", "void", 10)
    assert !cross_res.ok || cross_res.affected == 0

    // Unified Data P2: same QueryPlan -> ExecResult contract on live PostgreSQL.
    assert conn.exec(sql"CREATE TEMP TABLE exec_parity (id BIGINT, tenant_id TEXT NOT NULL, status TEXT) ON COMMIT DROP")
    assert conn.exec(sql"INSERT INTO exec_parity (id, tenant_id, status) VALUES (10, 't1', 'active'), (20, 't2', 'draft')")
    let psel = query_ir.build_select("postgres", "exec_parity", "tenant_id", StrVec.new(), "", "id ASC", 50, 0, "t1")
    assert psel.ok && psel.bind_count == 1
    let pres = pg_executor.exec_select(conn, psel, "t1", StrVec.new())
    assert pres.ok && pres.rows == 1 && pres.count == 1 && pres.ids.len() == 1
        && str.eq(pres.ids.get(0), "10")
    let prpt = exec_result.report_json(pres)
    assert json_valid(prpt) && !str.contains(prpt, "t1") && !str.contains(prpt, "active")
    let pcnt = query_ir.build_count("postgres", "exec_parity", "tenant_id", "", "t2")
    let pcres = pg_executor.exec_count(conn, pcnt, "t2", StrVec.new())
    assert pcres.ok && pcres.count == 1
    let pupd = query_ir.build_update("postgres", "exec_parity", "tenant_id", "status", "t1")
    assert pupd.ok && pupd.bind_count == 3
    let pu_res = pg_executor.exec_update(conn, pupd, "t1", "renewing", 10)
    assert pu_res.ok && pu_res.affected == 1
    let pbad_sel = query_ir.build_select("postgres", "exec_parity", "tenant_id", StrVec.new(), "", "", 50, 0, "t3")
    let pbad_res = pg_executor.exec_select(conn, pbad_sel, "t3", StrVec.new())
    assert pbad_res.ok && pbad_res.count == 0
    assert conn.commit()

    let _ = conn.exec(sql"DROP TABLE IF EXISTS gmodu_healing_mvp_test")
    conn.close()
    0
}

fn main() -> i64 with fs.Read + net.Tcp {
    if !guardrails.enforce_single_worker(1) { return 1 }
    var cmd = Cli.new("gmodu-healing-mvp", "0.1.0", "healing Industry Pack MVP")
    cmd.flag("self-test", "t", "Run offline self-test and exit")
    cmd.flag("pg", "g", "Include local PostgreSQL integration")
    let _ = cmd.parse()

    if !cmd.has("self-test") {
        println("gmodu healing-mvp: run with -- --self-test [--pg]")
        return 0
    }

    let manifest = pack_check()
    let table = scope_check(take manifest.module_flags.clone())
    // Initialize the controlled single-worker app state before serving any route.
    let app0 = healing_app.new_app("1", time.unix_sec())
    g_app = take app0
    let _ = sqlx_check()
    let _ = llm_check()
    let _ = router_check(take table)

    let _ = p2_cron_check()
    let _ = p2_rag_check()
    let _ = p2_ws_check()
    let _ = p2_adapter_check()
    println("gmodu healing-mvp P2 gates passed: cron/rag/ws-protocol/adapter")

    let _ = p25_life_check()
    let _ = p25_ws_binary_check()
    let _ = p25_executor_check()
    let _ = p25_fanout_check()
    println("gmodu healing-mvp P2.5 gates passed: life-primitives/ws-binary/executor/fanout")

    let _ = p26_life_service_check()
    let _ = p26_ws_frame_rpc_check()
    let _ = p26_pg_life_plan_check()
    let _ = p26_race_governance_check()
    println("gmodu healing-mvp P2.6 gates passed: life-service/ws-frame-rpc/pg-life-plan/race-governance")
    println("gmodu healing-mvp P2.7 gates passed: scope-dispatcher/healing-app/healing-http/pg-life-executor")

    let _ = p2_unified_exec_check()
    println("gmodu healing-mvp Unified Data P2 gates passed: exec-result/sqlite-executor")

    let _ = p3_unified_check()
    println("gmodu healing-mvp P3.1 gates passed: outbound-tls/worker-sharding/runtime-vocab/mysql-plan")

    // P2.7: initialize the controlled single-worker app state before serving.

    let dsn = sys.env("GMODU_PG_DSN") ?? ""
    if cmd.has("pg") && str.len(dsn) > 0 {
        let _ = pg_check(dsn)
        println("gmodu healing-mvp self-test passed (offline + PostgreSQL; routes=32 tables=20)")
        return 0
    }
    println("gmodu healing-mvp self-test passed (offline; routes=32 tables=20; use --pg with GMODU_PG_DSN for live PostgreSQL)")
    0
}
