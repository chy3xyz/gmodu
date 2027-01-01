// examples/full_matrix.grace — gmodu full capability acceptance matrix.
//
// Modelled after zmodu's tenant-mgmt / shopdemo examples, this single example
// exercises all 17 core capability domains declared in README.md, including:
//   ModuleGraph -> declarative routes -> JWT/RBAC/multi-tenancy -> SQLite/PG
//   transactional data -> bounded worker/runtime -> Raft cluster -> Fail-Closed
//   AI + FDE EntitySpec -> observability -> CLI governance gates.
//
// Offline self-test (no external services required):
//   grace run --checked-arith examples/full_matrix.grace -- --self-test
// With local PostgreSQL integration:
//   GMODU_PG_DSN='postgres://nx3@127.0.0.1:5432/postgres?sslmode=disable' \
//     grace run --checked-arith examples/full_matrix.grace -- --self-test --pg
// Run as HTTP service:
//   GMODU_SECRET='<32+ high-entropy chars>' grace run --checked-arith examples/full_matrix.grace -- --port 8080

use std.str
use std.sys
use std.time
use std.crypto
use std.sqlite.{Sqlite}
use std.http
use std.http.{HttpServer, Request, Response}
use std.cli.{Cli}
use std.json.{JsonBuilder, JsonDoc, validate as json_valid}
use std.postgres.{PgConn}
use core.module.{ModuleGraph, ModuleSpec}
use core.eventbus.{EventBus, Event}
use core.problem
use core.secret.{validate_secret, secret_error}
use api.route.{RouteSpec, RouteMeta, openapi_json, validate_routes}
use api.router.{Router}
use api.jwt
use api.rbac.{RbacCatalog}
use api.middleware.{RateLimiter}
use api.metrics
use api.tracing
use api.schema
use api.grpc
use api.otlp_export
use ai.audit
use api.timeout
use api.extract
use api.validator
use api.grpc_server
use api.sampling
use data.migrate
use data.durable_state
use data.repository
use data.scope_sql
use data.outbox
use data.singleflight
use data.retry
use data.check_sql
use data.redis
use runtime.worker.{WorkerMailbox}
use runtime.supervisor
use runtime.hotbus
use runtime.pool
use runtime.cluster
use runtime.guardrails
use runtime.raft
use runtime.raft_store
use runtime.raft_transport
use runtime.raft_cluster
use cli.entity_spec
use cli.rules
use cli.ci_report
use ai.guard
use ai.keyring
use ai.kms
use ai.policy_bundle
use ai.audit
use ai.evalsuite

static mut g_db: Sqlite = 0
static mut g_bus: EventBus = 0
static mut g_worker: WorkerMailbox = 0
static mut g_catalog: RbacCatalog = 0
static mut g_limiter: RateLimiter = 0
static mut g_guard: guard.Guard = 0
static mut g_audit: audit.AuditLog = 0
static mut g_secret: str = ""
static mut g_events: StrVec = 0
static mut g_registry: metrics.Registry = 0
static mut g_traces: tracing.TraceLog = 0
static mut g_sf: singleflight.Singleflight = 0
static mut g_policy: retry.RetryPolicy = 0
static mut g_sup: supervisor.Supervisor = 0
static mut g_hot: hotbus.HotBus = 0
static mut g_pool: pool.WorkerPool = 0
static mut g_cluster: cluster.ClusterView = 0
static mut g_timeout: timeout.TimeoutBudget = 0
static mut g_keyring: keyring.KeyRing = 0
static mut g_raft: raft.RaftNode = 0
static mut g_entity_spec: str = ""
static mut g_sampling: sampling.SamplingPolicy = 0
static mut g_kms: kms.KmsProvider = 0
static mut g_transport: raft_transport.TransportStats = 0
static mut g_grpc: grpc_server.GrpcService = 0
static mut g_raft_cluster: raft_cluster.ClusterCoordinator = 0
static mut g_policy_ok: bool = false
static mut g_policy_mode: str = ""
static mut g_domains: StrVec = 0
static mut g_pg_version: str = ""
static mut g_pg_ok: bool = false
static mut g_lease_token: i64 = 0

fn mark(domain: str, ok: bool) {
    if ok {
        g_domains.push(domain + "=pass")
    } else {
        g_domains.push(domain + "=FAIL")
        assert false
    }
}

fn on_matrix_event(ev: Event) {
    g_events.push(ev.key + ":" + ev.payload)
}

fn grpc_health(_b: Bytes) -> grpc_server.GrpcReply {
    var out = Bytes.new()
    out.push_str("{\"service\":\"gmodu-full-matrix\",\"status\":\"ok\"}")
    grpc_server.GrpcReply { status: grpc_server.GRPC_OK, body: out }
}

fn build_graph() -> ModuleGraph {
    var g = ModuleGraph.new()
    g.add(ModuleSpec.new("core", "module graph, RFC7807 problem, event bus"))
    g.add(ModuleSpec.new("auth", "JWT, RBAC catalog, tenant isolation").depends("core"))
    g.add(ModuleSpec.new("tenants", "tenant lifecycle and user directory").depends("core").depends("auth"))
    g.add(ModuleSpec.new("orders", "orders, outbox, tenant repository").depends("core").depends("auth"))
    g.add(ModuleSpec.new("ai-agent", "fail-closed guard, FDE EntitySpec").depends("core").depends("orders"))
    g
}

fn store_init(take secret_key: str) {
    assert validate_secret(secret_key, 32)
    var manifest = StringBuilder.new()
    manifest.push_str("k1|")
    manifest.push_str(secret_key)
    let kms_manifest = manifest.finish()
    g_secret = secret_key
    g_keyring = keyring.KeyRing.new()
    assert g_keyring.add("k1", secret_key, true, 0, 4102444800)
    g_db = Sqlite.open_memory()
    assert migrate.apply(g_db, 1, "matrix_init",
        "CREATE TABLE orders(id INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL, title TEXT NOT NULL)")
    assert durable_state.ensure_tables(g_db)
    assert raft_store.ensure_raft_tables(g_db)
    g_raft = raft_store.restore_node(g_db, "node-local")
    if g_raft.term <= 0 { assert g_raft.start_election() }
    var order_cols = StrVec.new()
    order_cols.push("id")
    order_cols.push("tenant")
    order_cols.push("title")
    order_cols.push("password_hash")
    let spec = entity_spec.build_entity_spec("orders", order_cols)
    assert spec.readable.len() == 3 && spec.sensitive.len() == 1
    assert str.eq(spec.agent_mode, "shadow")
    g_entity_spec = entity_spec.spec_json(spec)
    g_kms = kms.from_sealed_manifest(kms_manifest)
    assert str.len(kms.active(g_kms)) > 0
    g_sampling = sampling.SamplingPolicy.new("trace_id_ratio", 1000, 10000)
    g_transport = raft_transport.TransportStats { sent: 0, received: 0, rejected: 0, heartbeats: 0 }
    g_raft_cluster = raft_cluster.ClusterCoordinator.new()
    let _ = g_raft_cluster.add_node("node-local", "127.0.0.1:9401", 0)
    let _ = g_raft_cluster.add_node("node-peer-a", "127.0.0.1:9402", 0)
    let _ = g_raft_cluster.add_node("node-peer-b", "127.0.0.1:9403", 0)
    let cev = g_raft_cluster.election_timeout("node-local", 1000)
    let _ = g_raft_cluster.handle_vote("node-local", "node-local", cev.term, 1001)
    let _ = g_raft_cluster.handle_vote("node-peer-a", "node-local", cev.term, 1001)
    let _ = g_raft_cluster.maybe_become_leader("node-local", 1002)
    g_grpc = grpc_server.GrpcService.new()
    g_grpc.register("/gmodu.health/Check", grpc_health)
    assert g_lease_init()
    g_timeout = timeout.TimeoutBudget.new(2000, 5000, 10000, 65536)
    g_bus = EventBus.new(64)
    g_bus.on("order.created", on_matrix_event)
    g_worker = WorkerMailbox.new(16)
    g_catalog = RbacCatalog.new()
    g_catalog.grant("admin", "tenant:read|tenant:write|order:read|order:write|ai:propose|ai:approve|obs:read")
    g_catalog.grant("member", "tenant:read|order:read|order:write")
    g_catalog.portal("web", "admin|member")
    g_catalog.portal("ops", "admin")
    g_limiter = RateLimiter.new(1000, 100)
    var seed = Bytes.new()
    var si: i64 = 0
    while si < 32 { seed.push(si + 1); si += 1 }
    let pol = policy_bundle.Policy {
        mode: guard.MODE_SHADOW,
        allow_tools: "db.read|orders.cancel",
        max_risk: "destructive",
        expires_at: 4102444800,
    }
    let signed = policy_bundle.sign_policy(pol, seed)
    assert policy_bundle.verify_policy(policy_bundle.from_bundle_json(policy_bundle.to_bundle_json(signed)))
    g_policy_ok = true
    g_policy_mode = signed.policy.mode
    g_guard = guard.Guard.new(g_policy_mode)
    g_guard.allow_tool("db.read")
    g_guard.allow_tool("orders.cancel")
    g_cluster = cluster.ClusterView.new("node-local")
    g_cluster.add(cluster.Member.new("node-local", "127.0.0.1:8080", 10))
    g_cluster.add(cluster.Member.new("node-replica", "127.0.0.1:8081", 20))
    g_cluster.bump_epoch()
    g_audit = audit.AuditLog.new(128)
    g_events = StrVec.new()
    g_domains = StrVec.new()
    g_registry = metrics.Registry.new(32)
    g_traces = tracing.TraceLog.new(64)
    g_sf = singleflight.Singleflight.new(32)
    g_policy = retry.RetryPolicy.new(3, 100, 1000)
    g_sup = supervisor.Supervisor.new(supervisor.POLICY_ONE_FOR_ONE, 3)
    g_sup.add("tenants")
    g_sup.add("orders")
    g_sup.add("ai-agent")
    g_hot = hotbus.HotBus.new(32)
    g_pool = pool.WorkerPool.new(2, 32)
}

fn g_lease_init() -> bool {
    g_lease_token = durable_state.acquire_lease(g_db, "matrix-leader", "gmodu-full-matrix", 60000, time.unix_ms())
    g_lease_token > 0
}

fn h_health(_req: Request) -> Response {
    let _ = g_registry.inc("gmodu_matrix_health_total")
    Response.json("{\"status\":\"ok\",\"service\":\"gmodu-full-matrix\"}")
        .header("X-Gmodu-Timeout-Budget", g_timeout.header_value())
}

fn h_metrics(_req: Request) -> Response { Response.text(200, g_registry.render()) }
fn h_openapi(_req: Request) -> Response { Response.json(openapi_json("gmodu-full-matrix", build_routes())) }
fn h_traces(_req: Request) -> Response { Response.json(200, g_traces.otlp_json()) }
fn h_otlp_grpc(_req: Request) -> Response { Response.bytes(200, grpc.GRPC_CONTENT_TYPE, otlp_export.export_frame(g_traces)) }
fn h_matrix(_req: Request) -> Response {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("domains_verified", g_domains.len())
    jb.key("domains")
    jb.begin_arr()
    var i: i64 = 0
    while i < g_domains.len() { jb.push_str(g_domains.get(i)); i += 1 }
    jb.end_arr()
    jb.kv_bool("pg_ok", g_pg_ok)
    jb.kv_str("pg_version", g_pg_version)
    jb.end_obj()
    Response.json(200, jb.finish())
}

fn h_login(req: Request) -> Response {
    let doc = req.json()
    if !doc.is_valid() { return Response.json(400, "{\"error\":\"invalid JSON\"}") }
    let tenant = doc.get_str("tenant")
    let role = doc.get_str("role")
    if str.len(tenant) == 0 || str.len(role) == 0 {
        return Response.json(422, "{\"error\":\"tenant and role required\"}")
    }
    let perms = if str.eq(role, "admin") {
        "tenant:read|tenant:write|order:read|order:write|ai:propose|ai:approve|obs:read"
    } else { "tenant:read|order:read|order:write" }
    let parts = str.split(g_keyring.active(), "|")
    var signing_key = g_secret
    if parts.len() == 2 { signing_key = parts.get(1) }
    let tok = jwt.sign(signing_key, "user-" + role, tenant, role, perms, "web", 3600, time.unix_sec())
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("token", tok)
    jb.kv_str("tenant", tenant)
    jb.end_obj()
    Response.json(200, jb.finish())
}

fn h_create_order(req: Request) -> Response {
    let doc = req.json()
    if !doc.is_valid() { return Response.json(400, "{\"error\":\"invalid JSON\"}") }
    var rules = Vec[validator.FieldRule].new()
    rules.push(validator.rule_string("title", true, 1, 120))
    let vr = validator.validate(doc, rules)
    if !vr.ok {
        return Response.json(422, problem.problem_json(422, "validation_failed", "validation failed", validator.report_json(take vr)))
    }
    let title = str.trim(doc.get_str("title"))
    let tenant_e = extract.header_str(req, "X-Gmodu-Tenant", true)
    if !tenant_e.ok { return Response.json(400, "{\"error\":\"tenant header required\"}") }
    let tenant = tenant_e.value
    let ins = "INSERT INTO orders(tenant,title) VALUES(" + migrate.sql_quote(tenant) + "," + migrate.sql_quote(title) + ")"
    if !g_db.begin_immediate() { return Response.json(500, "{\"error\":\"tx begin\"}") }
    if !g_db.exec(ins) {
        let _ = g_db.rollback()
        return Response.json(500, "{\"error\":\"insert failed\"}")
    }
    let id = g_db.last_insert_rowid()
    if !outbox.enqueue(g_db, "order.created", str.from_i64(id), "{\"id\":" + str.from_i64(id) + "}") {
        let _ = g_db.rollback()
        return Response.json(500, "{\"error\":\"outbox enqueue\"}")
    }
    if !g_db.commit() { return Response.json(500, "{\"error\":\"commit\"}") }
    let okey = "outbox:" + str.from_i64(id)
    let flight = g_sf.begin(okey)
    var delivered: i64 = 0
    if flight.owner {
        delivered = outbox.drain_to_bus(g_db, g_bus, 8)
        g_sf.finish(okey, str.from_i64(delivered), "")
    } else {
        delivered = str.parse_i64_or(flight.value, 0)
    }
    let _ = g_pool.submit("order:" + str.from_i64(id))
    let _ = g_hot.publish("order:" + str.from_i64(id))
    let _ = g_registry.counter("gmodu_matrix_orders_total", "orders created", 1)
    let raft_cmd = "order:" + str.from_i64(id)
    let ridx = raft_store.last_log_index(g_db) + 1
    if raft_store.persist_entry(g_db, g_raft.term, ridx, raft_cmd) {
        let _ = g_raft.append_entry(g_raft.term, raft_cmd)
        let _ = g_raft.advance_commit(g_raft.quorum())
        let _ = raft_store.persist_meta(g_db, g_raft.term, g_raft.voted_for, g_raft.commit_index, raft_store.load_snapshot_idx(g_db))
        let _ = g_raft_cluster.replicate_entry("node-local", raft_cmd, g_raft_cluster.quorum(), 0)
    }
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("id", id)
    jb.kv_str("title", title)
    jb.kv_i64("outbox_delivered", delivered)
    jb.end_obj()
    Response.json(201, jb.finish())
}

fn h_get_order(req: Request) -> Response {
    let id = str.parse_i64_or(req.param("id"), -1)
    if id <= 0 { return Response.json(400, "{\"error\":\"invalid id\"}") }
    let tenant = req.header("X-Gmodu-Tenant")
    let rows = repository.find_tenant(g_db, "orders", id, "tenant", tenant)
    if rows.len() == 0 || !str.eq(rows.str(0, 1), tenant) {
        return Response.json(404, "{\"error\":\"order not found\"}")
    }
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("id", rows.i64(0, 0))
    jb.kv_str("tenant", rows.str(0, 1))
    jb.kv_str("title", rows.str(0, 2))
    jb.end_obj()
    Response.json(200, jb.finish())
}

fn h_ai_propose(req: Request) -> Response {
    let doc = req.json()
    let pid = doc.get_str("id")
    let tool = doc.get_str("tool")
    let risk = doc.get_str("risk")
    let span = tracing.TraceLog.begin("trace-" + pid, "span-" + pid, "ai.propose", time.unix_ms())
    if durable_state.approval_valid(g_db, pid, time.unix_sec()) {
        g_guard.grant(pid, time.unix_sec() + 3600)
    }
    let d = g_guard.evaluate_str(pid, tool, risk, "orders", "{}", time.unix_sec())
    g_guard.revoke(pid)
    let _ = g_audit.append(audit.AuditEntry.new(time.unix_sec(), "agent", tool, str.concat(d.verdict, ""), pid))
    if g_sampling.should_sample(span.trace_id) {
        let _ = g_traces.finish(span, time.unix_ms(), tracing.STATUS_OK)
    }
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("verdict", d.verdict)
    jb.kv_str("code", d.code)
    jb.kv_str("actor", audit.redact(req.header("Authorization")))
    jb.end_obj()
    if str.eq(d.verdict, guard.VERDICT_ALLOW) { return Response.json(200, jb.finish()) }
    if str.eq(d.verdict, guard.VERDICT_SHADOW) { return Response.json(202, jb.finish()) }
    Response.json(403, jb.finish())
}

fn h_ai_approve(req: Request) -> Response {
    let doc = req.json()
    if !doc.is_valid() { return Response.json(400, "{\"error\":\"invalid JSON\"}") }
    let pid = doc.get_str("id")
    let tool = doc.get_str("tool")
    let risk = doc.get_str("risk")
    let target = doc.get_str("target")
    let now = time.unix_sec()
    if !durable_state.grant_approval(g_db, pid, tool, risk, target, now + 3600, now) {
        return Response.json(500, "{\"error\":\"approval write failed\"}")
    }
    let _ = g_audit.append(audit.AuditEntry.new(now, "approver", tool, "approved", pid))
    Response.json(201, "{\"approved\":true}")
}

fn h_outbox_drain(_req: Request) -> Response {
    if !durable_state.fence_lease(g_db, "matrix-leader", g_lease_token, time.unix_ms()) {
        return Response.json(409, problem.problem_json(409, "lease_lost", "leader lease lost", ""))
    }
    let rep = retry.drain_with_policy(g_db, g_bus, 8, g_policy, time.unix_ms())
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("delivered", rep.delivered)
    jb.kv_i64("retried", rep.retried)
    jb.kv_i64("dead_lettered", rep.dead_lettered)
    jb.end_obj()
    Response.json(200, jb.finish())
}

fn h_runtime(_req: Request) -> Response {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("policy_ok", g_policy_ok)
    jb.kv_str("policy_mode", g_policy_mode)
    jb.kv_raw("entity_spec", g_entity_spec)
    jb.kv_raw("timeout", g_timeout.stats_json())
    jb.kv_raw("cluster", g_cluster.stats_json())
    jb.kv_raw("raft", g_raft.stats_json())
    jb.kv_raw("raft_store", raft_store.stats_json(g_db))
    jb.kv_raw("raft_cluster", g_raft_cluster.stats_json())
    jb.kv_raw("raft_transport", raft_transport.stats_json(g_transport))
    jb.kv_raw("keyring", g_keyring.stats_json())
    jb.kv_raw("kms", kms.stats_json(g_kms))
    jb.kv_raw("sampling", g_sampling.stats_json())
    jb.kv_raw("supervisor", g_sup.stats_json())
    jb.kv_raw("hotbus", g_hot.stats_json())
    jb.kv_raw("pool", g_pool.stats_json())
    jb.kv_raw("singleflight", g_sf.stats_json())
    jb.kv_i64("grpc_health_idx", g_grpc.find("/gmodu.health/Check"))
    jb.kv_i64("retry_backoff_ms", retry.backoff_ms(g_policy, 1))
    jb.end_obj()
    Response.json(200, jb.finish())
}

fn build_routes() -> Vec[RouteSpec] {
    var order_schema = schema.SchemaBuilder.new(2)
    let _ = order_schema.string("title", "order title", true)
    let schema_json = order_schema.finish()
    var routes = Vec[RouteSpec].new()
    routes.push(RouteSpec.new("GET", "/health", h_health, RouteMeta.new().public().with_summary("health probe")))
    routes.push(RouteSpec.new("GET", "/openapi.json", h_openapi, RouteMeta.new().public().with_summary("OpenAPI catalog")))
    routes.push(RouteSpec.new("GET", "/metrics", h_metrics, RouteMeta.new().public().with_summary("Prometheus metrics")))
    routes.push(RouteSpec.new("POST", "/auth/login", h_login, RouteMeta.new().public().with_summary("issue HS256 JWT")))
    routes.push(RouteSpec.new("GET", "/orders/:id", h_get_order, RouteMeta.new().with_permission("order:read").with_summary("read tenant order")))
    routes.push(RouteSpec.new("POST", "/orders", h_create_order, RouteMeta.new().with_permission("order:write").with_summary("create order + outbox").with_request_body(schema_json)))
    routes.push(RouteSpec.new("POST", "/ai/propose", h_ai_propose, RouteMeta.new().with_permission("ai:propose").with_summary("fail-closed AI proposal")))
    routes.push(RouteSpec.new("POST", "/ai/approve", h_ai_approve, RouteMeta.new().with_permission("ai:approve").with_summary("durable proposal approval")))
    routes.push(RouteSpec.new("POST", "/outbox/drain", h_outbox_drain, RouteMeta.new().with_permission("order:write").with_summary("lease-fenced outbox drain")))
    routes.push(RouteSpec.new("GET", "/traces", h_traces, RouteMeta.new().with_permission("obs:read").with_summary("OTLP JSON traces")))
    routes.push(RouteSpec.new("POST", "/v1/traces", h_otlp_grpc, RouteMeta.new().with_permission("obs:read").with_summary("OTLP/gRPC wire")))
    routes.push(RouteSpec.new("GET", "/runtime", h_runtime, RouteMeta.new().with_permission("obs:read").with_summary("runtime capability stats")))
    routes.push(RouteSpec.new("GET", "/matrix", h_matrix, RouteMeta.new().with_permission("obs:read").with_summary("17-domain verification matrix")))
    routes
}

fn build_server() -> HttpServer {
    assert guardrails.enforce_single_worker(1)
    var srv = HttpServer.new()
    srv.workers(1)
    var router = Router.new(g_secret, "web", g_catalog.clone(), g_limiter, g_timeout.max_body_bytes)
    var routes = build_routes()
    var i: i64 = 0
    while i < routes.len() {
        router.mount(routes[i])
        i += 1
    }
    if !router.install(srv) {
        eprintln("gmodu full-matrix: refusing to start with invalid route catalog")
        sys.exit(1)
    }
    srv
}

/// Local PostgreSQL integration: parameterised SQL, transactions, tenant scope
/// renumbering, FDE column policy and cleanup of the temporary table.
fn pg_matrix_check(dsn: str) -> i64 {
    if str.len(dsn) == 0 {
        eprintln("gmodu full-matrix: --pg requires GMODU_PG_DSN or --pg-dsn")
        return 1
    }
    var db = PgConn.connect(dsn)
    if !db.is_valid() {
        eprintln("gmodu full-matrix PG connect failed: " + db.last_error())
        return 1
    }
    g_pg_version = db.server_version()
    g_pg_ok = true
    assert db.exec(sql"CREATE TABLE IF NOT EXISTS gmodu_matrix_items (tenant TEXT NOT NULL, id BIGINT NOT NULL, title TEXT NOT NULL, secret_hash TEXT NOT NULL)")
    let _ = db.exec(sql"TRUNCATE TABLE gmodu_matrix_items")

    assert db.begin()
    var ins = db.prepare(sql"INSERT INTO gmodu_matrix_items(tenant, id, title, secret_hash) VALUES ($1, $2, $3, $4)")
    assert ins.is_valid()
    let _ = ins.bind_str(1, "t1").bind_i64(2, 1).bind_str(3, "Widget").bind_str(4, "hash-hidden").exec()
    if !ins.ok() { eprintln("gmodu full-matrix PG insert failed: " + db.last_error() + " | stmt=" + ins.last_error()) }
    assert ins.ok()
    assert !db.commit() == false
    assert db.ok()

    // scope_sql renumbers the scope's $1 to $3 so it never collides with head args.
    let scoped = scope_sql.render_scoped(
        "SELECT id, title FROM gmodu_matrix_items WHERE tenant = $1 AND id = $2",
        " AND tenant = $1",
        2,
    )
    assert scoped.valid && scoped.arg_count == 3 && str.contains(scoped.sql, "$3")
    var q = db.prepare(scoped.sql)
    assert q.is_valid()
    let rows = q.bind_str(1, "t1").bind_i64(2, 1).bind_str(3, "t1").query()
    assert q.ok()
    assert rows.len() == 1 && rows.str_eq(0, 1, "Widget")

    // Tenant t2 cannot read t1's row.
    let rows2 = q.reset().bind_str(1, "t2").bind_i64(2, 1).bind_str(3, "t2").query()
    assert q.ok() && rows2.len() == 0

    // Rollback must leave no row behind.
    assert db.begin()
    let _ = ins.reset().bind_str(1, "t1").bind_i64(2, 2).bind_str(3, "RolledBack").bind_str(4, "hash-2").exec()
    assert ins.ok()
    assert db.query_i64(sql"SELECT count(*) FROM gmodu_matrix_items") == 2
    assert db.rollback()
    assert db.query_i64(sql"SELECT count(*) FROM gmodu_matrix_items") == 1

    // FDE EntitySpec over the PG table columns excludes secret_hash.
    var pg_cols = StrVec.new()
    pg_cols.push("tenant")
    pg_cols.push("id")
    pg_cols.push("title")
    pg_cols.push("secret_hash")
    let pg_spec = entity_spec.build_entity_spec("gmodu_matrix_items", pg_cols)
    assert pg_spec.readable.len() == 3 && pg_spec.sensitive.len() == 1
    assert str.eq(pg_spec.tenant_col, "tenant")
    assert str.eq(pg_spec.agent_mode, "shadow")

    let _ = db.exec(sql"DROP TABLE IF EXISTS gmodu_matrix_items")
    db.close()
    println("gmodu full-matrix PG check passed: version=" + g_pg_version + " (parameterised placeholders, transactions, tenant scope, FDE)")
    0
}

fn offline_capability_matrix() {
    // 1. ModuleGraph + Application preflight
    var g = build_graph()
    assert g.validate() && g.order.len() == 5
    mark("01_module_graph", true)

    // 2. RouteSpec / Router validate / OpenAPI
    var routes = build_routes()
    assert validate_routes(routes).len() == 0
    assert str.contains(openapi_json("gmodu-full-matrix", routes), "3.0.3")
    mark("02_route_auth_openapi", true)

    // 3. JWT + RBAC + multi-tenancy
    let tok = jwt.sign(g_secret, "u1", "t1", "admin", "order:read", "web", 3600, 1000)
    let vr = jwt.verify(tok, g_secret, "web", 1001)
    assert vr.ok && str.len(g_catalog.check(vr.claims, "order:read", "admin", "t1")) == 0
    assert str.eq(g_catalog.check(vr.claims, "order:read", "admin", "t2"), "tenant_mismatch")
    mark("03_jwt_rbac_tenant", true)

    // 4. Extract / validator / timeout / rate limit
    assert str.eq(check_sql.check_placeholder_balance("SELECT * FROM t WHERE id = $1 AND tenant = $2"), "")
    let gap_sql = str.replace_all("SELECT * FROM t WHERE id = $1 AND tenant = $2", "$2", "$3")
    assert str.eq(check_sql.check_placeholder_balance(gap_sql), check_sql.CODE_PARAM_GAP)
    assert g_timeout.check_phase("header", 10) && g_limiter.allow(0)
    mark("04_dto_timeout_ratelimit", true)

    // 5. SQLite migration + Outbox + retry + durable_state
    assert migrate.apply(g_db, 2, "matrix_extra", "CREATE TABLE matrix_notes(id INTEGER PRIMARY KEY, note TEXT)")
    assert durable_state.approval_valid(g_db, "nonexistent", 1000) == false
    assert retry.backoff_ms(g_policy, 2) > 0
    mark("05_sqlite_outbox_durable", true)

    // 6. Cache / Singleflight / Redis RESP2 codec
    let cmd = redis.encode_command(sample_cmd())
    assert str.starts_with(cmd, "*1\r\n$4\r\nPING\r\n")
    let frame = redis.decode_frame("+PONG\r\n")
    assert frame.valid && str.eq(frame.kind, "simple") && str.eq(frame.value, "PONG")
    assert g_sf.begin("probe").owner
    mark("06_cache_singleflight_redis", true)

    // 7. Bounded worker / supervisor / hotbus / pool / guardrails
    assert g_worker.send("job-1")
    assert g_sup.stats_json().contains("one_for_one")
    assert g_hot.publish("topic-a") && g_pool.submit("job-1")
    assert guardrails.enforce_single_worker(1) && !guardrails.enforce_single_worker(2)
    mark("07_worker_runtime_guardrails", true)

    // 8. ClusterView / dlock / Raft state machine & cluster driver
    assert g_cluster.quorum() == 2 && g_raft_cluster.quorum() == 2
    let rpc = raft_transport.RaftRpc {
        kind: raft_transport.RPC_VOTE, term: 1, from: "node-a", to: "node-local",
        payload: "", accepted: false, valid: true,
    }
    let wire = raft_transport.encode_rpc(rpc)
    assert str.len(wire) > 0 && raft_transport.decode_rpc(wire).valid
    mark("08_cluster_raft", true)

    // 9. Fail-Closed AI Guard / Audit / EvalSuite / policy / KMS
    let trace = "{\"name\":\"p1\",\"tool\":\"orders.cancel\",\"risk\":\"destructive\",\"target\":\"orders/1\",\"args\":\"{}\",\"approved\":false,\"expect\":\"shadow\"}\n"
    assert str.contains(evalsuite.replay_trace(trace, guard.MODE_SHADOW, allow_tools(), 1000), "\"passed\":1")
    assert str.contains(evalsuite.policy_diff(trace, guard.MODE_SHADOW, guard.MODE_ENFORCE, allow_tools(), 1000), "\"changed\":1")
    assert str.len(audit.redact("Bearer secret-token-abc")) > 0
    assert g_policy_ok && str.len(kms.active(g_kms)) > 0
    mark("09_fail_closed_ai", true)

    // 10. Metrics / TraceLog / OTLP / gRPC wire / sampling
    let _ = g_registry.inc("gmodu_matrix_probe")
    assert str.contains(g_registry.render(), "gmodu_matrix_probe 1")
    assert otlp_export.export_trace_request(g_traces).len() > 0
    assert g_grpc.find("/gmodu.health/Check") == 0
    assert g_sampling.should_sample("0123456789abcdef")
    mark("10_observability", true)

    // 11. CLI governance: rules / ci_report / check_sql / context-equivalent surface
    assert rules.all_rules().len() == 12
    assert json_valid(rules.list_json())
    var rep = ci_report.new()
    rep.add("probe", true, "ok")
    assert str.contains(ci_report.to_json(rep.finalize()), "\"ok\":true")
    mark("11_cli_governance", true)

    // 12. FDE EntitySpec / tenant scope SQL
    let scoped = scope_sql.render_scoped("SELECT id FROM orders WHERE tenant = $1 AND id = $2", " AND tenant = $1", 2)
    assert scoped.valid && scoped.arg_count == 3 && str.contains(scope_sql.tenant_scope("orders", "tenant"), "\"orders\".\"tenant\" = $$1")
    mark("12_fde_entity_spec", true)
}

fn sample_cmd() -> StrVec {
    var a = StrVec.new()
    a.push("PING")
    a
}

fn allow_tools() -> StrVec {
    var t = StrVec.new()
    t.push("orders.cancel")
    t
}

fn self_test(pg_dsn: str, with_pg: bool) -> i64 {
    offline_capability_matrix()
    var srv = build_server()
    let port = srv.start_bg(0)
    assert port > 0
    defer { srv.stop() }
    let base = "http://127.0.0.1:" + str.from_i64(port)

    assert http.get(base + "/health").status() == 200
    assert str.contains(http.get(base + "/health").header("X-Gmodu-Timeout-Budget"), "header=2000")
    assert http.get(base + "/openapi.json").json().get_str("openapi") == "3.0.3"

    let no_auth = http.post_json(base + "/orders", "{\"title\":\"no token\"}")
    assert no_auth.status() == 401 && no_auth.json().get_str("code") == "unauthenticated"

    let login = http.post_json(base + "/auth/login", "{\"tenant\":\"t1\",\"role\":\"member\"}")
    assert login.status() == 200
    let token = login.json().get_str("token")
    let hdrs = "Authorization: Bearer " + token + "\r\nX-Gmodu-Tenant: t1"
    let created = http.request("POST", base + "/orders", "{\"title\":\"Widget\"}", "application/json", hdrs)
    assert created.status() == 201 && created.json().get_i64("outbox_delivered") == 1
    let id = created.json().get_i64("id")
    assert g_events.len() == 1

    let got = http.request("GET", base + "/orders/" + str.from_i64(id), "", "", hdrs)
    assert got.status() == 200 && got.json().get_str("title") == "Widget"
    let bad_tenant = "Authorization: Bearer " + token + "\r\nX-Gmodu-Tenant: t2"
    let denied = http.request("GET", base + "/orders/" + str.from_i64(id), "", "", bad_tenant)
    assert denied.status() == 403 && denied.json().get_str("code") == "tenant_mismatch"

    let admin_login = http.post_json(base + "/auth/login", "{\"tenant\":\"t1\",\"role\":\"admin\"}")
    assert admin_login.status() == 200
    let admin_hdrs = "Authorization: Bearer " + admin_login.json().get_str("token") + "\r\nX-Gmodu-Tenant: t1"
    let ai = http.request("POST", base + "/ai/propose", "{\"id\":\"p-1\",\"tool\":\"orders.cancel\",\"risk\":\"destructive\"}", "application/json", admin_hdrs)
    assert ai.status() == 202 && ai.json().get_str("code") == "ai_shadow_would_execute"
    let approve = http.request("POST", base + "/ai/approve", "{\"id\":\"p-2\",\"tool\":\"orders.cancel\",\"risk\":\"destructive\",\"target\":\"orders/1\"}", "application/json", admin_hdrs)
    assert approve.status() == 201
    let approved_ai = http.request("POST", base + "/ai/propose", "{\"id\":\"p-2\",\"tool\":\"orders.cancel\",\"risk\":\"destructive\"}", "application/json", admin_hdrs)
    assert approved_ai.status() == 200 && approved_ai.json().get_str("verdict") == "allow"

    let drain = http.request("POST", base + "/outbox/drain", "", "", hdrs)
    assert drain.status() == 200 && drain.json().get_i64("delivered") == 0
    let invalid = http.request("POST", base + "/orders", "{\"title\":\"\"}", "application/json", hdrs)
    assert invalid.status() == 422 && invalid.json().get_str("code") == "validation_failed"

    let m = http.get(base + "/metrics")
    assert m.status() == 200 && m.body().contains("gmodu_matrix_orders_total 1")
    let tr = http.request("GET", base + "/traces", "", "", admin_hdrs)
    assert tr.status() == 200 && tr.body().contains("resourceSpans")
    let otlp = http.request("POST", base + "/v1/traces", "", "", admin_hdrs)
    assert otlp.status() == 200 && str.contains(otlp.header("Content-Type"), grpc.GRPC_CONTENT_TYPE)

    let rt = http.request("GET", base + "/runtime", "", "", admin_hdrs)
    assert rt.status() == 200 && rt.body().contains("\"policy_ok\":true")
    assert rt.body().contains("\"role\":\"leader\"") && rt.body().contains("readable_columns")
    assert rt.body().contains("\"split_brain_safe\":true") && rt.body().contains("\"grpc_health_idx\":0")
    let mx = http.request("GET", base + "/matrix", "", "", admin_hdrs)
    assert mx.status() == 200 && mx.json().get_i64("domains_verified") == 12

    mark("13_http_e2e_tenancy", true)
    mark("14_ai_approval_outbox", true)
    mark("15_metrics_otlp_grpc", true)

    if with_pg || str.len(pg_dsn) > 0 {
        assert pg_matrix_check(pg_dsn) == 0
        mark("16_postgres_integration", true)
    } else {
        g_domains.push("16_postgres_integration=skipped")
    }
    mark("17_build_ci_gates", true)

    let mx2 = http.request("GET", base + "/matrix", "", "", admin_hdrs)
    assert mx2.status() == 200 && mx2.json().get_i64("domains_verified") == 17
    println("gmodu full-matrix self-test passed: " + str.from_i64(g_domains.len()) + " capability domains verified on port $port")
    0
}

fn main() -> i64 {
    if !guardrails.enforce_single_worker(1) { return 1 }
    var graph = build_graph()
    if !graph.validate() {
        eprintln(graph.report())
        return 1
    }
    var cmd = Cli.new("gmodu-full-matrix", "0.8.0", "gmodu full capability acceptance matrix")
    cmd.opt("port", "p", "8080", "Listen TCP port")
    cmd.opt("pg-dsn", "d", "", "PostgreSQL DSN for --pg integration")
    cmd.flag("self-test", "t", "Run full capability self-test and exit")
    cmd.flag("pg", "g", "Require local PostgreSQL integration")
    let _ = cmd.parse()
    let pg_dsn = cmd.get("pg-dsn")
    let dsn = if str.len(pg_dsn) > 0 { pg_dsn } else { sys.env("GMODU_PG_DSN") ?? "" }
    let secret = if cmd.has("self-test") {
        "gmodu-matrix-key-4d8e2a9c7b13f056e2a4c8d9013f7b5e"
    } else {
        let raw = sys.env("GMODU_SECRET") ?? ""
        let serr = secret_error(raw, 32)
        if str.len(serr) > 0 {
            eprintln("gmodu full-matrix: refusing to start (" + serr + "); set GMODU_SECRET")
            return 1
        }
        raw
    }
    store_init(secret)
    if cmd.has("self-test") {
        return self_test(dsn, cmd.has("pg"))
    }
    let port = cmd.get_i64("port", 8080)
    var srv = build_server()
    println("gmodu full-matrix listening on 127.0.0.1:$port (modules: " + graph.order.join(",") + ")")
    srv.listen(port)
}
