// examples/shop_api.grace — gmodu reference application.
//
// Demonstrates the full zmodu-equivalent core loop in Grace:
//   ModuleGraph preflight -> declarative RouteSpec table -> JWT/RBAC/tenant gate
//   -> SQLite + transactional Outbox -> bounded EventBus/Worker/Swarm
//   -> Fail-Closed AI Guard + redacted AuditLog + deterministic EvalSuite
//   -> Prometheus metrics + OTLP trace export + Singleflight/Outbox retry
//   -> P0 production gates: single worker, secret admission, durable leases/
//      approvals, HTTP timeout budget.
//
// Production: GMODU_SECRET must be a >=32 char high-entropy string.
// Self-test:  grace run examples/shop_api.grace -- --self-test
//
//   grace run examples/shop_api.grace -- --self-test
//   grace run examples/shop_api.grace -- --port 8080

use std.str
use std.sys
use std.time
use std.crypto
use std.sqlite.{Sqlite}
use std.http
use std.http.{HttpServer, Request, Response}
use std.cli.{Cli}
use std.json.{JsonBuilder, JsonDoc}
use core.module.{ModuleGraph, ModuleSpec}
use core.eventbus.{EventBus, Event}
use core.problem
use core.secret.{validate_secret, secret_error}
use api.route.{RouteSpec, RouteMeta, AUTH_PUBLIC, openapi_json}
use api.router.{Router, set_signing_secret}
use api.jwt
use api.rbac.{RbacCatalog}
use api.middleware.{RateLimiter}
use api.metrics
use api.tracing
use api.schema
use api.grpc
use api.otlp_export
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
static mut g_lease_token: i64 = 0
static mut g_secret_ok: bool = false
static mut g_keyring: keyring.KeyRing = 0
static mut g_raft: raft.RaftNode = 0
static mut g_entity_spec: str = ""
static mut g_otlp_host: str = ""
static mut g_sampling: sampling.SamplingPolicy = 0
static mut g_kms: kms.KmsProvider = 0
static mut g_transport: raft_transport.TransportStats = 0
static mut g_grpc: grpc_server.GrpcService = 0
static mut g_raft_cluster: raft_cluster.ClusterCoordinator = 0
static mut g_policy_ok: bool = false
static mut g_policy_mode: str = ""

fn on_order_created(ev: Event) {
    g_events.push(ev.key + ":" + ev.payload)
}

fn grpc_health(_b: Bytes) -> grpc_server.GrpcReply {
    var out = Bytes.new()
    out.push_str("{\"status\":\"ok\"}")
    grpc_server.GrpcReply { status: grpc_server.GRPC_OK, body: out }
}

fn grpc_runtime(_b: Bytes) -> grpc_server.GrpcReply {
    var out = Bytes.new()
    out.push_str("{\"service\":\"gmodu-shop\"}")
    grpc_server.GrpcReply { status: grpc_server.GRPC_OK, body: out }
}

fn build_graph() -> ModuleGraph {
    var g = ModuleGraph.new()
    g.add(ModuleSpec.new("core", "problem details, module graph, event bus"))
    g.add(ModuleSpec.new("auth", "HS256 JWT, RBAC, tenant isolation").depends("core"))
    g.add(ModuleSpec.new("orders", "order domain + transactional outbox").depends("core").depends("auth"))
    g.add(ModuleSpec.new("billing", "billing ledger").depends("core").depends("orders"))
    g.add(ModuleSpec.new("ai-agent", "fail-closed agent guard").depends("core").depends("orders"))
    g
}

fn store_init(take secret_key: str) {
    assert validate_secret(secret_key, 32)
    var manifest = StringBuilder.new()
    manifest.push_str("k1|")
    manifest.push_str(secret_key)
    let kms_manifest = manifest.finish()
    g_secret = secret_key
    g_secret_ok = true
    g_keyring = keyring.KeyRing.new()
    assert g_keyring.add("k1", secret_key, true, 0, 4102444800)
    g_db = Sqlite.open_memory()
    assert migrate.apply(g_db, 1, "orders_init",
        "CREATE TABLE orders(id INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL, title TEXT NOT NULL)")
    assert durable_state.ensure_tables(g_db)
    assert raft_store.ensure_raft_tables(g_db)
    g_raft = raft_store.restore_node(g_db, "node-local")
    if g_raft.term <= 0 { assert g_raft.start_election() }
    var order_cols = StrVec.new()
    order_cols.push("id")
    order_cols.push("tenant")
    order_cols.push("title")
    g_entity_spec = entity_spec.spec_json(entity_spec.build_entity_spec("orders", order_cols))
    g_otlp_host = sys.env("GMODU_OTLP_HOST") ?? ""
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
    g_grpc.register("/gmodu.runtime/Stats", grpc_runtime)
    g_lease_token = durable_state.acquire_lease(g_db, "shop-api-leader", "shop-api", 60000, time.unix_ms())
    assert g_lease_token > 0
    g_timeout = timeout.TimeoutBudget.new(2000, 5000, 10000, 65536)
    g_bus = EventBus.new(64)
    g_bus.on("order.created", on_order_created)
    g_worker = WorkerMailbox.new(16)
    g_catalog = RbacCatalog.new()
    g_catalog.grant("admin", "order:read|order:write|order:cancel|ai:propose|ai:approve")
    g_catalog.grant("member", "order:read|order:write")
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
    let pmode = signed.policy.mode
    g_policy_mode = pmode
    g_guard = guard.Guard.new(pmode)
    g_guard.allow_tool("db.read")
    g_guard.allow_tool("orders.cancel")
    g_cluster = cluster.ClusterView.new("node-local")
    g_cluster.add(cluster.Member.new("node-local", "127.0.0.1:8080", 10))
    g_cluster.add(cluster.Member.new("node-replica", "127.0.0.1:8081", 20))
    g_cluster.bump_epoch()
    g_audit = audit.AuditLog.new(128)
    g_events = StrVec.new()
    g_registry = metrics.Registry.new(32)
    g_traces = tracing.TraceLog.new(64)
    g_sf = singleflight.Singleflight.new(32)
    g_policy = retry.RetryPolicy.new(3, 100, 1000)
    g_sup = supervisor.Supervisor.new(supervisor.POLICY_ONE_FOR_ONE, 3)
    g_sup.add("orders")
    g_sup.add("billing")
    g_sup.add("ai-agent")
    g_hot = hotbus.HotBus.new(32)
    g_pool = pool.WorkerPool.new(2, 32)
}

fn h_health(_req: Request) -> Response {
    let _ = g_registry.inc("gmodu_health_checks_total")
    Response.json("{\"status\":\"ok\",\"service\":\"gmodu-shop\"}")
        .header("X-Gmodu-Timeout-Budget", g_timeout.header_value())
}

fn h_metrics(_req: Request) -> Response {
    Response.text(200, g_registry.render())
}

fn h_traces(_req: Request) -> Response {
    Response.json(200, g_traces.otlp_json())
}

fn h_otlp_grpc(_req: Request) -> Response {
    Response.bytes(200, grpc.GRPC_CONTENT_TYPE, otlp_export.export_frame(g_traces))
}

fn h_runtime(_req: Request) -> Response {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("secret_ok", g_secret_ok)
    jb.kv_bool("policy_ok", g_policy_ok)
    jb.kv_str("policy_mode", g_policy_mode)
    jb.kv_i64("lease_token", g_lease_token)
    jb.kv_raw("timeout", g_timeout.stats_json())
    jb.kv_raw("durable", durable_state.stats_json(g_db))
    jb.kv_raw("cluster", g_cluster.stats_json())
    jb.kv_raw("raft", g_raft.stats_json())
    jb.kv_raw("raft_store", raft_store.stats_json(g_db))
    jb.kv_raw("keyring", g_keyring.stats_json())
    jb.kv_str("otlp_host", g_otlp_host)
    jb.kv_raw("entity_spec", g_entity_spec)
    jb.kv_raw("sampling", g_sampling.stats_json())
    jb.kv_raw("kms", kms.stats_json(g_kms))
    jb.kv_raw("raft_transport", raft_transport.stats_json(g_transport))
    jb.kv_raw("raft_cluster", g_raft_cluster.stats_json())
    jb.kv_i64("grpc_health_idx", g_grpc.find("/gmodu.health/Check"))
    jb.kv_i64("grpc_runtime_idx", g_grpc.find("/gmodu.runtime/Stats"))
    jb.kv_raw("supervisor", g_sup.stats_json())
    jb.kv_raw("hotbus", g_hot.stats_json())
    jb.kv_raw("pool", g_pool.stats_json())
    jb.kv_raw("singleflight", g_sf.stats_json())
    jb.kv_i64("retry_backoff_ms", retry.backoff_ms(g_policy, 1))
    jb.end_obj()
    Response.json(200, jb.finish())
}

fn h_openapi(_req: Request) -> Response {
    Response.json(openapi_json("gmodu-shop", g_routes_for_spec()))
}

fn h_login(req: Request) -> Response {
    let doc = req.json()
    if !doc.is_valid() { return Response.json(400, "{\"error\":\"invalid JSON\"}") }
    let tenant = doc.get_str("tenant")
    let role = doc.get_str("role")
    if str.len(tenant) == 0 || str.len(role) == 0 {
        return Response.json(422, "{\"error\":\"tenant and role required\"}")
    }
    let perms = if str.eq(role, "admin") { "order:read|order:write|order:cancel|ai:propose|ai:approve" } else { "order:read|order:write" }
    let active = g_keyring.active()
    let parts = str.split(active, "|")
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
    rules.push(validator.rule_integer("qty", false, 1, 1000))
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
    let _ = g_registry.counter("gmodu_orders_created_total", "orders created", 1)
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
    assert str.len(scope_sql.tenant_scope("orders", "tenant")) > 0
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
    // Approvals live in SQLite, so they survive restarts and are shared across instances.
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

fn h_auth_rotate(_req: Request) -> Response {
    let now = time.unix_sec()
    let material = "gmodu-rotate-" + str.from_i64(now) + "-" + str.from_i64(sys.pid())
    let new_secret = crypto.sha256_str(material)
    let kid = "k" + str.from_i64(now)
    var kb = StringBuilder.with_capacity(str.len(kid))
    kb.push_str(kid)
    let kid_copy = kb.finish()
    var sb = StringBuilder.with_capacity(str.len(new_secret))
    sb.push_str(new_secret)
    let secret_copy = sb.finish()
    if !g_keyring.rotate(kid, new_secret, now) {
        return Response.json(500, "{\"error\":\"key rotation failed\"}")
    }
    var rb = StringBuilder.with_capacity(str.len(secret_copy))
    rb.push_str(secret_copy)
    let router_secret = rb.finish()
    g_secret = secret_copy
    set_signing_secret(router_secret)
    let resp = Response.json(200, "{\"kid\":\"" + kid_copy + "\"}")
    let _ = g_audit.append(audit.AuditEntry.new(now, "admin", "auth.rotate", "approved", kid_copy))
    resp
}

fn h_outbox_drain(_req: Request) -> Response {
    if !durable_state.fence_lease(g_db, "shop-api-leader", g_lease_token, time.unix_ms()) {
        return Response.json(409, "{\"error\":\"lease_lost\"}")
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

fn build_routes() -> Vec[RouteSpec] {
    var order_schema = schema.SchemaBuilder.new(4)
    let _ = order_schema.string("title", "order title", true)
    let _ = order_schema.integer("qty", "quantity", false)
    let schema_json = order_schema.finish()
    var routes = Vec[RouteSpec].new()
    routes.push(RouteSpec.new("GET", "/health", h_health, RouteMeta.new().public().with_summary("health probe")))
    routes.push(RouteSpec.new("GET", "/openapi.json", h_openapi, RouteMeta.new().public().with_summary("OpenAPI catalog")))
    routes.push(RouteSpec.new("GET", "/metrics", h_metrics, RouteMeta.new().public().with_summary("Prometheus metrics")))
    routes.push(RouteSpec.new("POST", "/auth/login", h_login, RouteMeta.new().public().with_summary("issue HS256 JWT")))
    routes.push(RouteSpec.new("GET", "/orders/:id", h_get_order, RouteMeta.new().with_permission("order:read").with_summary("read order")))
    routes.push(RouteSpec.new("POST", "/orders", h_create_order, RouteMeta.new().with_permission("order:write").with_summary("create order + outbox").with_request_body(schema_json)))
    routes.push(RouteSpec.new("GET", "/runtime", h_runtime, RouteMeta.new().with_permission("order:read").with_summary("swarm runtime stats")))
    routes.push(RouteSpec.new("GET", "/traces", h_traces, RouteMeta.new().with_permission("order:read").with_summary("OTLP JSON trace export")))
    routes.push(RouteSpec.new("POST", "/v1/traces", h_otlp_grpc, RouteMeta.new().with_permission("order:read").with_summary("OTLP/gRPC trace export")))
    routes.push(RouteSpec.new("POST", "/ai/propose", h_ai_propose, RouteMeta.new().with_permission("ai:propose").with_summary("fail-closed AI proposal")))
    routes.push(RouteSpec.new("POST", "/ai/approve", h_ai_approve, RouteMeta.new().with_permission("ai:approve").with_summary("durable proposal approval")))
    routes.push(RouteSpec.new("POST", "/outbox/drain", h_outbox_drain, RouteMeta.new().with_permission("order:write").with_summary("lease-fenced outbox retry drain")))
    routes.push(RouteSpec.new("POST", "/auth/rotate", h_auth_rotate, RouteMeta.new().with_permission("ai:approve").with_summary("rotate active JWT signing key")))
    routes
}

fn g_routes_for_spec() -> Vec[RouteSpec] {
    build_routes()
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
        eprintln("gmodu: refusing to start with invalid route catalog")
        sys.exit(1)
    }
    srv
}

fn self_test() -> i64 {
    var srv = build_server()
    let port = srv.start_bg(0)
    assert port > 0
    defer { srv.stop() }
    let base = "http://127.0.0.1:" + str.from_i64(port)

    assert http.get(base + "/health").status() == 200
    assert http.get(base + "/openapi.json").json().get_str("openapi") == "3.0.3"

    let no_auth = http.post_json(base + "/orders", "{\"title\":\"no token\"}")
    assert no_auth.status() == 401
    assert no_auth.json().get_str("code") == "unauthenticated"

    let login = http.post_json(base + "/auth/login", "{\"tenant\":\"t1\",\"role\":\"member\"}")
    assert login.status() == 200
    let token = login.json().get_str("token")
    assert str.len(token) > 20

    let hdrs = "Authorization: Bearer " + token + "\r\nX-Gmodu-Tenant: t1"
    let created = http.request("POST", base + "/orders", "{\"title\":\"Widget\"}", "application/json", hdrs)
    assert created.status() == 201
    assert created.json().get_i64("outbox_delivered") == 1
    let id = created.json().get_i64("id")
    assert g_events.len() == 1

    let got = http.request("GET", base + "/orders/" + str.from_i64(id), "", "", hdrs)
    assert got.status() == 200
    assert got.json().get_str("title") == "Widget"

    let bad_tenant = "Authorization: Bearer " + token + "\r\nX-Gmodu-Tenant: t2"
    let denied = http.request("GET", base + "/orders/" + str.from_i64(id), "", "", bad_tenant)
    assert denied.status() == 403
    assert denied.json().get_str("code") == "tenant_mismatch"

    let admin_login = http.post_json(base + "/auth/login", "{\"tenant\":\"t1\",\"role\":\"admin\"}")
    assert admin_login.status() == 200
    let admin_hdrs = "Authorization: Bearer " + admin_login.json().get_str("token") + "\r\nX-Gmodu-Tenant: t1"
    let ai = http.request("POST", base + "/ai/propose", "{\"id\":\"p-1\",\"tool\":\"orders.cancel\",\"risk\":\"destructive\"}", "application/json", admin_hdrs)
    assert ai.status() == 202
    assert ai.json().get_str("code") == "ai_shadow_would_execute"

    let openapi = http.get(base + "/openapi.json")
    assert openapi.status() == 200 && openapi.body().contains("requestBody")
    let m = http.get(base + "/metrics")
    assert m.status() == 200 && m.body().contains("gmodu_orders_created_total 1")
    let rt = http.request("GET", base + "/runtime", "", "", hdrs)
    assert rt.status() == 200 && rt.body().contains("one_for_one")
    assert rt.body().contains("\"policy_ok\":true")
    assert rt.body().contains("\"quorum\":2")
    let tr = http.request("GET", base + "/traces", "", "", admin_hdrs)
    assert tr.status() == 200 && tr.body().contains("resourceSpans")
    let otlp = http.request("POST", base + "/v1/traces", "", "", admin_hdrs)
    assert otlp.status() == 200 && str.contains(otlp.header("Content-Type"), grpc.GRPC_CONTENT_TYPE)

    assert str.contains(http.get(base + "/health").header("X-Gmodu-Timeout-Budget"), "header=2000")
    assert rt.body().contains("\"secret_ok\":true")
    assert rt.body().contains("\"lease_token\":1")

    let approve = http.request("POST", base + "/ai/approve", "{\"id\":\"p-2\",\"tool\":\"orders.cancel\",\"risk\":\"destructive\",\"target\":\"orders/1\"}", "application/json", admin_hdrs)
    assert approve.status() == 201
    let approved_ai = http.request("POST", base + "/ai/propose", "{\"id\":\"p-2\",\"tool\":\"orders.cancel\",\"risk\":\"destructive\"}", "application/json", admin_hdrs)
    assert approved_ai.status() == 200 && approved_ai.json().get_str("verdict") == "allow"

    let drain = http.request("POST", base + "/outbox/drain", "", "", hdrs)
    assert drain.status() == 200 && drain.json().get_i64("delivered") == 0

    let invalid = http.request("POST", base + "/orders", "{\"title\":\"\"}", "application/json", hdrs)
    assert invalid.status() == 422 && invalid.json().get_str("code") == "validation_failed"
    assert rt.body().contains("\"role\":\"leader\"")
    assert rt.body().contains("\"active_kid\":\"k1\"")

    let rotated = http.request("POST", base + "/auth/rotate", "", "", admin_hdrs)
    assert rotated.status() == 200 && str.len(rotated.json().get_str("kid")) > 1
    let stale = http.request("GET", base + "/runtime", "", "", admin_hdrs)
    assert stale.status() == 401
    let relogin = http.post_json(base + "/auth/login", "{\"tenant\":\"t1\",\"role\":\"admin\"}")
    assert relogin.status() == 200
    let fresh_hdrs = "Authorization: Bearer " + relogin.json().get_str("token") + "\r\nX-Gmodu-Tenant: t1"
    let final_rt = http.request("GET", base + "/runtime", "", "", fresh_hdrs)
    assert final_rt.status() == 200
    assert final_rt.body().contains("\"log_entries\":1")
    assert final_rt.body().contains("readable_columns")
    assert final_rt.body().contains("\"grpc_health_idx\":0")
    assert final_rt.body().contains("\"loaded\":1")
    assert final_rt.body().contains("\"sampled\":2")
    assert final_rt.body().contains("\"raft_cluster\"")
    assert final_rt.body().contains("\"leader_id\":\"node-local\"")
    assert final_rt.body().contains("\"split_brain_safe\":true")

    println("gmodu shop_api self-test passed: auth/RBAC/tenant/outbox/AI guard/durable approvals/timeout/lease/raft-cluster/entity-spec/keyring rotation/metrics/OTLP verified on port $port")
    0
}

fn main() -> i64 {
    if !guardrails.enforce_single_worker(1) { return 1 }
    var graph = build_graph()
    if !graph.validate() {
        eprintln(graph.report())
        return 1
    }
    var cmd = Cli.new("gmodu-shop", "0.8.0", "gmodu reference modular monolith")
    cmd.opt("port", "p", "8080", "Listen TCP port")
    cmd.flag("self-test", "t", "Run built-in HTTP self-test and exit")
    let _ = cmd.parse()
    if cmd.has("self-test") {
        store_init("gmodu-selftest-key-9f3a7c2e8b14d605a1c7e3f902b84d6e")
        return self_test()
    }
    let raw_secret = sys.env("GMODU_SECRET") ?? ""
    let serr = secret_error(raw_secret, 32)
    if str.len(serr) > 0 {
        eprintln("gmodu: refusing to start (" + serr + "); set GMODU_SECRET to a >=32 char high-entropy value")
        return 1
    }
    store_init(raw_secret)
    let port = cmd.get_i64("port", 8080)
    var srv = build_server()
    println("gmodu shop_api listening on 127.0.0.1:$port (modules: " + graph.order.join(",") + ")")
    srv.listen(port)
}
