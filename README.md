# gmodu

**A modular monolith & fail-closed AI backend framework built in Grace** — single native binary, zero GC, zero external linker, capability attenuation and static verification.

gmodu reimplements the core architectural contract of [zmodu](https://github.com/chy3xyz/zmodu) on [latest Grace upstream/master](https://github.com/egoist/grace) (v0.5.7+, hardened): module dependency graph preflight, declarative routing and auth catalog, transactional Outbox, bounded mailbox workers, deny-by-default AI Guard, and deterministic offline EvalSuite / TraceLog replay.

## Quick Start

Requires the latest Grace compiler from `upstream/master` (`--checked-arith` / `ffi: .Deny` / `audit --strict-ffi` / `static_mut_data_race` / `captured_mut_data_race`; `$GRACE_BIN` defaults to `../grace/build/grace`):

```sh
# Built-in gates and self-test
$GRACE_BIN run --checked-arith src/cli/gmodu.grace -- ci .

# End-to-end HTTP reference app self-test (ephemeral port)
$GRACE_BIN run examples/shop_api.grace -- --self-test

# Full acceptance matrix across 17 core capability domains (JWT/RBAC/FDE/Raft/AI/OTLP, offline)
$GRACE_BIN run --checked-arith examples/full_matrix.grace -- --self-test

# Full acceptance matrix + local PostgreSQL integration (parameterized $N, transactions, tenant isolation, FDE)
GMODU_PG_DSN='postgres://nx3@127.0.0.1:5432/postgres?sslmode=disable' \
  $GRACE_BIN run --checked-arith examples/full_matrix.grace -- --self-test --pg

# PostgreSQL repository + WebSocket hub self-test (loopback WS, offline)
$GRACE_BIN run --checked-arith examples/pg_ws_matrix.grace -- --self-test

# ... plus live PostgreSQL (pool, versioned migration, tenant CRUD, LISTEN/NOTIFY)
GMODU_PG_DSN='postgres://nx3@127.0.0.1:5432/postgres?sslmode=disable' \
  $GRACE_BIN run --checked-arith examples/pg_ws_matrix.grace -- --self-test --pg

# Healing single-Industry-Pack MVP (32 live business routes, six-primitives, manifest precheck, sqlx paging, LLM guard, WS binary, adapter HTTP, fanout, PG executor)
$GRACE_BIN run --checked-arith examples/healing_mvp.grace -- --self-test

# ... plus live PostgreSQL tenant isolation check
GMODU_PG_DSN='postgres://nx3@127.0.0.1:5432/postgres?sslmode=disable' \
  $GRACE_BIN run --checked-arith examples/healing_mvp.grace -- --self-test --pg

# Run the reference app
GMODU_SECRET='your-32-byte-secret' $GRACE_BIN run examples/shop_api.grace -- --port 8080

# Generate a layered scaffold from a SQL schema (prints by default; --out writes to disk)
$GRACE_BIN run src/cli/gmodu.grace -- scaffold schema.sql --name shop --out ./out

# Generate compilable Grace layered modules (must live inside the gmodu package/workspace)
$GRACE_BIN run src/cli/gmodu.grace -- scaffold-full schema.sql --name shop --out ./src/app

# Offline SQL placeholder and injection-risk check
$GRACE_BIN run src/cli/gmodu.grace -- check-sql .

# Generate a read-only, tenant-scoped EntitySpec and fail-closed Agent binding from SQL
$GRACE_BIN run src/cli/gmodu.grace -- entity-spec schema.sql

# Sign / verify Ed25519 policy bundles (tamper-proof)
$GRACE_BIN run src/cli/gmodu.grace -- policy demo
$GRACE_BIN run src/cli/gmodu.grace -- policy check bundle.json

# Single-module public contract summary (for AI/Agent tool boundaries, no implementation bodies)
$GRACE_BIN run src/cli/gmodu.grace -- context . --module api --format compact

# Full AI context bundle (complete multi-line signatures, struct fields, all routes, forbidden list, digest)
$GRACE_BIN run src/cli/gmodu.grace -- ai-bundle . --format json
$GRACE_BIN run src/cli/gmodu.grace -- ai-bundle . --out AI_CONTEXT.md

# Unified error-code catalog (HTTP status / redaction / AI fix hint)
$GRACE_BIN run src/cli/gmodu.grace -- errors --format json

# Targeted verification & machine-readable diagnostics for AI self-repair (<= 5s)
$GRACE_BIN run src/cli/gmodu.grace -- verify . --changed src/data/sqlx.grace --format json

# Unified resource budget catalog / static budget scan (9th CI gate)
$GRACE_BIN run src/cli/gmodu.grace -- budget --catalog --format json
$GRACE_BIN run src/cli/gmodu.grace -- budget .

# Incident-derived golden templates and anti-pattern rules (10th CI gate)
$GRACE_BIN run src/cli/gmodu.grace -- patterns --catalog --format json
$GRACE_BIN run src/cli/gmodu.grace -- patterns .

# Contract version digest lock (prevents AI from using outdated APIs)
$GRACE_BIN run src/cli/gmodu.grace -- contract-hash . --expect 'v1:6:623:171:46:118:0.8.0:0.5.7'

# DDL + Industry Pack Manifest -> compilable scope routes, module skeleton and test stub
$GRACE_BIN run src/cli/gmodu.grace -- scaffold-spec examples/healing_mvp/schema.sql \
  --manifest examples/healing_mvp/pack_healing.json --name healing --out .

# Auto-generated fail-closed property test suite (6 invariant classes)
$GRACE_BIN run src/cli/gmodu.grace -- property-tests --catalog --format json
$GRACE_BIN run src/cli/gmodu.grace -- property-tests . --changed src/data/sqlx.grace --out /tmp/gmodu_props

# Machine-readable domain compliance policy (11th CI gate)
$GRACE_BIN run src/cli/gmodu.grace -- compliance examples/healing_mvp/pack_healing.json --format json
$GRACE_BIN run src/cli/gmodu.grace -- compliance examples/healing_mvp/pack_healing.json \
  --role guest --action approval

# Rule catalog and explanation for a single rule
$GRACE_BIN run src/cli/gmodu.grace -- explain-rule --list
$GRACE_BIN run src/cli/gmodu.grace -- explain-rule b32

# Full CI gate (compact JSON report)
$GRACE_BIN run src/cli/gmodu.grace -- ci . --json

# Full test suite
./tools/ci_check.sh
```

## Layered Architecture

```
core  <-  { api, data, runtime }  <-  ai  <-  cli / examples
```

| Layer | Modules | Responsibility |
|---|---|---|
| `core` | `module`, `app`, `problem`, `eventbus` | Module graph validation, topological order, pre-serve gates, RFC 7807 errors, bounded event log |
| `api` | `route`, `router`, `middleware`, `jwt`, `rbac`, `metrics`, `tracing`, `schema`, `grpc`, `otlp_export`, `ws`, `ws_hub` | Declarative route table, OpenAPI + JSON Schema, JWT/RBAC/tenant, token bucket, Prometheus/OTLP, gRPC wire encoding, WebSocket upgrade/JWT auth/session hub |
| `data` | `migrate`, `outbox`, `cache`, `singleflight`, `retry`, `redis`, `pg_store`, `pg_repository`, `pg_migrate`, `pg_events` | SQLite and PostgreSQL migrations, transactional Outbox + retry/dead-letter, sharded cache, same-key deduplication, RESP2 Redis client with bounded Pipeline, `std.postgres` pool + 1-based `$N` tenant repository + LISTEN/NOTIFY |
| `runtime` | `worker`, `supervisor`, `hotbus`, `pool`, `cluster`, `dlock` | Bounded mailboxes, three supervision strategies, HotBus, WorkerPool, ClusterView read-side routing, lease-based distributed locks |
| `ai` | `guard`, `audit`, `evalsuite`, `policy_bundle` | Deny-by-default Guard, approval expiry, redacted audit log, JSONL replay and policy diff, Ed25519 signed policy bundles |
| `cli` | `gmodu`, `scaffold` | `doctor` / `harden` / `ci` / `check` / `scaffold` / `policy` / `selftest` |

## Core Capability Comparison with zmodu

| zmodu Capability | gmodu Implementation | Status |
|---|---|---|
| `ModuleGraph` (missing/self/duplicate dependencies, `_allowed_dependencies_`, internal) | `core.module.ModuleGraph` + `Application.from_graph` | Implemented |
| `ComptimeRouter` (route table / auth metadata / OpenAPI) | `api.route` + `api.router` + fail-closed preflight validation | Implemented (preflight gate, not Zig `inline for`) |
| JWT + multi-portal RBAC + multi-tenancy | `api.jwt` + `api.rbac` (constant-time signature check, tenant claim validation) | Implemented |
| HTTP/1.1 + HTTP/2 + TLS 1.3 + WS + SSE | `api.ws` + `api.ws_hub` + reuses `std.http` / `std.h2` / `std.tls` / `std.ws` / `std.sse` | WS upgrade (`?v=`/JWT) + session hub implemented; no SSE wrapper; `api.ws_binary` is a protobuf-like/GOB-lite subset, not a full protobuf/GOB runtime |
| SQLx / ORM / Migration / Outbox | `std.sqlite` + `data.migrate` + `data.outbox`; `data.pg_store` / `pg_repository` / `pg_migrate` / `pg_events` | SQLite + PostgreSQL repository implemented (no unified driver trait, ORM or MySQL) |
| PostgreSQL pool + LISTEN/NOTIFY fanout transport | `data.pg_store.PgPool` + `data.pg_events` | Implemented (fail-closed DSN, bounded acquire, whitelisted channels; single-process hub only) |
| Redis RESP client | `data.redis` (GET/SET/DEL/INCR/PING + bounded Pipeline) | Implemented (RESP2 codec + TCP) |
| ShardedCache / Singleflight | `data.cache.ShardedCache` + `data.singleflight.Singleflight` | Core implemented (TTL jitter, reject when full, same-key deduplication) |
| Outbox retry and dead-letter | `data.retry.drain_with_policy` (exponential backoff + `gmodu_dead_letter`) | Implemented |
| Bounded mailbox Worker / supervision tree | `runtime.worker` + `supervisor` + `hotbus` + `pool` | Implemented (bounded mailbox, three supervision strategies, Fanout, WorkerPool) |
| Fail-Closed `ai.Guard` / EvalSuite / TraceLog | `ai.guard` + `ai.audit` + `ai.evalsuite` | Core implemented |
| `scaffold` / `doctor` / `harden` / `ci` | `gmodu scaffold` / `doctor` / `harden` / `ci` | Implemented (SQL -> layered modules and AGENTS skeleton) |
| Prometheus `/metrics` / OTLP JSON | `api.metrics.Registry` + `api.tracing.TraceLog` | Implemented (text exposition + OTLP JSON spans) |
| gRPC / OTLP wire encoding | `api.grpc` + `api.otlp_export` + `api.grpc_server` | Implemented (frames/Varint/Protobuf/`grpc-status` trailer + HTTP/2 unary server transport) |
| ClusterView / distributed locks / policy bundles | `runtime.cluster` + `runtime.dlock` + `ai.policy_bundle` | Read-side routing + Quorum + fencing token + Ed25519 policy verification |
| Raft replication / durable policy approvals | `runtime.raft` + `runtime.raft_store` + `runtime.raft_transport` + `runtime.raft_cluster` + `data.durable_state` | Implemented (deterministic multi-node election/snapshot catch-up + SQLite persistence; external network transport is driven by the caller) |
| `context --module` / `explain-rule` / `ci --json` | `cli.context` + `cli.rules` + `cli.ci_report` | Implemented (public contract summary, rule explanations, bounded JSON report) |
| FDE EntitySpec / Agent read-only data binding | `cli.entity_spec` + `data.scope_sql` + `gmodu entity-spec` | Implemented (DDL sensitive-column exclusion, tenant column detection, fail-closed `shadow` + `max_risk=read` binding) |
| SQLx-style tenant query & pagination builder | `data.sqlx` + `examples/healing_mvp/schema.sql` | Implemented (allowlisted identifiers, safe `$N` renumbering, bound LIMIT/OFFSET, fail-closed tenant predicate; no unified driver/ORM) |
| Multi app scope routes & module-flag gates | `api.app_scope` | Implemented (`admin-api` / `app-api` / `public` scopes, permission enforcement, duplicate & privilege-conflict checks) |
| Industry Pack Manifest / precheck / install plan | `core.industry_pack` + `examples/healing_mvp/pack_healing.json` | Implemented (fail-closed manifest parsing, table/flag/deny-topic precheck, ordered install plan) |
| Fail-Closed LLM HTTP/SSE client | `ai.llm_client` | Implemented (OpenAI-compatible JSON, deny-topic Guard, SSE/chunked decode, key-free reporting) |
| Cron / SOP scheduling state machine | `runtime.cron` | Implemented (bounded task queue, tenant-bound due events, tick advancement, pause) |
| Tenant-scoped knowledge index / RAG | `data.rag` | Implemented (UTF-8 safe chunking, tokenization, exact tenant filter, integer coverage scoring) |
| WebSocket line protocol & fanout envelope | `api.ws_protocol` | Implemented (versioned JSON envelope, strict validation, compact cluster payload) |
| External integration sign & request plan | `ai.external_adapter` | Implemented (AWS SigV4, HMAC webhook constant-time check, Stripe/WeChat plans, SFTP fail-closed; plan only, no network I/O) |
| Six-primitive Life Contract state machines | `core.life_primitives` | Implemented (Contract/Entitlement/Billing/Journey/Fulfillment/Attribution fail-closed transitions and invariants) |
| WS binary frame codec (protobuf-like / GOB-lite subset) | `api.ws_binary` | Implemented (varint + type-tag subset, IEEE CRC32, `ws_protocol` envelope interop, 8000-byte bound; not full protobuf/GOB) |
| External adapter HTTP/1.1 executor | `ai.adapter_executor` | Implemented (allowlisted hosts, bounded timeout/response, 3xx rejection, redacted report; loopback/trusted-proxy only, no TLS client) |
| Cross-replica fanout delivery state machine | `runtime.fanout_driver` | Implemented (exact tenant+room match, bounded FIFO idempotency, 8000-byte payload gate, redacted report) |
| Six-primitive business service orchestration | `core.life_service` | Implemented (lead/assessment/contract/entitlement/billing flow, event idempotency, crisis blocking, redacted report) |
| WS binary frame operation dispatch | `api.ws_frame_rpc` | Implemented (ACK/FANOUT/STATUS mapping, tenant+room exactness, wildcard rejection, ACK frame encoding) |
| Six-table tenant SQL plan builder | `data.pg_life_store` | Implemented (allowlisted `life_*` tables, bound `$1..$N` SELECT/COUNT/UPDATE plans, fail-closed tenant gate) |
| Latest Grace race-freedom governance | `runtime.race_governance` + `gmodu ci` | Implemented (source-level audit modelling `static_mut_data_race` / `captured_mut_data_race`; 7th CI gate) |
| Runtime scope route matching & authorization | `api.scope_dispatcher` | Implemented (exact + single-segment `:slug`/`:id` matching, public/permission/module-flag fail-closed gate) |
| 32-route healing business application | `cli.healing_app` | Implemented (all 32 routes dispatch to six-primitive service, assessment/crisis, pack, RAG/cron/AI guard/fanout; idempotent, redacted) |
| Fail-closed HTTP request bridge | `cli.healing_http` | Implemented (JWT verify, tenant & permission gates, `X-Gmodu-Code` header; no `h_ok` stubs remain) |
| Parameterized PG life SQL executor | `data.pg_life_executor` | Implemented (1-based binding for `pg_life_store` SELECT/COUNT/UPDATE plans, tenant-exact, fail-closed) |
| Complete AI context bundle | `cli.ai_bundle` + `cli.context` | Implemented (multi-line signature joining, dedup, struct fields, `RouteSpec`+`ScopeRoute` catalog, layer matrix, forbidden list, deterministic digest) |
| Unified error-code catalog | `core.error_codes` | Implemented (118 unique codes, HTTP status / redaction / AI fix hint, fail-closed lookup) |
| Machine-readable diagnostics & targeted verify | `cli.diagnostics` + `cli.verify_cmd` | Implemented (`file:line:rule:fix_hint:good_example`, redacted compiler stderr parse, targeted check/test by changed files) |
| Declarative invariant annotations | `core.contract_annotations` + `cli.contract_check` | Implemented (`@tenant_required`, `@allowlist_ident`, `@bounded`, `@redact`, `@idempotent`, `@fail_closed`; 8th CI gate) |
| Unified resource budget gate | `core.budget` + `cli.budget_check` | Implemented (23 budget rules, unbounded loop/growth, missing TCP timeout, limit exceeded; 9th CI gate) |
| Golden templates & incident anti-patterns | `cli.patterns` | Implemented (10 P-01..P-10 patterns, 5 blocker scanners incl. missing `take` and `fn(T)` take-callback; 10th CI gate) |
| Contract version digest lock | `cli.contract_hash` | Implemented (deterministic digest locking module counts, routes, error codes, package & Grace versions) |
| DDL/Manifest compilable skeleton generator | `cli.scaffold_spec` | Implemented (20 tables / 32 ScopeRoutes / annotated module + runnable fail-closed test stub from `schema.sql` + `pack_healing.json`) |
| Auto-generated fail-closed property tests | `cli.property_tests` | Implemented (6 PROP-01..06 invariant classes, targeted changed-file suite, runnable `grace test` output) |
| Domain compliance policy pack | `core.compliance_policy` + `cli.policy_pack` | Implemented (18 rules: crisis/deny_topics/approval/tenant/privacy/billing, machine-readable AI context injection; 11th CI gate) |
| Dialect-neutral SQL plan layer | `data.dialect` + `data.query_ir` | Implemented (`postgres`/`sqlite` placeholders & identifier whitelist, tenant always bind #1 and never interpolated, fail-closed `QueryPlan` for SELECT/COUNT/UPDATE) |
| Compile-time model metadata & tenant guard | `data.model` + `data.model_types` | Implemented (`comptime for Type.fields(T)` column unrolling, tenant-column validation, tenant-bound CRUD SQL, no tenant-free query API) |
| Dual-stack thin executor convergence | `data.exec_result` + `data.sqlite_executor` + `data.pg_executor` | Implemented (one `QueryPlan` + `#1 tenant` bind order + redacted `ExecResult` across in-memory SQLite and live PostgreSQL; no unified connection trait) |
| Outbound HTTPS/TLS 1.3 client | `ai.tls_client` | Implemented (`std.http.HttpClient` + TLS 1.3, HTTPS-only allowlist, no downgrade/redirect, pinned CA, bounded response, redacted report) |
| Deterministic worker sharding & readiness | `runtime.worker_sharding` | Implemented (bounded rolling hash, ownership check, honest multi-worker readiness gate; `enforce_single_worker(1)` unchanged) |
| Multi-frontend runtime vocab overlays | `core.runtime_vocab` | Implemented (3 scopes, locked crisis/privacy/deny-topic terms immutable, deterministic unlocked overrides, redacted report) |
| MySQL third-dialect plan gate | `data.mysql_plan` | Implemented (backtick identifiers, `?` lowering, tenant-bound SELECT/COUNT/UPDATE, `driver_status()` fails closed with `mysql_driver_unavailable`) |

## P3.1 — 出站 TLS、分片就绪、多前端词汇与 MySQL 计划层

`docs/P3_1.md` 落地 P3 中在最新 Grace 上真实可交付的四项：基于 `std.tls`/`std.http.HttpClient` 的真出站 HTTPS/TLS 1.3 fail-closed 客户端、确定性与「诚实拒绝」的多 worker 分片就绪门禁、三作用域运行时词汇覆盖（锁定危机/隐私/禁题不可覆盖）、MySQL 第三方言计划层与显式驱动不可用门禁。仍保留 P3 边界：`workers(1)`、无 MySQL 驱动（受 `--strict-ffi` 约束）、跨模块泛型 `Type.fields(T)` 与 `Vec[Struct].new()` 析构需 Grace 编译器修复、完整 protobuf/GOB 与真实跨副本 fanout 留待 P3.2/P3.3。契约哈希 `v1:6:623:171:46:118:0.8.0:0.5.7`。

## Unified Data P2 — 双栈薄 executor 归拢

`docs/UNIFIED_DATA_P2.md` 把 P0/P1 的 `QueryPlan` 接到统一执行面：`data.exec_result` 提供共享脱敏 `ExecResult`（含 `core.error_codes` 状态/脱敏映射与 3 个新错误码 `exec_invalid_plan` / `exec_dialect_mismatch` / `exec_bind_mismatch`），`data.sqlite_executor`（`std.sqlite` 预处理 `?` 绑定，含 UPDATE 占位符重排）与 `data.pg_executor`（`std.postgres` 1-based `$N` 绑定）消费同一计划并遵守同一绑定序；连接对象仍按方言分离，不引入统一连接 trait。`examples/healing_mvp.grace --self-test [--pg]` 增加双栈对照自检；契约哈希 `v1:6:596:161:46:106:0.8.0:0.5.7`。

## Unified Data P0+P1 — 统一 driver 与 ORM 设计落地

`docs/UNIFIED_DATA_P0_P1.md` 明确「参考 zmodu sqlx 架构范式、不移植其 C 驱动层」：`data.dialect` / `data.query_ir` 统一方言与租户绑定计划，`data.model` 以 Grace `comptime for Type.fields(T)` 派生列并通过 API 形态强制租户护栏。已知编译器约束：`Type.fields(T)` 在泛型定义模块解析符号，故需反射的模型声明在 `src/data/model_types.grace`；`gmodu doctor` 新增 `src_imports_tests` 门禁防止生产源码反向导入测试。

## AI-First P2 — 骨架直出、属性测试与领域合规策略

`docs/AI_FIRST_P2.md` 补齐复杂需求一次成功率的三块拼图：`gmodu scaffold-spec` 从 DDL + Industry Pack Manifest 直出可编译 32 路由 / 注解骨架与测试桩（`--out` 指向 gmodu 包根即可直接 `grace check` / `grace test`）；`gmodu property-tests` 按变更文件生成 6 类 fail-closed 属性测试套件；`gmodu compliance` 以 18 条机器可读规则校验并注入危机干预、`deny_topics` 与审批授权策略。当前 `gmodu ci` 共 11 道门禁全绿，P2 基线契约哈希 `v1:6:566:155:46:103:0.8.0:0.5.7`。

## AI-First P1 — 性能、事故前移与版本锁定

`docs/AI_FIRST_P1.md` 把三类风险变成门禁：23 项统一预算（`gmodu budget`，9th gate）、10 条黄金/反例模板与 5 条事故反模式扫描（`gmodu patterns`，10th gate）、生成前契约版本哈希（`gmodu contract-hash`，实测 `v1:6:544:148:46:103:0.8.0:0.5.7` 为 P1 基线）。

## AI-First P0 — 1–2 遍生成即达标

`docs/AI_FIRST_P0.md` 锁定契约层改造：AI 拿到 `gmodu ai-bundle` 的完整公开边界（无断尾/无重复/含字段与全量路由），用 `gmodu errors` 确定错误码语义，改动后用 `gmodu verify --changed <csv>` 在 ≤5s 内得到 `file:line:rule:fix_hint:good_example` 机读诊断完成第 2 遍自修；`@tenant_required` 等声明式注解把语义不变量收敛为单一事实源，并作为 `gmodu ci` 第 8 道门禁。当前实测：648 个公开函数签名、144 个类型字段、46 条路由、103 个错误码、定向验证 1.9s / 0 diagnostics。

## New in 0.8.0

- **Raft multi-node cluster driver**: `runtime.raft_cluster` wires together `raft`/`raft_store`/`raft_transport` with deterministic staggered election timeouts, vote grants and majority election, leader heartbeats, quorum log commits, and `install_snapshot` catch-up for lagging nodes; same-term single-leader split-brain protection is statically checkable. `shop_api` completes a deterministic three-node election at startup and advances cluster replication on order submission.
- **Module public contract summary**: `gmodu context <dir> [--module name] [--format json|compact|text]` extracts `public_files`/`public_functions`/`public_types`/`routes`/`app_routes`/`dependencies`/`findings`, where `app_routes` is the application-layer route catalog declared under `examples/`; private functions and implementation bodies are never emitted (aligned with zmodu `context --module`).
- **Rule explanations and governance gates**: `gmodu explain-rule <id | --list>` outputs summary/exact_condition/bad_example/good_example/ignore_syntax/fix_hint; `cli.audit_rules` adds b32 (blocking, missing tenant predicate), b33/b34/b35 (advisory), and `// audit: ignore <rule>` exemptions; `gmodu ci --json` outputs a compact report and a bounded error log.

## New in 0.7.0

- **Raft RPC transport**: `runtime.raft_transport` provides `RequestVote`/`AppendEntries`/`Heartbeat`/`InstallSnapshot` JSON codecs, `handle_rpc_with_stats` state-machine dispatch, deterministic heartbeat cadence, and TCP sending with timeouts (graceful degradation on failure).
- **HTTP/2 gRPC server**: `api.grpc_server` builds on `std.h2.H2ServerConn` for unary method registration, 5-byte frame dispatch, `grpc-status` trailers, and `serve_one_tcp` with a 16-request-per-connection cap.
- **OTLP sampling and KMS provider**: `api.sampling` provides always_on/off and deterministic `trace_id_ratio` (per-mille ratio + bounded `max_traces`); `ai.kms` provides environment-variable and sealed-manifest providers (secret admission + kid allowlist; stats never leak plaintext). `shop_api` uses a sampling gate to control span writes and a sealed-manifest provider to manage signing keys.

## New in 0.6.0

- **Raft persistence and snapshots**: `runtime.raft_store` writes term/vote/commit/log/snapshot to SQLite (`gmodu_raft_log`/`gmodu_raft_meta`/`gmodu_raft_snapshot`), supporting `to_bytes`/`from_bytes` restart recovery and log compaction; `shop_api` also persists order events to the durable log.
- **Tenant-scoped SQL**: `data.scope_sql.render_scoped` automatically renumbers scope `$N` placeholders after `head_args`, avoiding parameter collisions that bind values into tenant predicates; `tenant_scope` validates identifiers against an allowlist.
- **FDE EntitySpec / Agent binding**: `gmodu entity-spec <schema.sql>` emits a read-only, tenant-isolated `EntitySpec` (automatically excluding sensitive columns such as `password`/`secret`/`token`/`hash`) and a fail-closed `shadow` Agent binding.
- **OTLP/gRPC exporter client**: `api.otlp_client` uses `std.h2` HTTP/2 + gRPC frames, supports TLS/h2c and `fail_open` (export failures do not affect the main request; invoked by a separate exporter process to avoid the handler's `with net.Tcp` capability line).
- **Tenant-scoped repository**: `data.repository` provides `insert`/`find_tenant`/`update_tenant`/`delete_tenant` with identifier allowlist + `sql_quote` parameterization.

## New in 0.5.0

- **Declarative extraction and validation**: `api.extract` (typed path/query/header/JSON extraction with range checks) and `api.validator` (`FieldRule` required/length/integer range, 422 `validation_failed` RFC7807).
- **Offline SQL check**: `data.check_sql` + `gmodu check-sql <dir>` statically check `?` / `$N` placeholder balance and single-quote interpolation injection risks; included in `gmodu ci`.
- **Raft replication state machine**: `runtime.raft` (deterministic state machine for term/election/quorum commit/log replication/joint membership changes; network transport deferred to a later release).
- **Versioned keyring**: `ai.keyring` (kid rotation, grace window for old-key verification, revocation, `sign_hs256`/`verify_hs256`); `POST /auth/rotate` demonstrates live signing-key rotation with immediate invalidation of old tokens.
- **Compilable scaffold**: `gmodu scaffold-full` generates model/repository/api/package layered modules from SQL that pass `grace check` directly.

## P0 Production Gates (0.4.0)

- **Single-worker enforcement**: `runtime.guardrails.enforce_single_worker(1)` rejects `workers != 1` before startup (latest Grace diagnoses `static_mut_data_race` / `captured_mut_data_race` but full lock-free multi-worker proof is still absent; `static mut` remains restricted to a controlled single worker); `WorkerPolicy.gate` validates the list of permitted static slots.
- **Durable leases and approvals**: `data.durable_state` persists fencing-token leases and AI approvals to SQLite (`gmodu_leases` / `gmodu_approvals`), valid across processes and restarts; `POST /ai/approve` writes an approval and `POST /outbox/drain` verifies the leader lease before executing retries.
- **Secret admission**: `core.secret.validate_secret` rejects empty, default development, short, and low-entropy strings; production startup requires a high-entropy `GMODU_SECRET` of at least 32 characters or exits fail-closed.
- **HTTP timeout budget**: `api.timeout.TimeoutBudget` provides header/read/idle stage budgets and body limits; response header `X-Gmodu-Timeout-Budget` exposes the budget contract.
- **CI test gate**: `gmodu ci` now invokes `$GRACE_BIN test --checked-arith` directly to scan `tests/*.grace` and aggregate failures.

## Production Hardening (latest Grace `upstream/master`)

`package.grace` and `tools/ci_check.sh` enable Grace production hardening by default:

- `ffi: .Deny`: both the root manifest and `std` dependencies deny external FFI; `grace audit src/cli/gmodu.grace --strict-ffi` reports `0 extern block(s)`;
- Least-privilege `caps` / `test_caps`: only actually used capabilities are granted (`[.Stdio, .FsRead, .FsWrite, .NetListen, .NetHttp, .NetTcp, .Clock, .Env]`); adding a capability requires a least-privilege review;
- `--checked-arith`: all `grace test`, `grace run`, `grace build` invocations enable signed integer overflow traps; intentional wrap-around operations such as hashing explicitly use `.wrapping_mul` and bitmasks (see `data.cache.hash`);
- `NO_COLOR=1`: avoids TTY/color interference when grepping CLI output in CI;
- Runtime traps include `file:line` to locate negative test cases quickly.

## Design Boundaries (Honest Notes)

- **Preflight rather than Zig comptime `inline for`**: latest Grace has no `@ast_macro` or comptime tuple expansion; the `RouteSpec` table is strictly validated and blocked by `Router.validate()` and `gmodu check/doctor` before serving traffic, equivalent to zmodu's `doctor` gate rather than a `comptime` error.
- **Zero runtime reflection**: dependency injection and routing must be declared explicitly; no global-state injection magic.
- **Explicit ownership**: graph objects containing RAII handles transfer ownership via `take` (`Application.from_graph`), avoiding shallow copies and double frees.
- **Single-process identity verification**: authentication is performed in the router layer; client-tamperable identity headers are never forwarded to handlers; auth results remain consistent even with multiple workers.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/ROUTE_TABLE.md](docs/ROUTE_TABLE.md), [docs/FAIL_CLOSED_AI.md](docs/FAIL_CLOSED_AI.md) and [AGENTS.md](AGENTS.md).

## License

MIT
