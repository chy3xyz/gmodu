# Architecture

## 1. Design Goals

gmodu ports zmodu's core contract of "modular monolith + fail-closed AI backend" to Grace:

1. **Fail before serving traffic**: the module graph, route table, auth metadata, and source-level boundaries are all validated before listening.
2. **Explicit backpressure**: mailboxes, event logs, audit logs, and cache shards all have fixed capacity; writes fail and increment a counter when full instead of silently growing.
3. **Zero hidden privileges**: Grace `with` capability lines + `package.grace caps` + `core.module` internal boundaries + `ai.Guard` deny-by-default.
4. **Deterministic evidence**: `task.deterministic` and `EvalSuite` / `TraceLog` allow offline replay before a policy upgrade.

## 2. Layering and Dependency Direction

```
core  <-  { api, data, runtime }  <-  ai  <-  cli / examples
```

- `core` depends on no upper layer; `api`/`data`/`runtime` depend only on `core`; `ai` may depend on `core`/`data`/`runtime`.
- `ModuleGraph` additionally supports `allowed` (tightening the permitted dependency set) and `internal` (forbidding non-internal modules from depending on it), checks `duplicate_name`, `self_dependency`, `missing_dependency`, `dependency_not_allowed`, `internal_dependency`, `cycle` (including the cycle path), `orphan` (warn), and `too_many_dependencies` (warn), and computes the topological initialization order.
- `gmodu doctor <dir>` performs a source-level import scan to prevent "declared layering but direct cross-layer imports in code".

## 3. Implementation Differences from zmodu (Factual Boundaries)

| Mechanism | zmodu (Zig 0.17.1) | gmodu (latest Grace upstream/master) |
|---|---|---|
| Route table expansion | `pub const routes` + comptime `inline for` | Explicit `Vec[RouteSpec]` table + `Router.validate()` / `gmodu check` strict preflight before serving |
| Code generation | `zmodu scaffold` generates modules and Agent specs | `gmodu scaffold <schema.sql> --name ... [--out dir]` pure string-template generator (does not emit arbitrary AST; upstream Grace has no `@ast_macro`) |
| Identity propagation | `ctx.user_data` / `ctx.getAttr("tenant_id")` | router layer verifies the signature and runs auth/RBAC/tenant gates directly; never injects client-forgeable identity headers into handlers |
| Worker | Actor + `error.Full` + supervision tree + HotBus | `WorkerMailbox` + `Supervisor` (three strategies) + `HotBus` + `WorkerPool`, returning `false` when full |
| Data layer | SQLx drivers (SQLite/Postgres/MySQL) + ORM + Outbox + RESP Redis | Pure Grace `std.sqlite`/`std.postgres` + `data.pg_store`/`pg_repository`/`pg_migrate`/`pg_events` (pool, 1-based `$N` tenant CRUD, versioned migrations, LISTEN/NOTIFY) + `data.sqlx` (allowlisted tenant query/pagination builder) + Outbox retry/dead-letter + Singleflight + `data.redis` RESP2; no unified driver trait, ORM or MySQL |
| WebSocket transport | WebSocket protobuf, gzip/GOB, `?v=` handshake, push fanout | `api.ws` (RFC 6455 upgrade, `?v=` + JWT auth, bounded reads) + `api.ws_hub` (pure-value session registry, fanout, kick, single-thread `serve_bounded`); no protobuf/GOB codec or cross-replica fanout |
| Cluster & locks | Raft + ClusterView + distributed table locks | `runtime.raft` + `raft_store` + `raft_transport` + `raft_cluster` (deterministic election/log replication/snapshot catch-up + SQLite persistence) + `cluster.ClusterView` + `dlock` (fencing-token lease lock); real network heartbeats and automatic driving are wired by the caller |
| Observability & export | Prometheus + OTLP | `api.metrics` text exposition + `api.tracing` OTLP JSON + `api.grpc`/`api.otlp_export` wire encoding + `api.grpc_server` (HTTP/2 unary server transport) + `api.otlp_client` (HTTP/2 + gRPC export, fail_open) |
| AI policy bundles | Policy signing and auditing | `ai.policy_bundle` Ed25519 signing / canonical JSON tamper resistance + `gmodu policy check` |
| FFI sandbox | Optional sandbox | Grace two-tier FFI + `std.wasm_sandbox` SFI + Landlock/Seatbelt (provided by std) |

## 4. Grace Ownership and RAII Constraints

Grace `Vec`/`StrVec`/`Dict`/`Sqlite` etc. are RAII handles. Embedding a struct containing these fields as a field of another struct and calling `mut self` methods on it risks shallow copies and double frees. Therefore:

- `Application.from_graph(name, take graph)` consumes `ModuleGraph` and retains only pure-value preflight results (`report` / `start_order` / `started`).
- `Router.install(take self, ...)` consumes the router and moves the table into a process-level static slot for use by non-capturing `fn(Request) -> Response` entry points.
- Events and callbacks pass borrowed arguments where possible, or explicitly `copy_str` before storing in containers.

## 5. Roadmap

- **P0 (delivered, including 0.4.0 production gates)**: module graph, route gates, JWT/RBAC/multi-tenancy, SQLite + Outbox, bounded mailbox, Fail-Closed AI Guard + EvalSuite + CLI gates + reference app; single-worker enforcement and static slot list (`runtime.guardrails`), SQLite-persisted leases/approvals (`data.durable_state`), secret admission (`core.secret`), staged HTTP timeout budgets (`api.timeout`), `gmodu ci` integration with `grace test`.
- **P1 (delivered)**: Singleflight, Outbox exponential-backoff retries and dead-letter, supervision tree (`one_for_one`/`one_for_all`/`rest_for_one`), HotBus, WorkerPool, OpenAPI request-body JSON Schema.
- **P2 (delivered)**: `scaffold` SQL skeleton generator, Prometheus text metrics, OTLP JSON + gRPC/Protobuf wire encoding, `data.redis` RESP2 client, `ClusterView` + lease-based distributed locks, Ed25519 policy bundle signing and CLI verification, OpenAPI JSON Schema builder.
- **P3-a (delivered, 0.5.0)**: `runtime.raft` deterministic replication/membership-change state machine, `ai.keyring` kid-versioned key rotation and revocation, `api.extract` + `api.validator` declarative extraction and DTO validation, `data.check_sql` + `gmodu check-sql` offline SQL gate, `gmodu scaffold-full` compilable layered code generation.
- **P3-b (delivered, 0.6.0)**: `runtime.raft_store` SQLite log/metadata persistence and snapshot compaction, `data.scope_sql` collision-free `$N` renumbering, `cli.entity_spec` read-only tenant EntitySpec and fail-closed Agent binding, `api.otlp_client` HTTP/2 + gRPC exporter (including fail_open), `data.repository` tenant-scoped parameterized CRUD.
- **P3-c (delivered, 0.7.0)**: `runtime.raft_transport` RPC codec/heartbeats/TCP sending with timeouts, `api.grpc_server` unary gRPC server transport built on `std.h2`, `api.sampling` deterministic OTLP sampling, `ai.kms` local sealed-manifest/env key provider abstraction (not an external HSM network protocol).
- **P3-d (delivered, 0.8.0)**: `runtime.raft_cluster` deterministic multi-node election/voting/heartbeats/quorum commits/snapshot catch-up and split-brain protection; `cli.context` single-module public contract summary, `cli.rules.explain` rule explanations, `cli.audit_rules` b32/b33/b34/b35 governance gates, and `cli.ci_report` JSON/bounded logging.
- **P3-d (remaining, after 1.0)**: external cloud KMS/HSM network backends, true multi-worker state-exclusive/lock-free model (requires Grace static race-freedom support), MySQL driver and ORM, automatic Raft real-network heartbeat driving and kernel-level physical timeouts for slow connections.

## 6. Industry Pack MVP (`healing`, 0.9.0)

Scope and graded plan: `docs/MVP_HEALING.md` (single pack, single node, 20 tables, 32 routes, `workers(1)`).

- **P0 (delivered)**: `data.sqlx` tenant query/pagination builder, `api.app_scope` multi-portal route scopes & module-flag gates, `core.industry_pack` manifest parse/precheck/install plan, `ai.llm_client` fail-closed OpenAI-compatible HTTP/SSE client with deny-topic Guard.
- **P1 (delivered, minimal closure)**: `examples/healing_mvp.grace` wires the four P0 modules into a 32-route, 20-table single-pack self-test with optional live PostgreSQL tenant-isolation check; `examples/healing_mvp/schema.sql` and `pack_healing.json` provide the schema and manifest.
- **P2 (framework layer delivered)**: `runtime.cron` (bounded SOP scheduling), `data.rag` (tenant-scoped chunking and retrieval), `api.ws_protocol` (versioned JSON envelope and cluster fanout payload), `ai.external_adapter` (AWS SigV4, constant-time webhook HMAC, Stripe/WeChat request plans, SFTP fail-closed); all four wired into `examples/healing_mvp.grace --self-test` with 34 new unit cases.
- **P2.5 (delivered)**: `core.life_primitives` (six-primitive fail-closed state machines and invariants), `api.ws_binary` (protobuf-like varint + GOB-lite tag subset with CRC32, explicitly not a full protobuf/GOB runtime), `ai.adapter_executor` (real HTTP/1.1 execution of `AdapterPlan` over loopback/trusted proxy only, no TLS client, 3xx and oversize responses rejected), `runtime.fanout_driver` (tenant/room-exact delivery state machine with bounded idempotency); 39 new unit cases, all wired into `examples/healing_mvp.grace --self-test` including live PostgreSQL six-primitive tenant-isolation + rollback check. 0 new `static mut` (26 slots). Full protobuf/GOB runtimes, TLS outbound, real multi-replica network fanout driving and complete business CRUD services remain.
- **P2.6 (delivered on latest Grace `upstream/master`)**: `core.life_service` (six-primitive end-to-end orchestration, idempotency and crisis blocking), `api.ws_frame_rpc` (versioned binary frame operation dispatch and ACK encoding), `data.pg_life_store` (allowlisted six-table tenant SQL plans with bound `$N`), `runtime.race_governance` (source-level audit modelling latest Grace `static_mut_data_race` / `captured_mut_data_race`, wired as the 7th `gmodu ci` gate); 38 new unit cases. CI now tracks latest upstream Grace `master` with fail-closed hardening + race-freedom probes.
- **P2.7 (delivered, live 32-route business dispatch)**: `api.scope_dispatcher` (exact + single-segment `:slug`/`:id` matching, permission/flag authorization), `cli.healing_app` (all 32 routes bound to six-primitive service, assessment/crisis, industry pack, public landing, check-in/mood/milestone + RAG/cron, LLM guard and fanout state; `event_key` idempotency and redacted reports), `cli.healing_http` (JWT/tenant/permission bridge with `X-Gmodu-Code`), `data.pg_life_executor` (1-based bound execution of `pg_life_store` SELECT/COUNT/UPDATE plans). 38 new unit cases; `examples/healing_mvp.grace` replaces every `h_ok` stub with `h_dispatch`, initializes one controlled single-worker `static mut` slot `g_healing_app` (26 → 27 registered slots), and verifies real HTTP 200/201/401/403/404 flows plus PG tenant-exact execution via `CREATE TEMP TABLE ... ON COMMIT DROP`. Full protobuf/GOB runtimes, outbound TLS, real multi-replica network fanout and P3 (multi-worker lock-free runtime, MySQL/multi-driver, multi-frontend vocab overrides) remain.
- **AI-First P0 (delivered, 1-2 attempt target)**: `cli.context` multi-line signature joining/dedup + `ScopeRoute` catalog, `cli.ai_bundle` (complete contracts JSON + AI context Markdown + deterministic digest), `core.error_codes` (103 unique codes with HTTP status / redaction / AI fix hint), `cli.diagnostics` + `cli.verify_cmd` (uniform `file:line:rule:fix_hint:good_example` diagnostics, redacted compiler stderr parsing, targeted check/test by changed files in ≤5s), `core.contract_annotations` + `cli.contract_check` (six declarative invariant annotations wired as the 8th `gmodu ci` gate). 0 new `static mut`, 27 registered slots unchanged. `docs/AI_FIRST_P0.md` records shared contracts and acceptance metrics.
- **AI-First P1 (delivered)**: `core.budget` / `cli.budget_check` (23 unified resource limits + static unbounded loop/growth, missing TCP timeout and limit-exceeded checks, 9th CI gate), `cli.patterns` (10 golden/anti-example templates and 5 blocker scanners derived from the `07afa74` missing-`take` SIGSEGV and `fn_ptr_take_param` double-free incidents, 10th CI gate), `cli.contract_hash` (deterministic version lock over module counts, routes, error codes, package and Grace versions). Also resolved the `MVP_HEALING.md` 18→20 table count drift. `docs/AI_FIRST_P1.md` records contracts and acceptance metrics.
- **AI-First P2 (delivered)**: `cli.scaffold_spec` (DDL + Industry Pack Manifest -> compilable 32-route `ScopeTable`, annotated module skeleton and runnable fail-closed test stub; `--out` targets the gmodu package root), `cli.property_tests` (PROP-01..06 fail-closed property catalog + changed-file runnable `grace test` suite), `core.compliance_policy` + `cli.policy_pack` (18 domain compliance rules for crisis intervention, `deny_topics`, approval/export authorization; machine-readable AI policy context injection; 11th `gmodu ci` gate). 0 new `static mut`, 27 registered slots unchanged. `docs/AI_FIRST_P2.md` records shared contracts and acceptance metrics.
- **P3 (remaining, after 1.0)**: multi-worker lock-free runtime, MySQL/multi-driver abstraction, multi-frontend runtime vocab overrides; outbound TLS, full protobuf/GOB runtime, real cross-replica fanout.
