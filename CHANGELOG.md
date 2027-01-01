# Changelog

## 0.8.0 (2027-01-01)

- **swarm P3-d, three parallel tracks**:
  - `runtime.raft_cluster`: deterministic staggered election timeouts, vote grants and majority election, leader heartbeats, quorum log commits, `install_snapshot` catch-up for lagging nodes, and same-term single-leader split-brain protection.
  - `cli.context` + `cli.rules`: single-module public contract summary (`public_files`/`public_functions`/`public_types`/`routes`/`dependencies`, no implementation bodies) and explanations for 12 rules (summary/exact_condition/bad_example/good_example/ignore_syntax/fix_hint).
  - `cli.audit_rules` + `cli.ci_report`: b32 blocking (id-based SQL missing a tenant predicate, exempting `gmodu_*` metadata tables), b33/b34/b35 advisory with line-level `// audit: ignore` exemptions; `ci --json` compact report and 40-line bounded log.
- **Mainline integration**: CLI adds `context` / `explain-rule` / `ci --json`; `gmodu ci` includes `audit-rules`; `shop_api` completes a deterministic three-node election at startup and advances cluster replication on order submission; fixed b32 false positives on framework-internal tables and scaffold template exemptions; version bumped to 0.8.0.
- **Validation**: 185/185 test cases across 32 test files pass under `--checked-arith`; `doctor`/`harden`/`check-sql`/`audit-rules` report 0 blocking findings; `gmodu ci --json` ok=true; `shop_api --self-test` passes.

## 0.7.0 (2027-01-01)

- **swarm P3-c, three parallel tracks**:
  - `runtime.raft_transport`: Raft RPC (Vote/Append/Heartbeat/Snapshot) JSON codecs, `handle_rpc_with_stats` state dispatch, deterministic heartbeat scheduling, and TCP sending with timeouts.
  - `api.grpc_server`: unary gRPC server built on `std.h2.H2ServerConn` (method registry, frame dispatch, `grpc-status` trailer, 16-request-per-connection cap).
  - `api.sampling` + `ai.kms`: deterministic trace_id_ratio/cap sampling; env/sealed-manifest kid key providers (strength admission, allowlist, redacted stats).
- **Mainline integration**: `shop_api` gates span writes with sampling, manages signing keys with a sealed-manifest provider, and exposes sampling/KMS/Raft transport/gRPC server status at `/runtime`; version bumped to 0.7.0.
- **Validation**: 161/161 test cases across 29 test files pass under `--checked-arith`; `doctor` 51 / `harden` 82 / `check-sql` 53 files with 0 issues; `gmodu ci: PASS`.

## 0.6.0 (2027-01-01)

- **swarm P3-b, three parallel tracks**:
  - `runtime.raft_store`: SQLite-persisted Raft log/metadata/snapshots with `to_bytes`/`from_bytes` restart recovery and log compaction.
  - `data.scope_sql` + `cli.entity_spec`: collision-free `$N` renumbering, allowlist-validated tenant scoping; read-only EntitySpec automatically excludes sensitive columns and emits a fail-closed `shadow` Agent binding; CLI adds `gmodu entity-spec`.
  - `api.otlp_client` + `data.repository`: HTTP/2 + gRPC OTLP export over `std.h2` (TLS/h2c, `fail_open`); tenant-scoped CRUD repository with identifier allowlist + `sql_quote`.
- **Mainline integration**: `shop_api` persists order events to the durable Raft log, queries through the tenant-scoped repository, and exposes EntitySpec and Raft-store stats; fixed `check_sql.check_source` skipping comment lines (eliminating false positives on doc comments).
- **Validation**: 139/139 test cases across 25 test files pass under `--checked-arith`; `doctor` 47 / `harden` 74 / `check-sql` 49 files with 0 issues; `gmodu ci: PASS`.

## 0.5.0 (2027-01-01)

- **swarm P3-a, three parallel tracks**:
  - `api.extract` + `api.validator`: typed path/query/header/JSON extraction and declarative `FieldRule` validation, returning 422 `validation_failed` RFC7807.
  - `data.check_sql` + `gmodu check-sql`: offline check of SQL placeholder balance and single-quote interpolation injection risks, integrated into `gmodu ci`.
  - `runtime.raft`: deterministic Raft-lite state machine (term/election/log replication/quorum commit/joint membership change safety bounds).
  - `ai.keyring` + `cli.scaffold_full`: kid-versioned key rotation/revocation/HS256 verification; generates model/repository/api/package layered modules from SQL that pass `grace check`.
- **Mainline integration**: `api.router.set_signing_secret` enables live signing-key rotation; `shop_api` adopts DTO validation, a Raft order log, key rotation and `POST /auth/rotate`; CLI adds `check-sql` and `scaffold-full` subcommands; docs updated accordingly.
- **Validation**: 110/110 test cases across 20 test files pass under `--checked-arith`; `doctor` 42 / `harden` 64 / `check-sql` 44 files with 0 issues; `gmodu ci: PASS`; generated code passes `grace check` 3/3 inside the gmodu package; old tokens return 401 immediately after rotation.

## 0.4.0 (2027-01-01)

- **P0 production gates (swarm, three parallel tracks)**:
  - `runtime.guardrails`: single-worker enforcement `enforce_single_worker(1)`, controlled static slot list, and startup report; `shop_api` explicitly sets `srv.workers(1)`.
  - `data.durable_state`: SQLite-persisted lease table `gmodu_leases` (fencing token / expiry takeover / fence / release) and approval table `gmodu_approvals` (grant / valid / revoke), with `to_bytes`/`from_bytes` restart-persistence regression tests.
  - `api.timeout` + `core.secret`: header/read/idle staged timeout budgets and body limits, `X-Gmodu-Timeout-Budget` response header; default development, short, and low-entropy secrets are rejected fail-closed at startup.
- **Mainline integration**: `shop_api` drives Guard from SQLite approvals, adds `POST /ai/approve` and `POST /outbox/drain` (lease fencing); `gmodu ci` invokes `$GRACE_BIN test --checked-arith` to scan all test files; `tools/ci_check.sh` exports `GRACE_BIN`.
- **Validation**: 77/77 test cases across 15 test files pass under `--checked-arith`; `doctor` 36 / `harden` 53 files with 0 findings; audit reports 0 extern; startup with weak or default secrets exits 1.

## 0.3.1 (2027-01-01)

- Tightened `package.grace` based on the Grace v0.5.3 production hardening patch: `ffi: .Deny`, least-privilege `caps`/`test_caps` (including `net.Tcp` for the Redis client), and `caps: []`/`ffi: .Deny` on the `std` dependency.
- `tools/ci_check.sh` enables `--checked-arith`, `grace audit src/cli/gmodu.grace --strict-ffi`, and `NO_COLOR=1` across the pipeline.
- Fixed signed multiplication overflow in `data.cache.hash` under `--checked-arith`: switched to `.wrapping_mul` + clearing the sign bit, avoiding the `INT64_MIN` negation trap.
- **Validation**: 59/59 test cases pass under `--checked-arith`; `shop_api --self-test` and `build/gmodu` pass; audit reports 0 extern.

## 0.3.0 (2027-01-01)

- **swarm P2 — data & protocols**: `data.redis` (RESP2 codec, GET/SET/DEL/INCR/PING, bounded Pipeline, 4 KiB read buffer), `api.grpc` (gRPC frames, Varint, Protobuf fields, `grpc-status` trailer), `api.otlp_export` (ExportTraceServiceRequest wire + `/v1/traces`), `api.schema` (bounded OpenAPI JSON Schema builder).
- **swarm P2 — cluster & security**: `runtime.cluster.ClusterView` (deterministic read-side routing, health, Quorum), `runtime.dlock.LockManager` (monotonically increasing fencing-token lease locks, expiry takeover, safe release), `ai.policy_bundle` (Ed25519 canonical policy signing and tamper rejection).
- **cli**: adds `gmodu policy demo|check <bundle.json>`; `gmodu check` prints a P1/P2 capability summary; version bumped to 0.3.0.
- **examples**: `shop_api` drives Guard from a verified signed policy bundle, integrates ClusterView/dlock, OpenAPI Schema-builder request bodies, and a `/v1/traces` OTLP/gRPC wire endpoint; `/runtime` reports policy verification and cluster Quorum.
- **tests**: 4 new test files, 59/59 cases passing across 12 files; `doctor` 32 files and `harden` 46 files with 0 findings.

## 0.2.0 (2027-01-01)

- **swarm P1 — data resilience**: `data.singleflight` (same-key in-flight deduplication + bounded result cache), `data.retry` (capped exponential backoff + `drain_with_policy` + `gmodu_dead_letter` dead-letter table).
- **swarm P1 — runtime**: `runtime.supervisor` (`one_for_one` / `one_for_all` / `rest_for_one` + restart budget), `runtime.hotbus` (bounded fanout), `runtime.pool` (WorkerPool with exclusive state + bounded queue).
- **swarm P2 — observability & scaffolding**: `api.metrics.Registry` (Prometheus text exposition), `api.tracing.TraceLog` (bounded spans + OTLP JSON export), `gmodu scaffold <schema.sql> --name ... [--out dir]`.
- **api**: `RouteMeta.with_request_body` and OpenAPI `requestBody` schema export.
- **examples / CLI**: `shop_api` integrates `/metrics`, `/traces`, `/runtime` and Singleflight/Outbox retry/HotBus/Pool; `gmodu check` and help text updated to 0.2.0.
- **tests**: 3 new test files, 36/36 cases passing; `gmodu doctor` 25 files and `harden` 35 files with 0 findings.

## 0.1.0 (2027-01-01)

- **core**: `ModuleGraph` (missing/self/duplicate dependencies, cycle paths, allowed dependencies, internal boundaries, topological order), `Application.from_graph` preflight gate, RFC 7807 `Problem`, bounded `EventBus` with log replay.
- **api**: `RouteSpec`/`RouteMeta` declaration table and preflight, path template matching and conflict detection, OpenAPI 3.0.3 export, HS256 JWT (constant-time verification, expiry and audience), multi-portal RBAC catalog, tenant claim isolation, token-bucket rate limiting and pre-handler gates.
- **data**: versioned SQLite migrations with transactional rollback, `sql_quote`, transactional Outbox with backpressure delivery, sharded bounded cache with deterministic TTL jitter.
- **runtime**: bounded FIFO mailbox (reject when full), handler stepping and restart budget.
- **ai**: deny-by-default Guard (`.enforce`/`.shadow`, approval expiry, fail-closed on unknown risk), bounded redacted audit log, JSONL EvalSuite replay and policy diff.
- **cli**: `doctor` (layered import scan), `harden` (dynamic SQL / hardcoded secrets / raw FFI gates), `ci`, `check`, `selftest`.
- **examples**: `shop_api.grace` reference app covering auth, RBAC, tenant isolation, Outbox and AI Guard end to end.
- **tests**: 20 regression cases across 5 test files; `tools/ci_check.sh` and GitHub Actions CI.
