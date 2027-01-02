# Fail-Closed AI Guard & Evidence Kit

> Without evidence, an Agent gets no execution privileges.

## 1. Deny-by-Default Model

`ai.guard.Guard` is constructed in `.enforce` or `.shadow` mode:

- Tools must be on the explicit `allow_tool` allowlist, otherwise `ai_denied`;
- `risk = read` (read-only) is allowed in both modes;
- `risk = write | destructive` (mutating) requires a non-expired `grant(proposal_id, expires_at)`;
- Unknown `risk` values or invalid guard modes always yield `ai_denied` (fail closed);
- Under `.shadow`, an unapproved mutating action returns `ai_shadow_would_execute` (`shadow = true`) and **is not executed**;
- Under `.enforce`, it directly returns `ai_denied`.

## 2. Approvals and Auditing

- In-memory `Guard.approvals` is suitable for unit tests; production approvals are persisted by `data.durable_state` to SQLite `gmodu_approvals` (`grant_approval` / `approval_valid` / `revoke_approval`), valid across processes and restarts, and used as the sole approval source in `h_ai_propose`.
- Lease mutual exclusion is likewise persisted in SQLite `gmodu_leases`, using a monotonically increasing fencing token to prevent stale holders from acting; `POST /ai/approve` and `POST /outbox/drain` demonstrate durable approvals and lease fencing respectively.
- Approvals are recorded as `proposal_id -> expires_at(unix_sec)`, expire automatically, and can be `revoke`d.
- `ai.audit.AuditLog` is a bounded append-only log: when full it rejects writes and increments `dropped`, never silently evicting evidence.
- `audit.redact` masks `Bearer <tok>`, `sk-<key>`, and `password=<val>`; JSONL output is redacted by default.

## 3. Offline EvalSuite and Policy Diff

Each TraceLog line is a JSON object:

```json
{"name":"p-1","tool":"orders.cancel","risk":"destructive","target":"orders/1","args":"{}","approved":false,"expect":"shadow"}
```

- `evalsuite.replay_trace(jsonl, mode, allow_tools, now_sec)` replays under the given mode and returns an `EvalReport` (`passed`/`failed`/failure details).
- `evalsuite.policy_diff(jsonl, from_mode, to_mode, allow_tools, now_sec)` compares two policies, reporting `changed` and `escalated` (`.shadow` allowed/shadowed -> `.enforce` denied).
- All evaluation is pure and fully deterministic given `now_sec`, suitable for use as a CI release gate.

## 4. Observability Integration

`api.tracing.TraceLog` is a bounded span log that can record Guard decisions and approval chains via `begin` / `finish` and export OTLP JSON; `api.metrics.Registry` can accumulate `ai_denied` / `ai_shadow_would_execute` counters and expose Prometheus `/metrics`. Both are bounded structures that reject writes and increment counters when full.

## 5. Signed Policy Bundles

`ai.policy_bundle` applies an Ed25519 signature to canonical JSON of `{mode, allow_tools, max_risk, expires_at}` (`to_bundle_json` / `from_bundle_json` round-trip); `verify_policy` checks both canonical recomputation and the signature, so any field tampering (even if canonical is updated in sync) returns `false`. CLI gates:

```sh
gmodu policy demo                 # Generate and self-verify a sample bundle
gmodu policy check bundle.json    # Exit code 1 on verification failure
```

`examples/shop_api.grace` verifies the policy bundle at startup and drives `ai.Guard` from its `mode`, ensuring the policy source is auditable and cannot be replaced in transit.

## 6. Key Rotation

`ai.keyring.KeyRing` manages multi-version HS256 keys by `kid`: `rotate(kid, secret, now)` moves the old key into a grace verification window and activates the new key, while `revoke(kid)` revokes immediately; `shop_api`'s `POST /auth/rotate` also refreshes `api.router.set_signing_secret`, so old JWTs immediately return 401 and re-login yields a newly signed token, with the entire flow written to the audit log.

## 7. EntitySpec and Agent Bindings

`gmodu entity-spec <schema.sql>` generates a read-only, tenant-isolated `EntitySpec` from SQL (`readable_columns` automatically excludes sensitive columns such as `password`/`secret`/`token`/`hash`) and a fail-closed Agent binding (`mode: shadow`, `max_risk: read`, `tenant_scope`, `allow_tools: read:<table>`). Combined with `data.scope_sql.render_scoped`'s `$N` renumbering, business parameters and tenant predicates cannot collide, preventing parameters from being accidentally bound into tenant filters.

## 8. Sampling and Key Sources

`api.sampling.SamplingPolicy` provides `always_on` / `always_off` / `trace_id_ratio` (FNV-1a per-mille ratio) with a bounded `max_traces`; `shop_api` applies a sampling gate before writing `TraceLog`. `ai.kms.KmsProvider` loads keys from environment variables or a sealed manifest and admits them via `core.secret`; `stats_json` emits only `kind`/`source`/`active_kid`/`loaded`/`rejected` and never leaks plaintext keys (external cloud KMS/HSM network backends remain in P3-d).

## 9. Contract Summaries and Static Governance Gates

`gmodu context <dir> --module <name> [--format json|compact]` extracts a module's public files, function signatures, types, in-module `routes`, application-layer `app_routes` (from `examples/*.grace`), dependencies, and suspected finding counts, without emitting private functions or implementation bodies; it can serve directly as module-boundary context for an Agent. `gmodu explain-rule <id | --list>` gives each gate rule's trigger condition, good/bad examples, exemption syntax, and fix hint.

`cli.audit_rules` extends fail-closed principles to static auditing: b32 blocks id-based SQL missing a tenant predicate (exempting framework `gmodu_*` metadata tables, with `// audit: ignore b32` and `// tenant: global` support), b33 warns about hardcoded default tenant fallbacks, b34 warns about JWT routes lacking explicit permission, and b35 warns about responses exposing sensitive entity fields; the latter three are advisory and do not break existing builds. `gmodu ci --json` aggregates the pass status of all 10 gates (`doctor`, `harden`, `selftest`, `tests`, `check-sql`, `audit-rules`, `race`, `contract-annotations`, `resource-budget`, `golden-patterns`) and caps failure logs at 40 lines.

## 10. AI-First Contract Layer (1–2 Attempts)

To let an AI produce safe, reliable, semantically exact Grace on the first or second pass, gmodu now exposes a machine-readable contract loop:

- `gmodu ai-bundle <dir> [--format json|text] [--out AI_CONTEXT.md]` emits complete multi-line public signatures (deduped, with capabilities), `pub struct` fields, the full `RouteSpec` + `ScopeRoute` catalog, the layer matrix, a forbidden-pattern list and a deterministic digest. Implementation bodies and private symbols are never emitted.
- `gmodu errors [--format json]` exposes the unified 118-code registry (`core.error_codes`): HTTP status, redaction flag, owning layer and an AI fix hint; unknown codes fail closed to `500` + `redact=true`.
- `gmodu verify <dir> --changed <csv> [--format json]` performs targeted static gates plus `grace check` and related `grace test --checked-arith` (≤5s), returning `Diagnostic{file,line,rule,severity,message,fix_hint,good_example}` with redacted compiler stderr so the agent can self-repair on attempt 2.
- Declarative annotations (`@tenant_required`, `@allowlist_ident`, `@bounded`, `@redact`, `@idempotent`, `@fail_closed`) make semantic invariants a single declared source checked by `cli.contract_check` as the 8th CI gate; unannotated functions produce zero blockers for incremental adoption.

## 11. Resource Budgets, Incident Patterns and Contract Version Lock

- `gmodu budget [--catalog] [--format json|text]` exposes 23 unified resource limits (`core.budget`) and scans `src/` for unbounded loops, unbounded growth, missing TCP timeout bounds and limit-exceeded constants (`cli.budget_check`, 9th CI gate). Blockers fail CI; advisories guide review without breaking existing builds.
- `gmodu patterns [--catalog] [--format json|text]` provides 10 golden/anti-example templates (`P-01`..`P-10`) grounded in real incidents (`07afa74` missing `take` into `static mut`, `fn(T)` bound to a `take` callback causing `grace_free` double-free) and scans for five high-confidence blocker patterns (`pat_field_move_without_take`, `pat_unescaped_placeholder`, `pat_zero_based_bind`, `pat_default_tenant`, `pat_thread_static_mut`), with `// gmodu:pattern-ignore` exemptions.
- `gmodu contract-hash <dir> [--expect <digest>]` emits a deterministic digest over module counts, public symbol counts, app routes, registered error codes, `package.grace` version and Grace compiler version. Passing `--expect` fails closed with `contract_digest_mismatch` so an agent never generates against a stale contract or toolchain.

## 12. Skeleton Generation, Property Tests and Domain Compliance Policy

- `gmodu scaffold-spec <schema.sql> [--manifest pack.json] [--name app] [--out <gmodu package root>]` parses DDL tables (recording `tenant_id` coverage) and the Industry Pack Manifest (`code`, `module_flags`, `deny_topics`), returning a bounded JSON plan and optionally writing `<out>/src/cli/<app>_scope.grace`, `<out>/src/cli/<app>_module.grace` and `<out>/tests/<app>_spec_tests.grace`. Generated modules carry `@tenant_required`, `@bounded`, `@redact` and `@fail_closed` annotations, 32 exact `ScopeRoute` entries and a runnable fail-closed test stub; `--out` must target the gmodu package root so generated `core.*` / `api.*` / `cli.*` imports resolve.
- `gmodu property-tests <dir> [--changed <csv>] [--catalog] [--out <dir>]` exposes six fail-closed invariant classes (`PROP-01` tenant, `PROP-02` quota, `PROP-03` idempotency, `PROP-04` payload, `PROP-05` authorization, `PROP-06` control chars) and emits a deduplicated, runnable `grace test --checked-arith` suite asserting real pure-function fail-closed behavior instead of guessing private signatures.
- `gmodu compliance <pack.json> [--catalog] [--role r --action a --topic t]` validates the domain policy pack and injects machine-readable context (`default_action="deny"`, `redact=true`, 18 rules). `core.compliance_policy.evaluate` fails closed on crisis carry-forward/prompt (`crisis_block`), deny topics (`llm_guard_deny`), unauthorized approval/export (`scope_forbidden`), and wires as the 11th `gmodu ci` gate via `compliance_gate`.

## 13. Unified Data Layer and Compile-Time Tenant Guard

- `data.dialect` + `data.query_ir` + `data.model` form a dialect-neutral SQL plan layer over the existing native `std.postgres` / `std.sqlite` executors. `tenant` is always bind #1 and is never interpolated; `limit` is bounded to `1..=200`; invalid dialect, identifier, tenant or where fragment fails closed with an empty plan.
- `data.model` enforces the tenant guard **by API shape**: no tenant-free query generator is exported, and every generated WHERE clause binds `<tenant_col> = <bind1>`. Model structs for `comptime for Type.fields(T)` reflection are declared in `src/data/model_types.grace` (same `data` layer) because Grace resolves generic reflection in the defining module; `gmodu doctor` emits `fatal|src_imports_tests` if any `src/` file imports `tests.*`.
