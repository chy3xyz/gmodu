# gmodu — AI Agent Guide

> The authoritative entry point for AI coding assistants. Read the "Document Map" and "Engineering DO / DON'T" before writing code.

## Document Map

| Task | Read First |
|---|---|
| Architecture, layering, and zmodu comparison | `docs/ARCHITECTURE.md` |
| New routes, auth, and RBAC | `docs/ROUTE_TABLE.md` |
| AI Guard, approvals, auditing, and replay | `docs/FAIL_CLOSED_AI.md` |
| Coding conventions and gates | This file + `tools/ci_check.sh` |
| Complete example | `examples/shop_api.grace` |

## Layer Dependency Matrix (enforced by `gmodu doctor`)

| Layer | Allowed Imports |
|---|---|
| `core` | `core` (must not import any upper layer) |
| `api` | `core`, `api` |
| `data` | `core`, `data` |
| `runtime` | `core`, `runtime` |
| `ai` | `core`, `data`, `runtime`, `ai` |
| `cli` / `examples` | All |

## Engineering DO / DON'T

| DO | DON'T |
|----|-------|
| Preflight every `RouteSpec` with `Router.validate()` before `install` | Bypass the router and register auth-protected routes directly via `HttpServer.get` |
| Route sensitive writes through `ai.Guard` + expiring approvals + `AuditLog` | Allow requests inside a handler with an ad-hoc `if role == "admin"` outside the RBAC catalog |
| Use `data.migrate.sql_quote` or parameterized binding for SQL values | Concatenate external input into SQL strings (`gmodu harden` blocks this) |
| Return failure and increment a counter when mailboxes/logs/audits/HotBus/metrics are full | Silently drop events or allow unbounded queue growth |
| Deduplicate same-key concurrent tasks with `Singleflight.begin/finish`; drain Outbox retries with `data.retry.drain_with_policy` | Duplicate in-flight computations or retry without bound and amplify hotspots |
| Record metrics and spans via `api.metrics.Registry` and `api.tracing.TraceLog` | Hand-roll unbounded global log arrays inside handlers |
| Distribute policy configuration as `ai.policy_bundle` Ed25519 signed bundles and `verify_policy` before driving Guard | Trust unsigned mode/allow_tools text directly |
| Validate lease locks with fencing tokens (`dlock.fence`) and acquire a new token after expiry | Judge lock ownership by holder name alone |
| Run Redis commands through bounded `pipeline` and validate response frames with `decode_frame` | Buffer without limits or ignore error frames |
| When adding host capabilities, tighten `package.grace caps` accordingly and run `audit --strict-ffi` (currently `ffi: .Deny`) | Loosen `caps` for convenience or introduce unaudited `extern` |
| Use `.wrapping_*` or bitmasks for intentional wrap-around arithmetic (hashing/checksums) so `--checked-arith` never traps | Rely on default truncating multiplication or negate `INT64_MIN` directly |
| Call `runtime.guardrails.enforce_single_worker(1)` at startup; register any new `static mut` slot in `default_gmodu_slots` | Enable multiple workers or quietly add unregistered global state |
| Keep cross-instance state (leases, approvals) in `data.durable_state` + SQLite; handlers must not mutate in-memory Dicts | Use an in-memory Map as a fake "distributed lock" or durable approval |
| Admit production secrets through `core.secret.validate_secret`, rotate via `ai.keyring` + `api.router.set_signing_secret`; never keep default weak passwords | Hardcode default secrets in source or update only a local copy so verification keys fall out of sync |
| Validate request parameters declaratively with `api.extract` and `api.validator`, returning 422 RFC7807 on failure | Hand-write scattered null checks in handlers or trust unvalidated JSON |
| Keep SQL placeholders and injection checks in CI via `gmodu check-sql`, with negative samples under `tests/` | Build WHERE clauses by string concatenation or skip placeholder verification |
| Compose multi-segment SQL with `data.scope_sql.render_scoped` to renumber `$N` automatically and avoid parameter collisions | Hand-concatenate `scope` so `$1` overwrites a business parameter or binds into the tenant predicate |
| Perform multi-tenant reads/writes via `data.repository.find_tenant/update_tenant/delete_tenant` | Query/update by `id` alone without a tenant predicate |
| Generate Agent data bindings with `gmodu entity-spec`; sensitive columns must not enter readable views | Expose `password_hash`/`token`-like columns to models or Agent tools |
| Source keys from `ai.kms` providers (env/sealed); diagnostics must contain metadata only | Print plaintext keys in logs/stats or read unvalidated env directly |
| Apply deterministic sampling and bounded caps to high-volume spans via `api.sampling` | Record every trace without bounds and grow memory without limit |
| Tenant business tables read/written by id must include a tenant predicate (`cli.audit_rules` b32 blocks violations); exemptions require a line-level `// audit: ignore b32` or `// tenant: global` | Query/update cross-tenant data by `id` alone |
| Declare `.permission`/`.roles` explicitly on JWT routes (b34 advisory); never serialize raw sensitive entity fields in responses (b35) | Implicitly relax auth or write `password_hash`/`token` into JSON responses |
| Expose module boundaries to agents with `gmodu context --module <name>`; check rule usage with `gmodu explain-rule <id>` | Hand implementation bodies to Agents or explain gate rules from memory |
| Transfer structs containing RAII handles (such as `ModuleGraph`) with `take` | Embed `Vec`/`StrVec`/`Dict` containers by value in multiple structs and drop them twice |
| Read secrets from `sys.env("GMODU_SECRET")` | Hardcode `sk-`-style secrets in source (`gmodu harden` blocks this) |
| Pure functions have no `with` capabilities by default; declare I/O explicitly with `with fs.Read` | Depend implicitly on ambient capabilities (compile error: `unhandled_effect`) |
| Add `tests/*.grace` regressions for every new feature | Rely solely on manual example runs |

## Verification Commands

```sh
GRACE_BIN=../grace/build/grace ./tools/ci_check.sh
$GRACE_BIN run src/cli/gmodu.grace -- ci .
$GRACE_BIN run src/cli/gmodu.grace -- ci . --json
$GRACE_BIN run examples/shop_api.grace -- --self-test
```

A non-zero `ci` exit code blocks commit/merge.
