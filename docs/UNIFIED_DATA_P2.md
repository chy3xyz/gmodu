# Unified Data P2 — Dual-Stack Thin Executor Convergence

> P0 (`data.dialect` / `data.query_ir`) and P1 (`data.model` / `data.model_types`)
> unified SQL planning and compile-time tenant guard. P2 unifies the **execution
> surface**: both `std.sqlite` and `std.postgres` consume the same
> `data.query_ir.QueryPlan` and return the same redacted `data.exec_result.ExecResult`.
> Connection objects remain dialect-specific (`sqlite.Sqlite` is pure value with
> `open_memory()`; `postgres.PgConn` requires `with net.Tcp`), so there is still
> **no unified connection trait** — only one plan contract, one bind order, one
> result envelope, and one error-code dictionary.

## 1. Target architecture

```
data.query_ir.QueryPlan  (dialect-neutral, tenant always bind #1, never interpolated)
    ├── data.sqlite_executor : sqlite.Sqlite   -> exec_result.ExecResult  (? binds)
    └── data.pg_executor     : postgres.PgConn -> exec_result.ExecResult  ($1..$N binds)
data.exec_result          : shared result, core.error_codes validation, redacted JSON
```

Hard constraints (all partitions):
- No new `static mut`; registered slots stay **27**.
- `plan.ok == false`, dialect mismatch, bind-count mismatch, invalid tenant, invalid
  value/id, or SQL check failure → `ok=false`, explicit `code`, `fatal|exec_*` finding,
  **no statement sent to the connection**.
- `tenant` is never interpolated; it is always bind #1. `value` is bind #2 and `id`
  bind #3 on UPDATE. SELECT/COUNT filter args bind #2..#N in `$N` order; LIMIT/OFFSET
  are emitted as bounded integer literals by `query_ir`.
- All SQL text uses `StringBuilder.push_str`; never keyword-literal `+` concatenation
  (`gmodu harden`). `SELECT` statements keep a tenant predicate in the same file.
- `report_json` is redacted: no tenant value, no bound value, no `ids` content, no SQL text.
- Layer matrix: `core <- data`; `data` modules may import `std.*` and `core.*` / `data.*` only.
- Annotate exported tenant-bound functions with `@tenant_required`, `@allowlist_ident`,
  `@bounded(limit=200)`, `@redact`, `@fail_closed` where applicable (Contract Check gate).

## 2. Shared bind contract (from `data.query_ir`)

| Builder | SQL placeholders | Bind order |
|---|---|---|
| `build_select(..., tenant)` | PG `$1` (+ shifted `$2..`); SQLite `?` × N | #1 tenant, #2..#N `where_sql` args in `$N` order |
| `build_count(..., tenant)` | PG `$1` (+ shifted `$2..`); SQLite `?` × N | #1 tenant, #2..#N `where_sql` args in `$N` order |
| `build_update(..., tenant)` | PG `SET ...=$2 WHERE id=$3 AND tenant=$1`; SQLite `?` × 3 | #1 tenant, #2 value, #3 id |

`query_ir` writes `bind_count` = 1 + extra filter binds (SELECT/COUNT) or 3 (UPDATE).
Executors must verify `plan.bind_count` matches the supplied argument count before
preparing any statement.

## 3. File ownership (swarm partitions, no cross-partition edits)

| Partition | Owned files (only these) |
|---|---|
| P2-1 `data.exec_result` | `src/data/exec_result.grace`, `tests/data_exec_result_tests.grace` |
| P2-2 `data.sqlite_executor` | `src/data/sqlite_executor.grace`, `tests/data_sqlite_executor_tests.grace` |
| P2-3 `data.pg_executor` | `src/data/pg_executor.grace`, `tests/data_pg_executor_tests.grace` |

Integration owner (main agent) owns `src/core/error_codes.grace`,
`examples/healing_mvp.grace`, `tools/ci_check.sh`, `README.md`, `docs/*`, and any
cross-partition fixes.

## 4. Exact interfaces (fixed contracts; call against these signatures)

### 4.1 `src/data/exec_result.grace` (P2-1)

```grace
pub const ERR_INVALID_PLAN: str = "exec_invalid_plan"
pub const ERR_DIALECT_MISMATCH: str = "exec_dialect_mismatch"
pub const ERR_BIND_MISMATCH: str = "exec_bind_mismatch"
pub const ERR_INVALID_TENANT: str = "invalid_tenant"
pub const ERR_INVALID_IDENT: str = "invalid_identifier"
pub const ERR_ROW_LIMIT: str = "row_limit_exceeded"
pub const ERR_SQL_CHECK: str = "sql_check_failed"
pub const ERR_EXEC_ERROR: str = "sql_error"

pub struct ExecResult {
    pub ok: bool, pub dialect: str, pub rows: i64, pub affected: i64,
    pub count: i64, pub ids: StrVec, pub code: str, pub findings: StrVec,
}
pub fn ok_result(dialect: str, rows: i64, affected: i64, count: i64, take ids: StrVec) -> ExecResult
pub fn fail_result(dialect: str, code: str, detail: str) -> ExecResult
pub fn finding_code(res: ExecResult) -> str
pub fn http_status(code: str) -> i64          // core.error_codes.http_status
pub fn is_redacted(code: str) -> bool         // core.error_codes.is_redacted
pub fn report_json(take res: ExecResult) -> str
```

`fail_result` emits `fatal|<code>|<detail>` and fills `code`; `finding_code` returns
the first `fatal|` rule code or `""`. `report_json` emits ok/dialect/rows/affected/count/
code/http_status/redacted/findings/id_count only, validated by `std.json.validate`.

The three new codes (`exec_invalid_plan`, `exec_dialect_mismatch`, `exec_bind_mismatch`)
are registered in `core.error_codes` by the integration owner with status 400,
`redact=true`, layer `data`, and concrete fix hints.

### 4.2 `src/data/sqlite_executor.grace` (P2-2)

```grace
pub fn exec_select(mut db: sqlite.Sqlite, take plan: query_ir.QueryPlan,
    tenant: str, take filter_args: StrVec) -> exec_result.ExecResult
pub fn exec_count(mut db: sqlite.Sqlite, take plan: query_ir.QueryPlan,
    tenant: str, take filter_args: StrVec) -> exec_result.ExecResult
pub fn exec_update(mut db: sqlite.Sqlite, take plan: query_ir.QueryPlan,
    tenant: str, take value: str, id: i64) -> exec_result.ExecResult
```

- Requires `plan.ok && plan.dialect == "sqlite"`; otherwise `ERR_INVALID_PLAN` /
  `ERR_DIALECT_MISMATCH`.
- `query_ir.valid_tenant(tenant)` must hold; limit is encoded in `plan.sql` and must be
  within `1..=query_ir.MAX_LIMIT` (parse from plan via bounded scan of `LIMIT <n>` or
  verify `plan` originated from `query_ir` builders by re-checking `sql` placeholder balance
  + tenant predicate presence).
- Uses `db.prepare(sql)` → `stmt.bind_str(1, tenant)` → `stmt.bind_str(2+i, arg)`;
  checks `stmt.ok()` after prepare, bind and query/exec.
- `exec_select` collects `id` values from `SqliteRows` when the `id` column exists
  (`rows.col_index("id") >= 0`), sets `rows = rows.len()`, `count = rows.len()`.
- `exec_count` uses `stmt.query_i64()`, sets `count` and `rows = 1`.
- `exec_update` binds `#1 tenant`, `#2 value`, `#3 id`, sets `affected = stmt.exec()`.
- Validate `value` length `1..=128` and `id >= 0`; invalid → fail before prepare.

### 4.3 `src/data/pg_executor.grace` (P2-3)

```grace
pub fn exec_select(mut conn: postgres.PgConn, take plan: query_ir.QueryPlan,
    tenant: str, take filter_args: StrVec) -> exec_result.ExecResult with net.Tcp
pub fn exec_count(mut conn: postgres.PgConn, take plan: query_ir.QueryPlan,
    tenant: str, take filter_args: StrVec) -> exec_result.ExecResult with net.Tcp
pub fn exec_update(mut conn: postgres.PgConn, take plan: query_ir.QueryPlan,
    tenant: str, take value: str, id: i64) -> exec_result.ExecResult with net.Tcp
```

- Identical validation/binding order to `sqlite_executor`, with `plan.dialect == "postgres"`
  and `check_sql.check_placeholder_balance(sql) == ""` before `conn.prepare`.
- Uses `postgres.PgStmt` 1-based `bind_*`; checks `stmt.ok()` after bind and query/exec.
- `exec_select` collects non-null `id` values into `ids`; `exec_count` uses `query_i64()`;
  `exec_update` uses `stmt.exec()`.
- On any prepare/bind/query/exec error returns `ERR_EXEC_ERROR` with a redacted detail.

## 5. Acceptance

- `grace check` on all 3 new source files; `grace test --checked-arith` on all 3 new test files.
- Test coverage ≥ 30 new cases across: both dialects, bind order (tenant always #1,
  filter args in order, update tenant/value/id), LIMIT bound, fail-closed
  (bad dialect / bad plan / bad tenant / bind mismatch / bad value / bad id),
  real in-memory SQLite SELECT/COUNT/UPDATE + tenant isolation, JSON validity & redaction.
- Full `./tools/ci_check.sh` EXIT=0 with 11 CI gates green, 0 new `static mut`, slots = 27.
- `examples/healing_mvp.grace --self-test --pg` passes (32 routes / 20 tables, local PG 18.7),
  extended with a dual-stack `exec_result` parity check.
- `core.error_codes` registers the 3 new codes with `validate_catalog()` 0 findings;
  `contract-hash` version lock updated and README/docs synchronized by integration owner.

## 6. Implementation Record

Delivered files (6 new): `src/data/exec_result.grace` (119 lines, 12 cases),
`src/data/sqlite_executor.grace` (329 lines, 18 cases), `src/data/pg_executor.grace`
(201 lines, 12 cases) plus their three test files. `core.error_codes` now has **106**
unique codes (3 added); contract digest `v1:6:596:161:46:106:0.8.0:0.5.7`.

**Contract clarification**: `query_ir.build_update` for SQLite emits appearance-ordered
`?` (`SET <col> = ? WHERE id = ? AND <tenant_col> = ?`), while the shared executor
bind contract is `#1 tenant / #2 value / #3 id`. `data.sqlite_executor` resolves this
by re-numbering the validated placeholders to `?2 / ?3 / ?1` (no user data is
interpolated), so both executors share one caller bind order while PostgreSQL keeps
`$1 / $2 / $3` in its native order.

Integration: `examples/healing_mvp.grace` adds offline `p2_unified_exec_check()`
(in-memory SQLite SELECT/COUNT/UPDATE, tenant isolation, `report_json` redaction,
error-code mapping) and a live PG `exec_parity` temp-table block exercising
`data.pg_executor` with the same `QueryPlan`/`ExecResult` semantics. 0 new `static mut`,
27 registered slots. Acceptance: `./tools/ci_check.sh` EXIT=0, 11 CI gates green,
74 test files / 539 cases 0 failed; local PG 18.7 `--self-test --pg` passes.
