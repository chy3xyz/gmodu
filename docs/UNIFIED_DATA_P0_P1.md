# Unified Driver / ORM — P0 + P1 Shared Contract

> Design decision: **reference zmodu sqlx's architecture patterns, not its implementation**.
> Grace provides `std.postgres` (`with net.Tcp`) and `std.sqlite` (`with fs.Read + fs.Write`) natively;
> `--strict-ffi` forbids reproducing zmodu's 13,812-line C driver layer.
> The abstraction unit is a **dialect-neutral SQL QueryPlan + compile-time Model[T]**, not a unified connection trait.
> zmodu `src/persistence/Orm.zig` supplies the target semantics: compile-time `Model(T)` metadata and
> compile-time tenant guard (`sql_tenant_column` + `comptimeGuardTenantScope`).

## 1. Target architecture

```
data.dialect   (pure value)  : dialect constants, identifiers, 1-based placeholder rendering
data.query_ir  (pure value)  : tenant-bound QueryPlan -> SQL + count SQL + bind_count
data.model[T]  (comptime)    : Type.fields(T) column unrolling, tenant-column metadata,
                               tenant-required CRUD SQL generation (no tenant-free API exists)
data.pg_* / data.repository  : existing thin executors, unchanged in P0/P1
```

Hard constraints (all phases):
- No new `static mut`; registered slots stay **27**.
- Fail closed: invalid dialect/ident/tenant/limit returns `ok=false` + empty SQL + error code, never a default tenant.
- Bounded loops and bounded string builders; all JSON reports valid (`json.validate`) and redacted (no tenant value, no SQL literal values, no secrets).
- **No single-line dynamic SQL concatenation** with SQL keywords + `+` (`gmodu harden`); always use `StringBuilder.push_str` statements.
- `SELECT` lines must keep a tenant predicate in the same file or carry a documented `// audit: ignore b32` exemption.
- Layer matrix: `core <- {api, data, runtime} <- ai <- cli`; these three files live in `data` and may only import `std.*` and existing `data.check_sql` / `data.repository`.

## 2. Grace API facts (verified in `/Users/nx3/ws_outrepo/grace`)

- `comptime for i, field in Type.fields(T)` and `comptime for field in T.fields` are implemented for both concrete and post-monomorphization generic types (`docs/comptime.md:157-182`, `tests/v050_wave3_tests.grace:187`, `tests/derive_reflect_tests.grace:145`).
- Field metadata: `field.name`, `field.type_name` (e.g. `"i64"`, `"str"`), `val.(field)`.
- Compile-time string interpolation: `comptime "${field.name}"`; branch pruning: `comptime if field.type_name == "str" { ... }`.
- There is **no user-level `@compileError` primitive**. The compile-time tenant guard is therefore enforced by **API shape**: no tenant-free query function is exported at all; escape hatches are explicit `*unscoped` names audited by `cli.contract_check`.
- Grace string literal `$` escaping: source `"$$1"` evaluates at runtime to `$1`. Functions returning SQL text must emit runtime `$1` (source `"$$"` + index), while tests asserting runtime text write `"$1"`.
- `data.check_sql.check_placeholder_balance(sql) -> str` returns `""` when balanced; `data.repository.valid_ident(s) -> bool` checks identifier whitelist.

## 3. File ownership (swarm partitions, no cross-partition edits)

| Partition | Owned files (only these) |
|---|---|
| P0-1 `data.dialect` | `src/data/dialect.grace`, `tests/data_dialect_tests.grace` |
| P0-2 `data.query_ir` | `src/data/query_ir.grace`, `tests/data_query_ir_tests.grace` |
| P1-1 `data.model` | `src/data/model.grace`, `tests/data_model_tests.grace` |

Integration owner (main agent) wires docs, `tools/ci_check.sh`, `src/cli/gmodu.grace` if needed, and resolves gate findings.

## 4. Exact interfaces (fixed contracts; call against these signatures)

### 4.1 `src/data/dialect.grace` (P0-1)

```grace
pub const DIALECT_POSTGRES: str = "postgres"
pub const DIALECT_SQLITE: str = "sqlite"
pub struct Dialect {
    pub name: str,        // "postgres" | "sqlite", "" on invalid
    pub placeholder: str, // "$" for postgres, "?" for sqlite
}
pub fn valid_dialect(name: str) -> bool
pub fn for_name(name: str) -> Dialect
pub fn placeholder_at(d: Dialect, index: i64) -> str  // 1-based runtime SQL: PG "$1", SQLite "?"; index < 1 -> ""
pub fn render_ident(d: Dialect, ident: str) -> str    // valid_ident + SQL keyword blacklist; invalid -> ""
pub fn quote_int(v: i64) -> str                       // bounded integer literal for LIMIT/OFFSET; negative -> ""
pub fn report_json(d: Dialect) -> str
```

`render_ident` must reject SQL keywords (`SELECT`, `UNION`, `COALESCE`, `DROP`, `OR`, etc.) and non-ASCII/punctuation. `quote_int` only emits digits. Pure value, no IO, no `static mut`.

### 4.2 `src/data/query_ir.grace` (P0-2)

```grace
pub const ERR_INVALID_PLAN: str = "query_invalid_plan"
pub const ERR_TENANT_MISSING: str = "query_tenant_missing"
pub const ERR_LIMIT: str = "query_limit_exceeded"
pub const MAX_LIMIT: i64 = 200
pub const MAX_OFFSET: i64 = 1000000000
pub struct QueryPlan {
    pub ok: bool, pub dialect: str, pub table: str, pub tenant_col: str,
    pub sql: str, pub count_sql: str, pub bind_count: i64, pub code: str,
}
pub fn valid_tenant(tenant: str) -> bool
pub fn build_select(dialect_name: str, table: str, tenant_col: str,
    take columns: StrVec, where_sql: str, order_by: str,
    limit: i64, offset: i64, tenant: str) -> QueryPlan
pub fn build_count(dialect_name: str, table: str, tenant_col: str,
    where_sql: str, tenant: str) -> QueryPlan
pub fn build_update(dialect_name: str, table: str, tenant_col: str,
    update_col: str, tenant: str) -> QueryPlan
pub fn report_json(take plan: QueryPlan) -> str
```

Semantics:
- `tenant` is **never interpolated**; it is always bind #1. Invalid/blank tenant -> `ERR_TENANT_MISSING`.
- `where_sql` / `order_by` follow the strict safe grammar of `src/data/sqlx.grace` (alphanumeric, `_`, `$`, `=`, `<`, `>`, `!`, whitespace; reject `;`, quotes, `--`, `/*`, `?`, backslashes). For PG, `$N` in `where_sql` is renumbered to `$(N+1)`; for SQLite, `$N` is rejected in favor of `?` placeholders with `bind_count` accounting.
- `columns` empty means `*`; each column passes `data.dialect.render_ident`; `limit` in `1..=MAX_LIMIT`, `offset` in `0..=MAX_OFFSET`.
- `build_update` renders `<tenant_col> = <bind1>` in the WHERE clause and `SET <update_col> = <bind2> WHERE id = <bind3> AND <tenant_col> = <bind1>` (tenant bind #1, value #2, id #3) — matching `data.pg_life_store` / `data.pg_life_executor` binding order.
- Every generated statement must pass `data.check_sql.check_placeholder_balance` for PG; SQLite uses `?` only.
- `report_json` emits ok/dialect/table/tenant_col/bind_count/code, **no tenant value and no SQL text**.

### 4.3 `src/data/model.grace` (P1-1)

```grace
pub const ERR_NO_TENANT_COL: str = "orm_no_tenant_column"
pub const ERR_INVALID_MODEL: str = "orm_invalid_model"
pub struct ModelMeta {
    pub ok: bool, pub table: str, pub tenant_col: str, pub pk_col: str,
    pub columns: StrVec, pub code: str,
}
pub fn columns_of[T](val: T) -> StrVec
pub fn meta_for[T](val: T, take table: str, take tenant_col: str, take pk_col: str) -> ModelMeta
pub fn insert_sql[T](val: T, take meta: ModelMeta, dialect_name: str) -> str
pub fn select_by_tenant_sql[T](take meta: ModelMeta, dialect_name: str, limit: i64) -> str
pub fn update_by_tenant_sql[T](val: T, take meta: ModelMeta, dialect_name: str) -> str
pub fn count_by_tenant_sql(take meta: ModelMeta, dialect_name: str) -> str
pub fn report_json(take meta: ModelMeta) -> str
```

Semantics:
- `columns_of[T]` unrolls `comptime for f in Type.fields(T)` and emits `comptime "${f.name}"`, checked against `data.dialect.render_ident`.
- `meta_for` requires: valid table/pk/tenant identifiers; `tenant_col` present in `columns_of[T](val)`; `pk_col` present; `tenant_col != pk_col`. Otherwise `ok=false` + `ERR_NO_TENANT_COL` / `ERR_INVALID_MODEL`.
- **Compile-time tenant guard by API shape**: ALL exported query generators require `ModelMeta` with a declared tenant column, and `select_by_tenant_sql` / `update_by_tenant_sql` / `count_by_tenant_sql` always place `<tenant_col> = <bind1>` in WHERE. No unscoped query function is exported.
- `insert_sql` emits placeholders for every column in declaration order and **binds tenant at the tenant column's own index** (never interpolates `val.tenant_id`); it documents via `report_json`/comments that values are bound by caller. `val.(f)` is used only for comptime field/type validation, never to concatenate user data into SQL.
- `update_by_tenant_sql` sets every non-pk, non-tenant column to a bound placeholder, then `WHERE id = <bindN> AND <tenant_col> = <bind1>`; tenant remains bind #1.
- All SQL text is generated with `StringBuilder.push_str` statements (no keyword literal + `+` concatenation).

## 5. Acceptance

- `grace check` on all 3 new source files; `grace test --checked-arith` on all 3 new test files.
- Full `./tools/ci_check.sh` EXIT=0 with **11 existing CI gates green**, 0 new `static mut`, slots = 27.
- `examples/healing_mvp.grace --self-test --pg` passes (32 routes / 20 tables, local PG 18.7).
- `gmodu contract-hash` updated and README/docs synchronized by integration owner.
- Tests cover: dialect placeholders for both dialects, identifier/keyword rejection, tenant fail-closed, bind ordering, comptime reflection on ≥2 distinct structs, tenant-column missing fail-closed, generated SQL placeholder balance, JSON validity/redaction.

## 6. Implementation Record and Known Compiler Constraint

Delivered files (7 new): `src/data/dialect.grace` (258 lines), `src/data/query_ir.grace` (432), `src/data/model.grace` (272), `src/data/model_types.grace` (18), `tests/data_dialect_tests.grace` (126, 8 cases), `tests/data_query_ir_tests.grace` (338, 13 cases), `tests/data_model_tests.grace` (216, 8 cases).

**Verified Grace compiler constraint**: `comptime for f in Type.fields(T)` inside a generic function resolves `T` in the **defining module's** symbol table (`compiler/derive.grace:cf_resolve_type_expr`), so a struct declared in an importing module fails with `error[comptime_reflect_error]`. Confirmed with a standalone minimal repro. Consequences:

- Model structs intended for `data.model.columns_of[T]` / `meta_for[T]` are declared in `src/data/model_types.grace` (same `data` layer, visible to `data.model`), never in `tests/`.
- `gmodu doctor` was extended with `fatal|src_imports_tests` to prevent production modules from importing `tests.*` (negative test: `EXIT=1`, 1 finding). This closes the gate gap that allowed an initial reverse test import.
- True cross-module generic ORM reflection requires a Grace compiler fix to resolve `Type.fields(T)` from the instantiation module after monomorphization; until then, domain models cannot be reflected in-place from `cli.*` or `api.*`.

Known minor contract clarifications: `build_count` writes the count statement to both `sql` and `count_sql`; `query_ir` accepts `$N` in `where_sql` for both dialects and lowers PG `$N` to `$(N+1)` / SQLite to sequential `?`; dialect names are canonical lowercase only (`postgres`, `sqlite`).

Acceptance: `./tools/ci_check.sh` EXIT=0, 11 CI gates green, 71 test files / 497 cases 0 failed, 0 new `static mut`, 27 registered slots; local PG 18.7 `healing_mvp --self-test --pg` passes; contract digest `v1:6:584:160:46:103:0.8.0:0.5.7`.
