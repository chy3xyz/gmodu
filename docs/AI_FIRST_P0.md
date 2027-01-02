# AI-First P0 — 1–2 遍生成即达标的契约层改造

> 目标：让 AI 基于 gmodu 最多 1–2 遍就能输出安全、高性能、可靠、语义准确的代码。
> 本文件锁定 P0 四模块的共享契约与文件所有权，供 swarm 并行实施。

## 1. 基线与实测缺口

| 编号 | 实测证据 | 改造目标 |
|---|---|---|
| P0-1 | `src/cli/context.grace:208-210` 逐行扫描，多行 `pub fn` 签名在逗号处断尾；`functions.push` 未去重（`redis.grace:pub fn connect` 重复 2 次）；`public_types` 仅类型名无字段；`scan_app_routes` 只认 `RouteSpec.new`，漏掉 `healing_mvp` 32 条 scope 路由 | 完整契约包 `gmodu ai-bundle`（`contracts.json` + `AI_CONTEXT.md`），签名完整率 100%，覆盖两类路由 |
| P0-2 | 768 个公开符号，错误码碎片化（`unauthenticated`/`token_invalid`/`tenant_mismatch` 各重复 2 次、`pg_life_invalid_*` 5 个、`ws_*` 6 个等），无统一 HTTP status / 脱敏映射 | `core.error_codes` 单一注册表 + `gmodu errors --json` |
| P0-3 | `gmodu ci --json` 仅 `{"name","ok","detail"}`，无 `file:line:rule:fix_hint`；`doctor` 仅一行计数；`explain-rule` 有 `fix_hint` 却未与失败诊断绑定 | 统一 `Diagnostic` + `gmodu verify --changed <files>` 定向验证与机读修复建议 |
| P0-4 | 租户隔离/参数化/限额/脱敏在 `data.sqlx`、`data.pg_life_store`、`data.pg_life_executor`、`cli.healing_app` 各自手写；文档已漂移（`MVP_HEALING.md` 18 表 vs `schema.sql` 20 表） | 声明式注解 `@tenant_required` 等 + 统一 checker，语义不变量单一声明源 |

## 2. 验收指标

| 指标 | 目标 |
|---|---|
| 公开 API 签名完整率（多行、字段、所有权标注） | 100%，无截断、无重复 |
| 首遍 `gmodu verify --changed` 通过率 | ≥ 80% |
| 平均收敛轮次 | ≤ 2 遍 |
| 诊断可机读率（含 `file`/`line`/`rule`/`fix_hint`） | 100% |
| 定向验证耗时 | ≤ 5s（全量 CI ~20s） |

## 3. 全局硬约束（所有分片必须遵守）

1. 分层矩阵：`core <- {api,data,runtime} <- ai <- cli / examples`。`core.*` 只 `use std.*`；`cli.*` 可导入 `core/api/data/runtime/ai`。
2. **禁止新增 `static mut`**，禁止修改 `src/runtime/guardrails.grace`（注册静态槽位保持 27）。
3. 纯值数据结构 + 有界循环；所有 `report_json` / `report_text` 脱敏，禁止输出密钥、token、Authorization、请求 body 原文。
4. 测试离线可复现，`$GRACE_BIN test --checked-arith <file>` 全绿；不使用外部网络、不依赖本地 PG。
5. 所有跨模块调用遵守所有权语义：`take` 参数转移进 `static mut` 或消耗值；不能把声明 `take` 参数的函数绑定给 `fn(T)` 回调。
6. 所有新模块提供稳定的 `pub fn report_json(...) -> str`。

## 4. 分片所有权与精确接口

### 4.1 Agent A — P0-1 完整 AI 契约包

**拥有文件（仅此）**：`src/cli/context.grace`、`src/cli/ai_bundle.grace`、`tests/cli_ai_bundle_tests.grace`

`context.grace` 演进（保持既有 `tests/cli_context_rules_tests.grace` 全绿）：
- 多行 `pub fn` 签名拼接：遇到 `pub fn ` 起，直到收集到 `)` 且行尾非续行（或达到有界上限如 10 行）才记入 `functions`；保留 `with net.Tcp` 等能力后缀。
- `functions` / `types` 去重（复用 `push_unique`）。
- `scan_app_routes` 除 `RouteSpec.new("METHOD", "/path", ...)` 外，再识别 `add(tbl, <scope>, "METHOD", "/path", ...)` 形式：将 `SCOPE_ADMIN`/`SCOPE_APP`/`SCOPE_PUBLIC` 解析为 `admin-api`/`app-api`/`public`，输出 `"METHOD <scope>/<path>"`，忽略注释并去重。
- 可给 `ModuleContract` 增加字段，但不得删改既有字段语义。

`ai_bundle.grace` 接口：
```grace
pub struct FieldDoc { pub name: str, pub typ: str, pub public: bool }
pub struct TypeDoc { pub file: str, pub name: str, pub fields: Vec[FieldDoc] }
pub struct ContractBundle {
    pub modules: StrVec,        // core/api/data/runtime/ai/cli
    pub contracts: StrVec,      // 每模块的 context.contract_json 输出
    pub types: Vec[TypeDoc],    // 所有 pub struct 的字段定义
    pub app_routes: StrVec,     // 全量去重路由（含 RouteSpec + ScopeRoute）
    pub layer_matrix: StrVec,   // 允许的分层导入边
    pub forbidden: StrVec,      // 禁止项清单（static mut / take 回调 / 动态 SQL 等）
    pub digest: str,            // 稳定摘要（基于内容计数与拼接的确定性短串）
}
pub fn scan_all(root: str) -> ContractBundle with fs.Read
pub fn contracts_json(b: ContractBundle) -> str
pub fn context_md(b: ContractBundle) -> str
pub fn report_json(b: ContractBundle) -> str
```
- `digest` 必须是纯确定性值（如 `"v1:<modules>:<files>:<functions>:<types>:<routes>"`），不得含时间、路径、随机量。
- `context_md` 输出可直接作为 AI system context：分层矩阵、禁止项、全量路由、各模块公开函数签名与类型字段，不含函数体与私有实现。
- 测试覆盖：多行签名完整拼接、去重、`ScopeRoute` 路由提取、`contracts_json` 合法 JSON、`context_md` 不含函数体、digest 确定性、脱敏。

### 4.2 Agent B — P0-2 统一错误码注册表

**拥有文件（仅此）**：`src/core/error_codes.grace`、`tests/core_error_codes_tests.grace`

```grace
pub struct ErrorSpec {
    pub code: str,
    pub http_status: i64,
    pub redact: bool,          // true = 报告/日志必须脱敏
    pub layer: str,            // core/api/data/runtime/ai/cli
    pub hint: str,             // 面向 AI 的一句话修复提示
}
pub fn all_errors() -> Vec[ErrorSpec>
pub fn lookup(code: str) -> ErrorSpec          // 未命中返回 code="" 的零值
pub fn http_status(code: str) -> i64           // 未命中返回 500
pub fn is_redacted(code: str) -> bool          // 未命中返回 true (fail closed)
pub fn valid_code(code: str) -> bool
pub fn catalog_json() -> str
pub fn report_json(spec: ErrorSpec) -> str
pub fn validate_catalog() -> StrVec            // 重复码/非法 status/缺 hint 返回 findings
```
- 覆盖仓库现有 `ERR_*` 常量值（至少包含：`unauthenticated`、`invalid_token`、`token_invalid`、`token_expired`、`token_audience_mismatch`、`tenant_mismatch`、`tenant_missing`、`invalid_tenant`、`payload_too_large`、`rate_limited`、`route_not_found`、`route_invalid`、`route_conflict`、`scope_no_route`、`scope_forbidden`、`sql_error`、`sql_check_failed`、`sql_scope_param_zero`、`sql_scope_param_gap`、`sql_scope_empty`、`row_limit_exceeded`、`pg_invalid_dsn`、`pg_pool_closed`、`pg_tx_failed`、`pg_life_invalid_tenant`、`pg_life_invalid_plan`、`pg_life_invalid_table`、`pg_life_invalid_value`、`pg_life_invalid_limit`、`pg_life_invalid_id`、`pg_life_exec_error`、`ws_bad_version`、`ws_bad_request`、`ws_unauthorized`、`ws_missing_key`、`ws_hub_full`、`ws_duplicate_session`、`worker_mailbox_full`、`race_thread_static_mut`、`race_thread_captured_mut`、`race_unsafe_shared`、`ai_denied`、`ai_shadow_would_execute`、`adapter_invalid_plan`、`adapter_invalid_target`、`adapter_io_error`、`adapter_http_status`、`adapter_response_truncated`、`llm_http_error`、`llm_guard_deny`、`app_tenant_mismatch`、`app_bad_request`、`outbox_failed`、`duplicate_event`、`crisis_block`）。
- 语义映射：`*invalid*/*missing*/*no_route*` → 400 或 403；`unauthenticated`/`token_*` → 401；`*forbidden*/*denied*` → 403；`*not_found*` → 404；`*too_large*/*rate_limited*` → 413/429；`*_error/*_failed*` → 500；`crisis_block`/`duplicate_event` → 409；所有含 `token`/`secret`/`sql`/`key`/`signature` 的码 `redact = true`。
- `all_errors()` 中不得重复 `code`；`validate_catalog()` 必须 0 findings。
- 测试覆盖：唯一性、默认 500、fail-closed 脱敏、关键码 status、JSON 合法性、提示非空。

### 4.3 Agent C — P0-3 统一诊断与定向验证

**拥有文件（仅此）**：`src/cli/verify_cmd.grace`、`tests/cli_verify_tests.grace`
（`src/cli/diagnostics.grace` 与 `tests/cli_diagnostics_tests.grace` 已由集成方落地为稳定基线，直接 `use cli.diagnostics` 即可，**禁止修改**）

基线 `cli.diagnostics` 已提供：
```grace
pub const SEVERITY_BLOCKER: str = "blocker"
pub const SEVERITY_ADVISORY: str = "advisory"
pub struct Diagnostic {
    pub file: str, pub line: i64, pub rule: str,
    pub severity: str, pub message: str,
    pub fix_hint: str, pub good_example: str,
}
pub fn new(file: str, line: i64, take rule: str, take severity: str,
    take message: str, take fix_hint: str, take good_example: str) -> Diagnostic
pub fn from_rule(file: str, line: i64, take rule: str, take message: str) -> Diagnostic
pub fn hint_for_rule(rule: str) -> str
pub fn parse_compiler_stderr(stderr: str) -> Vec[Diagnostic]
pub fn to_json(d: Diagnostic) -> str
pub fn to_json_array(diags: Vec[Diagnostic]) -> str
pub fn report_text(diags: Vec[Diagnostic>, max_lines: i64) -> str
pub fn report_json(diags: Vec[Diagnostic]) -> str
```
```grace
// verify_cmd.grace
pub struct VerifyReport {
    pub ok: bool,
    pub files: StrVec,
    pub gates: StrVec,
    pub diagnostics: Vec[diagnostics.Diagnostic],
}
pub fn plan_for(root: str, changed: StrVec) -> StrVec     // 选出定向门禁名（确定性、有界）
pub fn verify_changed(root: str, changed: StrVec, grace_bin: str) -> VerifyReport with fs.Read
pub fn report_json(rep: VerifyReport) -> str
pub fn report_text(rep: VerifyReport) -> str
```
- `verify_changed` 行为：
  1. 空 `changed` → `ok=false` 且追加 `blocker|missing_changed_files`（fail closed）。
  2. 对每个变更文件：静态检查分层导入（复用 `doctor` 的矩阵规则，或等价实现）、动态 SQL 拼接、硬编码密钥、SQL 占位符平衡；把结果转成 `Diagnostic`（含 `fix_hint`）。
  3. 若 `grace_bin` 非空：对每个变更 `.grace` 文件调用 `sys.exec_capture([grace_bin, "check", file])`；若存在同基名 `tests/<base>_tests.grace` 则调用 `sys.exec_capture([grace_bin, "test", "--checked-arith", test_file])`；解析 stderr 追加 `Diagnostic`。**只跑相关文件，不跑全量**。
  4. `ok = diagnostics` 中无 `SEVERITY_BLOCKER`。
- 能力标注：`with fs.Read`（`sys.exec_capture` 不需要额外 capability，参考 `src/cli/gmodu.grace:505`）。
- 测试只测纯函数与静态路径（不实际 exec 编译器）：`parse_compiler_stderr`、`hint_for_rule`、`plan_for`、空 changed fail-closed、`to_json_array` 合法性、有界 `report_text`、脱敏（不输出 `sk-` 原文）。

### 4.4 Agent D — P0-4 语义不变量声明式注解

**拥有文件（仅此）**：`src/core/contract_annotations.grace`、`src/cli/contract_check.grace`、`tests/core_contract_annotations_tests.grace`、`tests/cli_contract_check_tests.grace`

```grace
// core/contract_annotations.grace（仅 use std.str / std.json）
pub const ANN_TENANT: str = "@tenant_required"
pub const ANN_ALLOWLIST: str = "@allowlist_ident"
pub const ANN_BOUNDED: str = "@bounded"
pub const ANN_REDACT: str = "@redact"
pub const ANN_IDEMPOTENT: str = "@idempotent"
pub const ANN_FAIL_CLOSED: str = "@fail_closed"
pub struct Annotation {
    pub name: str,
    pub key: str,         // 如 "limit" / "payload" / ""
    pub value: i64,       // 数值参数，无则 0
    pub raw: str,         // 规范化注解原文，不含请求/密钥正文
}
pub fn parse_annotation(line: str) -> Annotation
pub fn valid_annotation(a: Annotation) -> bool
pub fn to_json(a: Annotation) -> str
pub fn report_json(a: Annotation) -> str
```
- 支持形式：`@tenant_required`、`@allowlist_ident`、`@redact`、`@idempotent`、`@fail_closed`、`@bounded(limit=200)`、`@bounded(payload=8000)`。拒绝未知注解、负数值、超界数值（limit 1..=200、payload 1..=8000）。

```grace
// cli/contract_check.grace
pub struct ContractReport {
    pub files: i64, pub annotated: i64,
    pub findings: Vec[cli.diagnostics.Diagnostic],
}
pub fn scan_source(path: str, source: str) -> ContractReport
pub fn check_module(root: str, module: str) -> ContractReport with fs.Read
pub fn check_all(root: str) -> ContractReport with fs.Read
pub fn report_json(rep: ContractReport) -> str
pub fn report_text(rep: ContractReport) -> str
```
- `scan_source` 以**注解声明的函数**为检查单元：从注解行向下扫到函数体结束（`fn ... {` 后匹配大括号深度，有界上限 200 行）。
  - `@tenant_required`：函数体必须出现 `tenant` 校验或 `valid_tenant` / `tenant_mismatch` / `invalid_tenant` / `ERR_TENANT`，否则 blocker `ann_tenant_missing`。
  - `@allowlist_ident`：必须出现 `valid_ident` 或 `valid_life_table` / `valid_table`，否则 blocker `ann_allowlist_missing`。
  - `@bounded(limit=N)` / `@bounded(payload=N)`：必须出现 `limit` / `MAX_` / `8000` / `payload` 等有界约束字样，否则 blocker `ann_bound_missing`。
  - `@redact`：必须出现 `report_json` / `redact` / `audit.redact`，否则 blocker `ann_redact_missing`。
  - `@fail_closed`：必须出现 `ERR_` / `fatal|` / `return` 拒绝分支，否则 blocker `ann_fail_closed_missing`。
  - `@idempotent`：必须出现 `event_key` / `dedup` / `seen`，否则 blocker `ann_idempotent_missing`。
- **未标注注解的函数默认 0 blocker**（渐进接入，保证现有 82 文件扫描 0 findings）。
- 每条 finding 必须是 `cli.diagnostics.Diagnostic`，含 `file`/`line`/`rule`/`severity`/`fix_hint`/`good_example`。
- 测试覆盖：6 种注解解析、非法注解拒绝、合法标注函数 0 findings、缺失不变量精准报错、未标注文件 0 blocker、JSON 合法与有界文本。

## 5. 集成方（主 agent）负责，分片禁止触碰

- `src/cli/gmodu.grace`：新增 `ai-bundle`、`errors`、`verify` 子命令；`ci` 报告新增第 8 道 `contract-annotations` 门禁；按需给关键函数补 2–3 处注解作为示范。
- `tools/ci_check.sh`：纳入 `gmodu ai-bundle`、`gmodu errors --json`、`gmodu verify --changed src/cli/ai_bundle.grace,src/core/error_codes.grace,src/cli/diagnostics.grace,src/cli/contract_check.grace` 与 `ci --json` 8 门禁校验。
- `README.md`、`docs/ARCHITECTURE.md`、`docs/FAIL_CLOSED_AI.md`：同步 AI-First P0 能力与验收。
- 全量 CI、本地 PG 联调、提交推送。

## 6. 交付实测（已落地）

| 项 | 实测结果 |
|---|---|
| 公开契约 | 648 个公开函数签名（多行完整、无重复、保留 `with net.Tcp`）、144 个类型字段、46 条路由（`RouteSpec` 13 + `ScopeRoute` 32，去重后 46）、6 条禁止项、确定性 digest |
| 错误码 | `core.error_codes` 103 个唯一码（P0 基线；Unified Data P2 后增至 106 个，含 `exec_invalid_plan`/`exec_dialect_mismatch`/`exec_bind_mismatch`），`validate_catalog()` 0 findings；未知码 fail-closed 500 + redact=true |
| 定向验证 | `gmodu verify . --changed <4 files> --format json` 命中 6 道门禁（4 静态 + `grace_check` + `grace_test`），1.9s / 0 diagnostics；负向夹具（动态 SQL）返回 `EXIT=1`、`dynamic_sql|line=4|fix_hint` |
| 声明式注解 | `check_all` 扫描 88 文件，3 处示范注解（`data.sqlx.build_page`、`cli.healing_app.handle`、`data.pg_life_executor.exec_select`），0 findings；第 8 道 CI 门禁 |
| 全量 CI | `./tools/ci_check.sh` EXIT=0，25.8s；60 测试文件 / 413 用例 0 failed；8 道门禁 0 findings；静态槽位保持 27，0 新增 `static mut` |
| PG 联调 | `examples/healing_mvp.grace --self-test --pg` 通过（32 路由 / 20 表） |
