# AI-First P1 — 性能预算、事故前移规则与契约版本锁定

> 目标：在 P0 契约层之上，把「高性能 / 语义准确 / 不过时 API」也变成可自动验证的硬约束。
> 本文件锁定 P1 三模块的共享契约与文件所有权，供 swarm 并行实施。

## 1. 基线与实测缺口

| 编号 | 现状 | 改造目标 |
|---|---|---|
| P1-1 资源预算门禁 | 上限常量散落在 30+ 文件且存在裂缝：`api.ws_protocol.MAX_ENVELOPE=8192` 高于 `data.pg_events.publish` 8000 上限；无无界循环 / 缺超时 TCP / 无界增长扫描 | `core.budget` 统一限额表 + `cli.budget_check` 静态扫描，作为 `gmodu ci` 第 9 道门禁 |
| P1-2 黄金模板与反例库 | 两次严重事故靠事后排障发现：`07afa74` 暴露 `Router.install` 中 `g_routes = self.routes` 漏 `take` 致 SIGSEGV；`fn(T)` 绑定 `take` 参数回调致 `grace_free` double-free | `cli.patterns` 黄金/反例目录 + 事故反模式扫描，作为第 10 道门禁 |
| P1-3 契约版本锁定 | 工具链历经 v0.5.3 → `harden/*` → `upstream/master 2be0a9e`，每次切换带来 API/所有权差异；AI 可能用过时契约生成代码 | `gmodu contract-hash` 确定性摘要 + 期望值校验，生成前锁定契约版本 |

## 2. 现有上限事实源（必须对齐，不得凭空设定）

| 常量 | 值 | 来源 |
|---|---|---|
| `STATIC_SLOTS` | 27 | `runtime.guardrails` 受控单 worker 槽位 |
| `MAX_SAFE_WORKERS` | 1 | `runtime.guardrails` |
| `PAGE_LIMIT` / `LIMIT_MAX` | 200 | `data.sqlx`、`data.pg_life_executor` |
| `WS_ENVELOPE` / `HANDSHAKE_BYTES` | 8192 | `api.ws_protocol`、`api.ws` |
| `PG_NOTIFY_PAYLOAD` / `BINARY_FRAME` / `MAX_PAYLOAD` | 8000 | `data.pg_events`、`api.ws_binary`、`runtime.fanout_driver` |
| `HTTP_MAX_BODY` | 1048576 | `api.router.g_max_body` |
| `HTTP_RESPONSE_BYTES` | 65536 | `ai.adapter_executor` |
| `DEFAULT_MAX_CONNS` | 8 | `data.pg_store` |
| `DEFAULT_MAX_SESSIONS` | 256 | `api.ws_hub` |
| `MAX_CHANGED` / `MAX_DIAGNOSTICS` | 32 / 200 | `cli.verify_cmd` |
| `MAX_LINES_PER_FILE` / `MAX_TEXT_LINES` / `MAX_MESSAGE_LEN` | 2000 / 40 / 240 | `cli.verify_cmd`、`cli.diagnostics` |
| `MAX_RATE_BPS` / `MAX_TENANT_LEN` / `MAX_IDENT_LEN` | 10000 / 64 / 64 | `core.life_primitives`、`data.sqlx` |

## 3. 全局硬约束（所有分片必须遵守）

1. 分层矩阵：`core <- {api,data,runtime} <- ai <- cli / examples`。`core.*` 只 `use std.*`；`cli.*` 可导入 `core/api/data/runtime/ai`。
2. **禁止新增 `static mut`**，禁止修改 `src/runtime/guardrails.grace`（槽位保持 27）。
3. 报告必须脱敏；所有新扫描器必须**有界**（文件行数上限 2000、单文件 findings 上限 200、目录扫描上限 1000 文件）。
4. 对当前仓库 88 个 `src/**/*.grace` 文件的扫描必须 **0 blocker**（渐进接入，避免一次性红灯）；可产生 advisory，但 CI 门禁只判 blocker。
5. 离线可复现：`/Users/nx3/ws_outrepo/grace/build/grace check <file>` 与 `test --checked-arith <file>` 全绿；不依赖 PG / 网络 / 时间随机量。
6. 所有 finding 必须是 `cli.diagnostics.Diagnostic`（已落地基线，禁止修改 `src/cli/diagnostics.grace`），含 `file`/`line`/`rule`/`severity`/`fix_hint`/`good_example`。

## 4. 分片所有权与精确接口

### 4.1 Agent A — P1-1 资源预算门禁

**拥有文件（仅此）**：`src/core/budget.grace`、`src/cli/budget_check.grace`、`tests/core_budget_tests.grace`、`tests/cli_budget_check_tests.grace`

```grace
// core/budget.grace（仅 use std.str / std.json）
pub struct BudgetRule {
    pub name: str, pub max_value: i64, pub unit: str, pub source: str, pub rationale: str,
}
pub fn all_budgets() -> Vec[BudgetRule]          // 至少 17 项，与上表逐项一致
pub fn get(name: str) -> i64                     // 未命中返回 -1
pub fn validate(name: str, value: i64) -> bool   // 未命中或负数或超限返回 false（fail closed）
pub fn catalog_json() -> str
pub fn report_json(rule: BudgetRule) -> str
pub fn validate_catalog() -> StrVec              // 重复名/负值/空 source 返回 findings
```
```grace
// cli/budget_check.grace
pub struct BudgetReport {
    pub files: i64, pub findings: Vec[cli.diagnostics.Diagnostic],
}
pub fn scan_source(path: str, source: str) -> BudgetReport
pub fn check_all(root: str) -> BudgetReport with fs.Read
pub fn report_json(rep: BudgetReport) -> str
pub fn report_text(rep: BudgetReport, max_lines: i64) -> str
```
- `scan_source` 静态扫描（跳过注释与含 `gmodu:budget-ignore` 的行）：
  - `budget_unbounded_loop` (blocker)：非注释行出现 `while true` 或 `loop {`（无界循环）。
  - `budget_unbounded_growth` (advisory)：`while`/`for` 循环体同行出现 `.push(` 且整函数无 `MAX_`/`cap`/`limit` 字样（有界每文件最多 5 条）。
  - `budget_missing_timeout` (advisory)：函数签名含 `with net.Tcp` 但函数体无 `timeout_ms`/`MAX_`/`deadline` 字样。
  - `budget_limit_exceeded` (blocker)：SQL/分页构造行含显式 `limit = <N>` 或 `MAX_... = <N>` 且 N 超过对应 `core.budget` 上限（仅对明显超限且非文档常量的定义行，避免误伤）。
- `check_all` 扫描 `<root>/src/**/*.grace`，上限 1000 文件，汇总有界；当前 88 文件必须 0 blocker。
- 测试覆盖：目录表一致性、`validate` fail-closed、`validate_catalog` 0 findings、4 类扫描规则精确命中与豁免、当前仓库 0 blocker、JSON 合法与脱敏。

### 4.2 Agent B — P1-2 黄金模板与事故反例库

**拥有文件（仅此）**：`src/cli/patterns.grace`、`tests/cli_patterns_tests.grace`

```grace
pub struct PatternDoc {
    pub id: str, pub title: str, pub severity: str,
    pub bad_example: str, pub good_example: str,
    pub fix_hint: str, pub incident: str,
}
pub fn all_patterns() -> Vec[PatternDoc>
pub fn catalog_json() -> str
pub fn pattern_text(id: str) -> str               // 未命中返回 "unknown_pattern: <id>"
pub fn scan_source(path: str, source: str) -> Vec[cli.diagnostics.Diagnostic]
pub fn check_all(root: str) -> Vec[cli.diagnostics.Diagnostic] with fs.Read
pub fn report_json(diags: Vec[cli.diagnostics.Diagnostic]) -> str
```
- `all_patterns()` 至少 10 条，必须覆盖：
  - `P-01` `g_* = self.field` 漏 `take` 移入 `static mut`（事故：`07afa74` 暴露 `Router.install` SIGSEGV）；
  - `P-02` `fn(T)` 函数指针绑定声明 `take` 参数的回调（事故：`grace_free` double-free，`chk_check_fn_ptr_take`）；
  - `P-03` Grace 源 SQL 字符串内字面 `$1..$N` 未转义为 `$$1..$$N`；
  - `P-04` `std.postgres.bind_*` 索引 0-based（应 1-based）；
  - `P-05` 缺租户回退 `COALESCE(tenant_id, 'default')`；
  - `P-06` 动态 SQL 字符串拼接（应参数化或 `sql_quote`）；
  - `P-07` `thread.spawn` 捕获 `static mut`（应 `std.sync` 或 `move ||` + `Shared[Channel]`）；
  - `P-08` `report_json` 泄露 token/secret/password/body 原文；
  - `P-09` 多行 `pub fn` 契约提取断尾（AI 上下文失真）；
  - `P-10` 未注册 `static mut` 槽位（须登记 `runtime.guardrails`）。
- `scan_source` 至少对以下高置信反模式产出 blocker（均附 `fix_hint`/`good_example`）：
  - `pat_field_move_without_take`：`^g_[a-z0-9_]* = self\.[a-z0-9_]*$`（非注释、无 `take`）；
  - `pat_unescaped_placeholder`：非注释行同时含 SQL 关键字与未转义 `"$1"`（不含 `"$$1"`）；
  - `pat_zero_based_bind`：非注释行 `bind_*(0, ...)`；
  - `pat_default_tenant`：非注释行含 `COALESCE(tenant_id`；
  - `pat_thread_static_mut`：`thread.spawn` 同文件含 `static mut` 且无 `std.sync`/`move ||`。
- `check_all` 扫描 `<root>/src/**/*.grace`（上限 1000 文件），当前 88 文件必须 0 blocker；支持 `// gmodu:pattern-ignore` 行豁免。
- `catalog_json` / `pattern_text` / `report_json` 脱敏，不输出真实密钥。

### 4.3 Agent C — P1-3 契约版本哈希

**拥有文件（仅此）**：`src/cli/contract_hash.grace`、`tests/cli_contract_hash_tests.grace`

```grace
pub struct ContractDigest {
    pub version: str,             // "v1"
    pub grace_version: str,       // 外部传入，如 "0.5.7"；空则 "unknown"
    pub package_version: str,     // 从 package.grace 解析，缺失则 "unknown"
    pub modules: i64,
    pub public_functions: i64,
    pub public_types: i64,
    pub app_routes: i64,
    pub error_codes: i64,
    pub digest: str,              // 纯确定性，无时间/路径/随机量
    pub expected: str,
    pub compatible: bool,
    pub findings: Vec[cli.diagnostics.Diagnostic],
}
pub fn compute(root: str, grace_version: str, expected: str) -> ContractDigest with fs.Read
pub fn to_json(d: ContractDigest) -> str
pub fn report_text(d: ContractDigest) -> str
pub fn report_json(d: ContractDigest) -> str
```
- `compute` 调用 `cli.ai_bundle.scan_all(root)` 与 `core.error_codes.all_errors()` 统计计数，并从 `<root>/package.grace` 解析 `version: "..."`；`digest` 形如 `"v1:<modules>:<functions>:<types>:<routes>:<errors>:<package_version>:<grace_version>"`（由计数与版本确定性拼出，可用 JsonBuilder 构造稳定对象再序列化以保证合法 JSON）。
- `expected` 为 `""` 时 `compatible = true` 且 findings 为空；否则 `compatible = str.eq(digest, expected)`，不匹配追加 blocker `contract_digest_mismatch`（`fix_hint`：重新运行 `gmodu ai-bundle` 刷新契约或对齐 Grace 工具链版本）。
- `grace_version` 为空时归一化为 `"unknown"`，不得引入时间、主机名或绝对路径。
- 测试覆盖：同输入 digest 确定性、计数与真实仓库一致（或 fixture）、`expected` 匹配/不匹配、空 expected 不阻断、package 版本解析与缺失回退、JSON 合法与脱敏。

## 5. 集成方（主 agent）负责，分片禁止触碰

- `src/cli/gmodu.grace`：新增 `budget`、`patterns`、`contract-hash` 子命令；`ci` 报告新增第 9 道 `resource-budget` 与第 10 道 `golden-patterns` 门禁；顺手修正 `docs/MVP_HEALING.md` 18 表 → 20 表的文档漂移。
- `tools/ci_check.sh`：纳入 `gmodu budget`、`gmodu patterns --format json`、`gmodu contract-hash .`、`ci --json` 10 门禁校验。
- `README.md`、`docs/ARCHITECTURE.md`、`docs/FAIL_CLOSED_AI.md`、`docs/AI_FIRST_P1.md`：同步 P1 能力与实测。
- 全量 CI、本地 PG 联调、提交推送。

## 5. 交付实测（已落地）

| 项 | 实测结果 |
|---|---|
| P1-1 资源预算 | `core.budget` 23 项预算、`validate_catalog()` 0 findings；`gmodu budget .` 扫描 92 文件，**0 blocker / 20 advisory**（均为既有 `budget_missing_timeout`）；4 类规则在测试夹具中精确命中并支持 `gmodu:budget-ignore` |
| P1-2 事故反例库 | `cli.patterns` 10 条 P-01..P-10（含 `07afa74` 与 `grace_free` 事故）；5 条 blocker 扫描规则在组合反例夹具中逐条命中，好样例与 `// gmodu:pattern-ignore` 豁免 0 findings；`gmodu patterns .` **0 findings** |
| P1-3 契约版本锁定 | `gmodu contract-hash .` 实测 `v1:6:544:148:46:103:0.8.0:0.5.7`（编译器版本从 `--version` 自动解析）；`--expect wrong_digest` 返回 `EXIT=1` + `contract_digest_mismatch` 诊断 |
| 文档漂移修复 | `docs/MVP_HEALING.md` 三处「18 张表/迁移」→「20 张」，与 `examples/healing_mvp/schema.sql` 对齐 |
| 全量 CI | `./tools/ci_check.sh` EXIT=0，28.8s；**64 测试文件 / 438 用例 0 failed**；10 道门禁 0 findings；静态槽位保持 27，0 新增 `static mut` |
| 集成修复 | 12 处新反例/脱敏夹具触发既有 `harden`/`b32` 门禁，已按规则添加 `gmodu:harden-ignore` / `// audit: ignore b32` 注释豁免；`tools/ci_check.sh` 修复 `07afa74` 断言引号 |
| PG 联调 | `examples/healing_mvp.grace --self-test --pg` 通过（32 路由 / 20 表） |
