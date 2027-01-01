# gmodu × heyhai Life Contract OS — 单行业包 MVP 与分级改造

> 目标：以 `healing`（个人成长 / 心灵疗愈）为首个 Industry Pack，验证 gmodu 承接 heyhai 类「长期合约 + AI 获客」系统的可行边界。
> 蓝本：`/Users/nx3/ws_chy3/heyhai`（1,237 `.zig` / 245,684 行、26 模块域、468 迁移、186 表、约 391 路由）。
> 本 MVP 不做全量替换：锁定**单节点、单行业包、18 张业务表、32 条路由**，优先验证框架层 P0 与六原语闭环。

## 1. MVP 范围与边界

| 项 | MVP 取值 | 说明 |
|---|---|---|
| 行业包 | `pack_code = "healing"` | 量表测评、伦理与危机干预护栏、每日练习打卡、情绪追踪、里程碑督导 |
| 端口/作用域 | `admin-api`（租户后台）、`app-api`（H5/顾问/公开落地页 `/p/:slug`） | 两个 app scope，共用单一 `HttpServer` |
| 租户 | 强制 `tenant_id` 隔离，无默认租户回退 | 校验 JWT claim，缺失即 403 |
| 六原语 | Contract / Entitlement / Billing / Journey / Fulfillment / Attribution&Split | 仅保留 healing 必需字段，不做保险双轨佣金 |
| 部署 | 单进程 `workers(1)`，本地 PostgreSQL 18 | 不做多副本 fanout、不做 AWS/Terraform |

## 2. 迁移清单（18 张表，`examples/healing_mvp/schema.sql`）

| 序 | 表 | 原语/职责 | 关键约束 |
|---|---|---|---|
| 001 | `system_tenant` | 租户主体 | `tenant_id`, `status` |
| 002 | `system_user` | 用户/顾问 | 敏感列 `password_hash` 由 FDE 排除 |
| 003 | `system_role` / `system_permission` | RBAC 权限字 | `perm_code` 唯一 |
| 004 | `life_industry_pack` | 行业包 Manifest | `pack_code`, `manifest_json`, `status` |
| 005 | `crm_customer` | 客户主体 | `tenant_id NOT NULL` |
| 006 | `marketing_lead` | 统一线索池 | `utm_source`, `score`, `stage` |
| 007 | `marketing_landing_page` | 免登录测评落地页 | `slug` 唯一 |
| 008 | `life_contract` | 合约主档 | 状态机 `draft→pending_sign→active→renewing→expired` |
| 009 | `life_entitlement` | 权益次数/周期 | `total_units`, `used_units`, `reset_cycle` |
| 010 | `life_billing_schedule` | 周期计费 | `amount_cents`, `due_at`, `status` |
| 011 | `life_journey_instance` | 旅程实例 | `stage`, `sop_task_json` |
| 012 | `life_fulfillment_event` | 履约/打卡/情绪追踪 | `event_type`, `evidence_json` |
| 013 | `life_attribution_split` | 归因与分润 | `beneficiary_id`, `rate_bps` |
| 014 | `healing_assessment` | 身心量表测评 | 风险分值、危机标记 |
| 015 | `healing_crisis_guard` | 危机干预护栏留痕 | `severity`, `decision`, `reviewer_id` |
| 016 | `ai_prompt_contract` | 行业合规提示词契约 | `pack_code`, `deny_topics_json` |
| 017 | `ai_conversation` | AI 对话会话 | `tenant_id`, `lead_id` |
| 018 | `gmodu_dead_letter` / `gmodu_outbox` | 框架事务事件 | 复用既有 `data.outbox` |

所有 `life_*` / `healing_*` / `crm_*` / `marketing_*` 表含 `tenant_id BIGINT NOT NULL` 与 `(tenant_id, ...)` 联合索引，满足 `b32` 租户谓词门禁。

## 3. 路由清单（32 条，按 app scope）

| Scope | 前缀 | 路由组 | 条数 | 鉴权 |
|---|---|---|---|---|
| `admin-api` | `/admin-api/life/*` | 合约/权益/账单/旅程/履约/分润 CRUD | 12 | JWT + 权限字 |
| `admin-api` | `/admin-api/healing/*` | 量表、危机干预审核、督导 | 4 | JWT + `healing:review` |
| `admin-api` | `/admin-api/packs/*` | 行业包 precheck / install / status | 3 | JWT + `pack:admin` |
| `app-api` | `/app-api/portal/:slug` | 免登录测评问卷提交 + UTM 归因 | 3 | public |
| `app-api` | `/app-api/healing/*` | 每日打卡、情绪追踪、里程碑 | 5 | JWT + 租户 scope |
| `app-api` | `/app-api/ai/*` | 方案书 / 文案生成（经 Guard） | 3 | JWT + `ai:generate` |
| `app-api` | `/app-api/ws/im` | 顾问-客户 WebSocket 会话 | 2 | WS ?v= + JWT |

## 4. P0/P1/P2/P3 分级改造与工作量

| 级别 | 改造项 | gmodu 文件 | 估算规模 | 并行性 |
|---|---|---|---|---|
| **P0-1** | sqlx 式查询/事务/分页/租户谓词抽象 | `src/data/sqlx.grace`、`tests/data_sqlx_tests.grace`、`examples/healing_mvp/schema.sql` | 3 文件 / 700–1,000 行 / 8–12 用例 / 1.5–2.5h | 独立 |
| **P0-2** | 多 app scope 路由分组 + 权限字/模块开关门禁 | `src/api/app_scope.grace`、`tests/api_app_scope_tests.grace` | 2 文件 / 450–650 行 / 6–9 用例 / 1–2h | 独立 |
| **P0-3** | Industry Pack Manifest 解析、precheck/install | `src/core/industry_pack.grace`、`tests/core_industry_pack_tests.grace`、`examples/healing_mvp/pack_healing.json` | 3 文件 / 550–800 行 / 6–10 用例 / 1–2h | 独立 |
| **P0-4** | LLM HTTP/SSE 客户端 + Fail-Closed Guard 接线 | `src/ai/llm_client.grace`、`tests/ai_llm_client_tests.grace` | 2 文件 / 350–550 行 / 4–7 用例 / 1–1.5h | 独立 |
| **P1** | 六原语业务模块、32 条路由、18 张迁移、Outbox 编排 | `examples/healing_mvp/*` | 12–18 文件 / 2,500–4,000 行 / 1–2 周 | P0 后 |
| **P2** | WS 线协议与多副本 fanout、RAG/知识库、cron/SOP | 扩展既有 `api.ws_hub`、`runtime.worker` | 2–3 周 | P1 后 |
| **P3** | 解除 `workers(1)`、MySQL/多数据库、云 KMS/HSM、多端前端 | 框架级重构 | 1.0 之后 | 路线图外 |

P0 合计：10 文件 / 约 2,050–3,000 行 / 24–38 用例，单人约 4.5–7.5 小时，swarm 并行可压缩。

## 5. P0 共享接口契约（swarm 分片边界）

所有新模块遵守 `core <- {api,data,runtime} <- ai <- cli` 分层矩阵；**禁止新增 `static mut`**（静态槽位保持 26），**禁止修改 `src/cli/*`、`src/runtime/guardrails.grace`、`tools/ci_check.sh`、`README.md`、`docs/*`**（由集成方统一接线）。

### 5.1 `src/data/sqlx.grace`（Agent A）

```grace
pub const ERR_INVALID_QUERY: str = "invalid_query"
pub const ERR_TENANT_MISSING: str = "tenant_missing"
pub const ERR_ROW_LIMIT: str = "row_limit_exceeded"

pub struct QuerySpec {
    pub table: str,
    pub columns: StrVec,      // 空 = "*"
    pub where_sql: str,       // 只允许 "col = $N" 与 AND，禁止原始拼接
    pub order_by: str,        // 可空；必须合法 ident + ASC/DESC
    pub limit: i64,           // 1..=200
    pub offset: i64,          // >= 0
}

pub struct PageResult {
    pub rows: postgres.PgRows,
    pub count_query: str,     // 供调用方执行 COUNT(*)
    pub sql: str,
}

pub fn build_select(take spec: QuerySpec, tenant_col: str) -> str
pub fn build_page(take spec: QuerySpec, tenant_col: str, tenant: str) -> PageResult
pub fn render_tenant_predicate(tenant_col: str, next_index: i64) -> str
pub fn validate_query_spec(spec: QuerySpec) -> str   // "" = ok
pub fn report_json(take res: PageResult) -> str
```
- 必须用 `$$N` 源码写法表示运行时 `$N`；`bind_*` 为 1-based。
- 标识符走 `data.repository.valid_ident` 白名单；生成 SQL 走 `data.check_sql.check_placeholder_balance`。
- 缺 `tenant` 或非法 `tenant_col` 直接 fail-closed（返回空结果/错误码），不得回退默认租户。
- 复用 `std.postgres.PgConn` / `PgRows`，能力行 `with net.Tcp`；不引入新全局槽位。

### 5.2 `src/api/app_scope.grace`（Agent B）

```grace
pub const SCOPE_ADMIN: str = "admin-api"
pub const SCOPE_APP: str = "app-api"
pub const SCOPE_PUBLIC: str = "public"

pub struct ScopeRoute {
    pub scope: str,
    pub method: str,
    pub path: str,           // 不含 scope 前缀的业务路径
    pub permission: str,
    pub public: bool,
}

pub struct ScopeTable {
    pub routes: Vec[ScopeRoute],
    pub findings: StrVec,
}

pub fn valid_scope(scope: str) -> bool
pub fn full_path(scope: str, path: str) -> str       // "/admin-api" + path
pub fn add_route(mut table: ScopeTable, take r: ScopeRoute) -> ScopeTable
pub fn validate_scopes(table: ScopeTable) -> StrVec  // 重复 method+path、越权 public、非法 scope
pub fn enabled_for_flags(scope: str, take flags: StrVec) -> bool
pub fn report_json(take table: ScopeTable) -> str
```
- 纯值结构，无 `static mut`，无 `RouteSpec` 依赖（避免与 `api.router` 耦合）。
- `public=true` 的路由不得声明 `permission`；`scope=SCOPE_PUBLIC` 只允许 public。
- 只 import `std.*`，能力行不要求 `net.Tcp`。

### 5.3 `src/core/industry_pack.grace`（Agent C）

```grace
pub struct PackManifest {
    pub code: str,               // 如 "healing"
    pub version: str,
    pub name: str,
    pub module_flags: StrVec,
    pub vocab_keys: StrVec,
    pub deny_topics: StrVec,
    pub required_tables: StrVec,
    pub raw_json: str,
}

pub struct PrecheckReport {
    pub ok: bool,
    pub missing_tables: StrVec,
    pub missing_flags: StrVec,
    pub findings: StrVec,
}

pub fn valid_pack_code(code: str) -> bool
pub fn parse_manifest(raw: str) -> PackManifest   // 解析失败返回 ok=false 等价的空 manifest
pub fn precheck(take manifest: PackManifest, take existing_tables: StrVec, take active_flags: StrVec) -> PrecheckReport
pub fn install_plan(take manifest: PackManifest, take report: PrecheckReport) -> str
pub fn report_json(take report: PrecheckReport) -> str
```
- 位于 `core` 层：只 import `std.*`（`std.json.{JsonDoc}`、`std.str`），禁止导入 `api`/`data`/`ai`。
- `parse_manifest` 必须 fail-closed：JSON 非法、缺 `code`/`version`/`module_flags` 时返回空 `code`，`precheck` 直接不通过。
- 必须校验 `vocab_keys` 与 `deny_topics` 非空（healing 危机干预护栏）。

### 5.4 `src/ai/llm_client.grace`（Agent D）

```grace
pub const ERR_HTTP: str = "llm_http_error"
pub const ERR_GUARD_DENY: str = "llm_guard_deny"
pub const ERR_EMPTY: str = "llm_empty_response"

pub struct LlmRequest {
    pub model: str,
    pub system: str,
    pub prompt: str,
    pub max_tokens: i64,
    pub temperature_x100: i64,  // 0..200
}

pub struct LlmResponse {
    pub ok: bool,
    pub text: str,
    pub code: str,
    pub status: i64,
}

pub fn valid_model(model: str) -> bool
pub fn build_request_body(take req: LlmRequest) -> str   // OpenAI-compatible JSON
pub fn parse_response_body(raw: str) -> LlmResponse
pub fn guard_prompt(take req: LlmRequest, take deny_topics: StrVec) -> LlmResponse
pub fn send_http(mut conn: net.TcpStream, take req: LlmRequest, take api_key: str) -> LlmResponse with net.Tcp
pub fn report_json(take res: LlmResponse) -> str
```
- `ai` 层可 import `core`、`data`、`runtime` 与 `std.*`；不得 import `api`。
- `guard_prompt` 走 fail-closed：命中任意 `deny_topics`（不区分大小写）或空 prompt 直接 `ERR_GUARD_DENY`，不发起网络请求。
- `build_request_body` 用 `std.json.JsonBuilder` 正确转义；`send_http` 写 HTTP/1.1 POST + `Authorization: Bearer`，读响应并交给 `parse_response_body`，连接/解析失败均返回 `ERR_HTTP`，不 panic。

## 6. 验收方式

P0 四片全部完成后，由集成方统一：
1. `grace check` 全部新文件，`grace test --checked-arith` 全部新测试。
2. `gmodu doctor / harden / check-sql / audit-rules` 0 findings。
3. `./tools/ci_check.sh` 全绿（含 `examples/healing_mvp.grace -- --self-test` 新增项）。
4. 本地 PG 18.7 联调：`GMODU_PG_DSN=... grace run --checked-arith examples/healing_mvp.grace -- --self-test --pg`。

## 7. 落地状态

- **P0 已交付**：4 个框架模块 + 4 组单元测试（37 用例），全部离线通过；新增 0 个 `static mut`（静态槽位保持 26）。
- **P1 最小闭环已交付**：`examples/healing_mvp.grace`（433 行）、`examples/healing_mvp/schema.sql`（20 表）、`examples/healing_mvp/pack_healing.json`；32 条 scope 路由、manifest precheck、sqlx 分页 fail-closed、LLM Guard 与 HTTP 预检/端到端均通过；本地 PG 18.7 租户隔离通过；已纳入 `tools/ci_check.sh`。
- **P2/P3 未执行**：属于 2–3 周以上业务与框架级工程（六原语全套服务、WS 线协议、外部集成、解除 `workers(1)`），按分级留待后续阶段。
