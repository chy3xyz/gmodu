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
- **P2 框架层已交付（见第 8 节）**：4 个模块 + 34 用例，已接入 `examples/healing_mvp.grace --self-test`；完整六原语业务服务、WS protobuf/GOB 与真实外部网络 I/O 留待后续。
- **P3 未执行**：解除 `workers(1)`、MySQL/多驱动、多端前端词表覆写属于更大规模工程。

## 8. P2 框架层分级改造与共享契约

P2 聚焦可离线验证、可 fail-closed 门禁化的四项框架能力；完整外部网络 I/O 与业务服务编排留待 P2 后续阶段。所有分片遵守 `core <- {api,data,runtime} <- ai <- cli`，**禁止新增 `static mut`**，**禁止修改 `src/cli/*`、`src/runtime/guardrails.grace`、`tools/ci_check.sh`、`README.md`、`docs/*`**（由集成方统一接线）。

| 级别 | 模块 | 文件所有权 | 估算规模 |
|---|---|---|---|
| P2-1 | cron / SOP 调度状态机 | `src/runtime/cron.grace`、`tests/runtime_cron_tests.grace` | 2 文件 / 300–450 行 / 6–9 用例 |
| P2-2 | 租户隔离知识库 / RAG 检索 | `src/data/rag.grace`、`tests/data_rag_tests.grace` | 2 文件 / 300–450 行 / 6–9 用例 |
| P2-3 | WS 线协议与跨副本 fanout envelope | `src/api/ws_protocol.grace`、`tests/api_ws_protocol_tests.grace` | 2 文件 / 280–420 行 / 6–9 用例 |
| P2-4 | 外部集成 fail-closed 请求与签名计划 | `src/ai/external_adapter.grace`、`tests/ai_external_adapter_tests.grace` | 2 文件 / 350–500 行 / 6–9 用例 |

### 8.1 `src/runtime/cron.grace`（P2-1）

```grace
pub const ERR_INVALID_SCHEDULE: str = "invalid_schedule"
pub const ERR_QUEUE_FULL: str = "cron_queue_full"
pub const MAX_TASKS: i64 = 128

pub struct CronTask { pub id: str, pub tenant: str, pub kind: str,
    pub interval_sec: i64, pub next_due: i64, pub payload_json: str, pub enabled: bool }
pub struct CronScheduler { pub tasks: Vec[CronTask], pub findings: StrVec,
    pub ticks: i64, pub fired: i64 }
pub struct DueEvent { pub task_id: str, pub tenant: str, pub kind: str,
    pub payload_json: str, pub due_at: i64 }

pub fn valid_kind(kind: str) -> bool
pub fn add_task(mut sched: CronScheduler, take task: CronTask) -> CronScheduler
pub fn due_at(sched: CronScheduler, now_sec: i64) -> Vec[DueEvent]
pub fn tick(mut sched: CronScheduler, now_sec: i64) -> CronScheduler
pub fn pause_task(mut sched: CronScheduler, take id: str) -> CronScheduler
pub fn report_json(sched: CronScheduler) -> str
```
- `kind` 仅允许 `sop_step` / `renewal_reminder` / `assessment_followup`；`interval_sec >= 60`；`tenant` 非空；`id` 合法 ident。
- 队列满 / 重复 id / 非法任务即 fail-closed（记录 `fatal|cron_*` finding，不加入）；`tick` 只推进到期且 enabled 的任务并按 `interval_sec` 重算 `next_due`，不丢事件、不重复触发。
- `runtime` 层只 import `core` 与 `std.*`；纯值，无 `static mut`。

### 8.2 `src/data/rag.grace`（P2-2）

```grace
pub const MAX_CHUNK_CHARS: i64 = 1200
pub const MAX_RESULTS: i64 = 20

pub struct DocChunk { pub id: str, pub tenant: str, pub doc_key: str,
    pub text: str, pub metadata_json: str }
pub struct RagHit { pub chunk_id: str, pub doc_key: str,
    pub score_x100: i64, pub text: str }
pub struct RagIndex { pub chunks: Vec[DocChunk], pub findings: StrVec }

pub fn chunk_text(take text: str, max_chars: i64) -> StrVec
pub fn tokenize(take text: str) -> StrVec
pub fn add_chunk(mut idx: RagIndex, take chunk: DocChunk) -> RagIndex
pub fn search(idx: RagIndex, tenant: str, take query: str, limit: i64) -> Vec[RagHit]
pub fn report_json(idx: RagIndex) -> str
```
- `search` 强制 tenant 相等过滤，缺 tenant / limit 越界 / query 空一律返回空结果（fail-closed）；评分用整数词频与查询覆盖率（0..10000 的 `score_x100`），按分数降序，稳定 tie-break。
- `chunk_text` 按 `max_chars` 切分（1..=MAX_CHUNK_CHARS），不破坏 UTF-8 字符边界（按字节安全或按 ASCII 边界）；不得拼接 SQL。
- `data` 层只 import `core`、`data.*` 与 `std.*`；纯值，无 `static mut`。

### 8.3 `src/api/ws_protocol.grace`（P2-3）

```grace
pub const FRAME_JSON: str = "json"
pub const FRAME_BINARY: str = "binary"
pub const FRAME_PING: str = "ping"
pub const FRAME_PONG: str = "pong"
pub const MAX_ENVELOPE: i64 = 8192

pub struct WsEnvelope { pub v: str, pub tenant: str, pub kind: str,
    pub scope: str, pub room: str, pub payload: str, pub seq: i64 }

pub fn valid_room(room: str) -> bool
pub fn encode_envelope(take env: WsEnvelope) -> str
pub fn decode_envelope(raw: str) -> WsEnvelope
pub fn cluster_payload(take env: WsEnvelope) -> str
pub fn report_json(take env: WsEnvelope) -> str
```
- `encode_envelope` 输出规范 JSON；`decode_envelope` 严格校验 `v="1"`、kind 白名单、scope 白名单、`valid_room`、tenant 非空、长度 `<= MAX_ENVELOPE`；任何失败返回 `v=""` 的 fail-closed envelope。
- `cluster_payload` 输出适合 `data.pg_events.publish` 的紧凑字符串（长度受限、无换行/控制字符）；**不 import `data.pg_events`**（api→data 分层违规），由调用方接线跨副本 fanout。
- `api` 层只 import `core`、`api.*` 与 `std.*`；纯值，无 `static mut`。

### 8.4 `src/ai/external_adapter.grace`（P2-4）

```grace
pub const ADAPTER_S3: str = "s3"
pub const ADAPTER_SES: str = "ses"
pub const ADAPTER_STRIPE: str = "stripe"
pub const ADAPTER_SFTP_FIN: str = "sftp_fin"
pub const ADAPTER_WECHAT: str = "wechat"

pub struct AdapterRequest { pub adapter: str, pub method: str, pub host: str,
    pub path: str, pub body: str, pub idempotency_key: str }
pub struct AdapterPlan { pub ok: bool, pub method: str, pub path: str,
    pub target: str, pub headers_json: str, pub body: str, pub code: str }

pub fn valid_adapter(name: str) -> bool
pub fn sign_aws_v4(take req: AdapterRequest, take secret_key: str,
    region: str, service: str, now_sec: i64) -> AdapterPlan
pub fn sign_webhook(raw_body: str, take secret: str, signature: str) -> bool
pub fn build_plan(take req: AdapterRequest, take secret: str,
    region: str, now_sec: i64) -> AdapterPlan
pub fn report_json(take plan: AdapterPlan) -> str
```
- 这是 **fail-closed 请求与签名计划层**，不直接发网络请求；实际 TCP 发送由调用方按 plan 执行。
- `sign_aws_v4` 使用 `std.crypto` 的 SHA-256 / HMAC-SHA256 生成 AWS SigV4 规范请求与 `Authorization` 头；`build_plan` 按 adapter 分派（s3/ses → SigV4，stripe/wechat/sftp_fin → Bearer/签名计划或拒绝未实现模式），非法 adapter/host/path/method 一律 `ok=false`。
- `sign_webhook` 恒定时间比较 HMAC-SHA256 签名，缺 secret 或空签名返回 false。
- `report_json` **绝不泄露 secret_key / secret / Authorization 原始值**；仅输出 adapter、method、target、code 与布尔摘要。
- `ai` 层可 import `core`/`data`/`runtime` 与 `std.*`，不得 import `api`；纯值，无 `static mut`。

### 8.5 P2 落地状态

- 4 个模块全部交付并通过离线单元测试（8 + 8 + 9 + 9 = 34 用例），0 新增 `static mut`（静态槽位保持 26）；已接入 `examples/healing_mvp.grace --self-test`（602 行），离线与本地 PostgreSQL 18.7 联调通过。
- `api.ws_protocol.MAX_ENVELOPE = 8192`，而 `data.pg_events.publish` 通道载荷上限为 8000 字节；调用方通过 `pg_events` 做跨副本 fanout 时须把 envelope 限制在 8000 字节内。
- `ai.external_adapter` 只产出签名/请求计划，不发起网络 I/O；`sftp_fin` 以 `unsupported_transport` fail-closed。AWS SigV4 的 `Credential=` 使用固定非密钥标签 `AWS_CREDENTIAL_LABEL="GMODU"`（接口未传 `access_key_id`）。

## 9. P2.5 业务闭环与线协议/执行器分级改造与共享契约

P2 交付的是「框架门禁」，尚缺四项把门禁接到实际业务的能力：六原语业务状态机、WS 二进制线协议、外部集成真实 HTTP 执行、跨副本 fanout 投递状态机。P2.5 按四个独立分片并行实施，全部离线可验证、fail-closed，**禁止新增 `static mut`**（静态槽位保持 26），**禁止修改 `src/cli/*`、`src/runtime/guardrails.grace`、`tools/ci_check.sh`、`README.md`、`docs/*`、`examples/*`**（由集成方统一接线）。

| 级别 | 模块 | 文件所有权 | 估算规模 |
|---|---|---|---|
| P2.5-1 | 六原语业务状态机与不变量 | `src/core/life_primitives.grace`、`tests/core_life_primitives_tests.grace` | 2 文件 / 450–650 行 / 8–12 用例 |
| P2.5-2 | WS 二进制帧编解码（protobuf-like / GOB-lite 子集） | `src/api/ws_binary.grace`、`tests/api_ws_binary_tests.grace` | 2 文件 / 300–450 行 / 8–10 用例 |
| P2.5-3 | 外部适配器 HTTP 执行器 | `src/ai/adapter_executor.grace`、`tests/ai_adapter_executor_tests.grace` | 2 文件 / 300–450 行 / 6–9 用例 |
| P2.5-4 | 跨副本 fanout 投递状态机 | `src/runtime/fanout_driver.grace`、`tests/runtime_fanout_driver_tests.grace` | 2 文件 / 300–450 行 / 7–10 用例 |

### 9.1 `src/core/life_primitives.grace`（P2.5-1）

```grace
pub const CONTRACT_DRAFT: str = "draft"
pub const CONTRACT_PENDING_SIGN: str = "pending_sign"
pub const CONTRACT_ACTIVE: str = "active"
pub const CONTRACT_RENEWING: str = "renewing"
pub const CONTRACT_EXPIRED: str = "expired"

pub struct ContractState { pub id: str, pub tenant: str, pub status: str,
    pub revision: i64, pub findings: StrVec }
pub struct EntitlementState { pub id: str, pub tenant: str, pub total_units: i64,
    pub used_units: i64, pub reset_cycle: str, pub findings: StrVec }
pub struct BillingState { pub id: str, pub tenant: str, pub amount_cents: i64,
    pub status: str, pub due_at: i64, pub findings: StrVec }
pub struct JourneyState { pub id: str, pub tenant: str, pub stage: str,
    pub sop_step: i64, pub findings: StrVec }
pub struct FulfillmentState { pub id: str, pub tenant: str, pub event_type: str,
    pub evidence_json: str, pub crisis_flag: bool, pub findings: StrVec }
pub struct SplitLeg { pub beneficiary_id: str, pub rate_bps: i64 }
pub struct AttributionState { pub id: str, pub tenant: str, pub legs: Vec[SplitLeg],
    pub findings: StrVec }

pub fn valid_tenant(tenant: str) -> bool
pub fn transition_contract(mut st: ContractState, take next: str) -> ContractState
pub fn consume_entitlement(mut st: EntitlementState, units: i64) -> EntitlementState
pub fn mark_billing(mut st: BillingState, take next: str, now_sec: i64) -> BillingState
pub fn advance_journey(mut st: JourneyState, take next: str) -> JourneyState
pub fn record_fulfillment(mut st: FulfillmentState, take event_type: str, take evidence: str, crisis_flag: bool) -> FulfillmentState
pub fn add_split_leg(mut st: AttributionState, take leg: SplitLeg) -> AttributionState
pub fn report_json(take st: ContractState) -> str
```
- `core` 层只 import `std.*`；纯值，无 `static mut`，无 SQL。
- 任何非法 tenant、非法状态迁移、超额扣减、重复受益人、`rate_bps` 合计超过 10000 或负数，一律记录 `fatal|...` finding 并保持状态不变（fail-closed），不抛异常。
- `record_fulfillment` 对危机事件设 `crisis_flag=true` 并要求非空 `evidence_json`；`report_json` 不输出证据正文。

### 9.2 `src/api/ws_binary.grace`（P2.5-2）

```grace
pub const MAGIC: i64 = 0x474D4455 // "GMDU"
pub const VERSION: i64 = 1
pub const FRAME_ENVELOPE: i64 = 1
pub const FRAME_ACK: i64 = 2
pub const MAX_FRAME_LEN: i64 = 8000

pub struct BinaryFrame { pub kind: i64, pub seq: i64, pub tenant: str,
    pub room: str, pub payload: str, pub findings: StrVec }

pub fn encode_frame(take frame: BinaryFrame) -> Vec[u8]
pub fn decode_frame(raw: Vec[u8]) -> BinaryFrame
pub fn envelope_to_frame(take env: ws_protocol.WsEnvelope) -> BinaryFrame
pub fn frame_to_envelope(take frame: BinaryFrame) -> ws_protocol.WsEnvelope
pub fn report_json(take frame: BinaryFrame) -> str
```
- `api` 层只 import `core`、`api.*`、`std.*`；纯值，无 `static mut`，无 `net.Tcp`。
- 这是显式标注的 **protobuf-like varint + GOB-lite 类型标签子集**，不冒充完整 protobuf/GOB 运行时；格式：magic(4B LE) + version(varint) + kind(varint) + seq(varint) + length-prefixed UTF-8 字段（tenant/room/payload）+ CRC32。
- 任何 magic/version/kind/长度/UTF-8/CRC 错误或超 `MAX_FRAME_LEN` 都返回带 `fatal|ws_binary_*` finding 的空 frame（fail-closed）；编码端同样拒绝超限与非法字段。
- `frame_to_envelope` 必须满足 `api.ws_protocol.decode_envelope` 的全部约束（v="1"、room 白名单、长度 <= MAX_ENVELOPE）。

### 9.3 `src/ai/adapter_executor.grace`（P2.5-3）

```grace
pub const ERR_PLAN: str = "adapter_invalid_plan"
pub const ERR_TARGET: str = "adapter_invalid_target"
pub const ERR_IO: str = "adapter_io_error"
pub const ERR_STATUS: str = "adapter_http_status"
pub const ERR_TRUNCATED: str = "adapter_response_truncated"
pub const MAX_RESPONSE_BYTES: i64 = 65536

pub struct ExecResult { pub ok: bool, pub status: i64, pub body: str,
    pub code: str, pub attempts: i64 }
pub struct ExecPolicy { pub timeout_ms: i64, pub max_attempts: i64,
    pub allowed_hosts: StrVec, pub allow_insecure_http: bool }

pub fn valid_policy(policy: ExecPolicy) -> bool
pub fn parse_target(target: str) -> str        // "" = invalid; otherwise "<host>:<port>"
pub fn execute_plan(mut conn: net.TcpStream, take plan: external_adapter.AdapterPlan,
    policy: ExecPolicy) -> ExecResult with net.Tcp
pub fn report_json(take res: ExecResult) -> str
```
- `ai` 层可 import `core`/`data`/`runtime`/`ai.*`/`std.*`，不得 import `api`；无新增 `static mut`。
- `execute_plan` 只接受 `plan.ok=true` 且 `parse_target` 合法、host 命中 `allowed_hosts` 的计划；重定向（3xx）一律拒绝；请求头只从 `plan.headers_json` 白名单透传，不拼接原始 secret。
- 使用 `conn.set_timeout_ms(...)` 设置超时，最多 `max_attempts`（1..3）次；响应超过 `MAX_RESPONSE_BYTES` 返回 `ERR_TRUNCATED`，不读取后续数据；`report_json` 不泄露 body、secret 或 Authorization。

### 9.4 `src/runtime/fanout_driver.grace`（P2.5-4）

```grace
pub const MAX_PAYLOAD: i64 = 8000   // 与 data.pg_events.publish 上限一致
pub const MAX_SEEN: i64 = 256

pub struct Subscription { pub tenant: str, pub room: str, pub peer_id: str }
pub struct Delivery { pub peer_id: str, pub tenant: str, pub room: str,
    pub payload: str, pub seq: i64 }
pub struct FanoutState { pub subs: Vec[Subscription],
    pub seen_ids: StrVec, pub deliveries: Vec[Delivery],
    pub findings: StrVec, pub dropped: i64 }

pub fn add_sub(mut st: FanoutState, take sub: Subscription) -> FanoutState
pub fn remove_sub(mut st: FanoutState, take peer_id: str) -> FanoutState
pub fn dispatch(mut st: FanoutState, take event_id: str, take tenant: str,
    take room: str, take payload: str, seq: i64) -> FanoutState
pub fn report_json(st: FanoutState) -> str
```
- `runtime` 层只 import `core` 与 `std.*`；纯值，无 `static mut`，不导 `api`/`data`。
- `dispatch` 仅向 tenant+room 精确匹配的订阅者投递；`event_id` 重复或空、payload 超 `MAX_PAYLOAD`、非法 tenant/room 时 fail-closed（计入 `dropped` 或 finding），不回退广播；seen 窗口有界（超过 `MAX_SEEN` 时按 FIFO 淘汰最旧）。
- `report_json` 输出订阅数、投递数、dropped、findings 计数，不输出 payload 正文。

### 9.5 P2.5 落地状态与验收结果

- **四个分片全部交付**：`core.life_primitives`（503 行 / 12 用例）、`api.ws_binary`（472 行 / 10 用例）、`ai.adapter_executor`（532 行 / 8 用例）、`runtime.fanout_driver`（278 行 / 9 用例），合计 39 个新增离线用例；0 新增 `static mut`（静态槽位保持 26）。
- **接线完成**：`examples/healing_mvp.grace --self-test` 新增 `P2.5 gates passed: life-primitives/ws-binary/executor/fanout`；执行器以本地环回 TCP 验证真实 HTTP/1.1 请求与脱敏报告，不访问外网。
- **PG 联调扩展**：`pg_check` 增加 `gmodu_healing_life_test` 表，验证六原语状态字符串在 `tenant_id=1/2` 下的事务原子回滚与提交后租户精确读取。
- **全量验收**：`./tools/ci_check.sh` EXIT=0（46 测试文件 / 0 failed；doctor 74 文件 / harden 125 文件 / check-sql 79 文件 / audit-rules 77 文件均 0 findings）；本地 PostgreSQL 18.7 `--self-test --pg` 通过。
- **上游编译器适配**：Grace `upstream/master`（`2be0a9e`，v0.5.7+ 含加固 #70）引入 `static_mut_data_race` / `captured_mut_data_race` 与 `H2ServerReq` 新字段；gmodu CI 默认工具链已切至 `egoist/grace` `master`，并在 `tools/ci_check.sh` 中以 fail-closed 探针强制 `--checked-arith` / `--strict-ffi` / `static_mut_data_race`。`examples/pg_ws_matrix.grace` 改用 `move ||` + `Shared[Channel[WsServeStats]]` 消除 5 个跨线程 `static mut`，`tests/api_grpc_server_tests.grace` 补齐 `reject_status`/`end_stream`。
- **边界**：`api.ws_binary` 是显式标注的 protobuf-like varint + GOB-lite 类型标签子集，非完整 protobuf/GOB；`ai.adapter_executor` 无 TLS 客户端，明文 HTTP 仅限 `127.0.0.1` 可信代理/自测；跨副本 fanout 仍由调用方把 `fanout_driver` 接到 `pg_events` 与 `ws_hub`。

## 10. P2.6 业务服务编排与最新 Grace 竞态治理共享契约

目标：基于最新 `Grace upstream/master`（`2be0a9e`，含 `static_mut_data_race` / `captured_mut_data_race`），把 P2.5 的四个独立模块串成可验收的业务服务、帧分发、PG 查询计划与源码级竞态治理。四片遵守 `core <- {api,data,runtime} <- ai <- cli`，**禁止新增 `static mut`**，**禁止修改 `src/cli/*`、`src/runtime/guardrails.grace`、`tools/ci_check.sh`、`README.md`、`docs/*`、`examples/*`**（由集成方统一接线）。

| 级别 | 模块 | 文件所有权 | 估算规模 |
|---|---|---|---|
| P2.6-1 | 六原语业务服务编排 | `src/core/life_service.grace`、`tests/core_life_service_tests.grace` | 2 文件 / 400–600 行 / 8–11 用例 |
| P2.6-2 | WS 二进制帧业务分发 | `src/api/ws_frame_rpc.grace`、`tests/api_ws_frame_rpc_tests.grace` | 2 文件 / 240–380 行 / 7–9 用例 |
| P2.6-3 | 六原语租户 SQL 计划 | `src/data/pg_life_store.grace`、`tests/data_pg_life_store_tests.grace` | 2 文件 / 280–420 行 / 7–10 用例 |
| P2.6-4 | 最新 Grace 竞态治理审计 | `src/runtime/race_governance.grace`、`tests/runtime_race_governance_tests.grace` | 2 文件 / 260–400 行 / 7–10 用例 |

### 10.1 `src/core/life_service.grace`（P2.6-1）

```grace
pub const ERR_TENANT_MISMATCH: str = "tenant_mismatch"
pub const ERR_CRISIS_BLOCK: str = "crisis_block"
pub const ERR_DUPLICATE_EVENT: str = "duplicate_event"

pub struct ServiceInput {
    pub tenant: str, pub event_key: str, pub actor_id: str, pub payload_json: str,
}
pub struct ServiceState {
    pub tenant: str, pub contract: ContractState, pub entitlement: EntitlementState,
    pub billing: BillingState, pub journey: JourneyState, pub fulfillment: FulfillmentState,
    pub attribution: AttributionState, pub seen_keys: StrVec,
    pub findings: StrVec, pub processed: i64,
}

pub fn new_state(tenant: str) -> ServiceState
pub fn apply_lead(take st: ServiceState, take in: ServiceInput) -> ServiceState
pub fn apply_assessment(take st: ServiceState, take in: ServiceInput,
    risk_score: i64, crisis: bool) -> ServiceState
pub fn activate_contract(take st: ServiceState, take in: ServiceInput) -> ServiceState
pub fn consume_session(take st: ServiceState, take in: ServiceInput, units: i64) -> ServiceState
pub fn settle_billing(take st: ServiceState, take in: ServiceInput, now_sec: i64) -> ServiceState
pub fn report_json(take st: ServiceState) -> str
```
- `core` 层只 import `core`/`core.life_primitives`/`std.*`；纯值，无 `static mut`，无 SQL、无网络。
- 每条操作先校验 `in.tenant == st.tenant` 与 `event_key` 非空且未重复（幂等），否则记 `fatal|life_service_*` finding 并保持状态不变。
- `apply_assessment` 的 `risk_score` 限 `0..100`；`crisis=true` 或 `risk_score >= 80` 时触发 `ERR_CRISIS_BLOCK` 记录危机履约事件并阻断 `activate_contract`（后续激活必须 fail-closed）。
- `activate_contract` 走 `transition_contract(draft→pending_sign→active)` 与 `consume_session` 走 `consume_entitlement`；`settle_billing` 走 `mark_billing(due→paid)`。
- `report_json` 输出合法 JSON 摘要（tenant/processed/status/entitlement/billing/findings 数），**绝不输出** `payload_json` 与 `evidence_json`。

### 10.2 `src/api/ws_frame_rpc.grace`（P2.6-2）

```grace
pub const OP_ACK: i64 = 1
pub const OP_FANOUT: i64 = 1001
pub const OP_STATUS: i64 = 1002
pub const MAX_REPLY_LEN: i64 = 4000

pub struct FrameAction {
    pub kind: str, pub tenant: str, pub room: str,
    pub reply: str, pub broadcast: bool, pub findings: StrVec,
}

pub fn dispatch_frame(take frame: ws_binary.BinaryFrame) -> FrameAction
pub fn encode_ack(take frame: ws_binary.BinaryFrame, take text: str) -> Vec[u8]
pub fn report_json(take action: FrameAction) -> str
```
- `api` 层只 import `core`/`api.*`/`std.*`；纯值，无 `static mut`，无 `net.Tcp`。
- `dispatch_frame` 先按 `frame.findings` 与 `api.ws_binary` 字段规则 fail-closed；`OP_ACK` 只回单播 ack（`broadcast=false`），`OP_FANOUT` 允许在合法 tenant/room 内广播（`broadcast=true`），`OP_STATUS` 返回状态摘要；未知 kind 一律 `kind=""` + finding。
- 单播/广播都必须精确 tenant+room，禁止通配符或跨租户；`reply` 超 `MAX_REPLY_LEN` 即拒绝。
- `encode_ack` 用 `ws_binary.encode_frame` 产出 `FRAME_ACK`；`report_json` 不输出 `reply` 正文。

### 10.3 `src/data/pg_life_store.grace`（P2.6-3）

```grace
pub const TABLE_CONTRACT: str = "life_contract"
pub const TABLE_ENTITLEMENT: str = "life_entitlement"
pub const TABLE_BILLING: str = "life_billing_schedule"
pub const TABLE_JOURNEY: str = "life_journey_instance"
pub const TABLE_FULFILLMENT: str = "life_fulfillment_event"
pub const TABLE_SPLIT: str = "life_attribution_split"

pub struct LifeQueryPlan {
    pub ok: bool, pub table: str, pub tenant_col: str,
    pub select_sql: str, pub count_sql: str, pub update_sql: str, pub code: str,
}

pub fn valid_life_table(table: str) -> bool
pub fn plan_for(table: str, tenant_col: str, tenant: str, update_col: str) -> LifeQueryPlan
pub fn report_json(take plan: LifeQueryPlan) -> str
```
- `data` 层只 import `core`/`data.*`/`std.*`；纯值，无 `static mut`，无 `with net.Tcp`。
- 表名严格限于 6 个常量，列标识符走 `data.repository.valid_ident` 白名单，`tenant` 非空且长度有界；缺租户、非法表名/列名直接 `ok=false`，绝不回退默认租户。
- 生成的 `select_sql` / `count_sql` / `update_sql` 必须使用运行时 `$1..$N`（源码写 `$$1..$$N`）且 WHERE 含 `tenant_col = $$1`，通过 `data.check_sql.check_placeholder_balance`；`update_sql` 允许更新 `status` / `updated_at` 等白名单列。
- `report_json` 输出合法 JSON 摘要（ok/table/tenant_col/code），不含 tenant 值或 SQL 全文。

### 10.4 `src/runtime/race_governance.grace`（P2.6-4）

```grace
pub const ERR_THREAD_STATIC: str = "race_thread_static_mut"
pub const ERR_THREAD_CAPTURE: str = "race_thread_captured_mut"
pub const ERR_UNSAFE_SHARED: str = "race_unsafe_shared"

pub struct RaceFinding { pub file: str, pub line: i64, pub code: str, pub detail: str }
pub struct RaceReport { pub files: i64, pub statics: i64,
    pub findings: Vec[RaceFinding], pub safe_wrappers: i64 }

pub fn audit_source(path: str, source: str) -> RaceReport
pub fn report_json(take rep: RaceReport) -> str
```
- `runtime` 层只 import `core` 与 `std.*`；纯值，无 `static mut`。
- 按最新 Grace `2be0a9e` 的两个诊断建模：扫描 `static mut <name>` 与 `thread.spawn` / `TaskScope.spawn` 组合报 `ERR_THREAD_STATIC`；扫描多线程 spawn 闭包中未同步的可变外层捕获报 `ERR_THREAD_CAPTURE`。
- 识别安全同步模式：`std.sync` 的 `Shared` / `Mutex` / `RwLock` / `Atomic` / `Channel` 与 `with_lock` / `read` / `write` 包裹，计入 `safe_wrappers`，不误报；`move ||` 转移所有权视为安全。
- `report_json` 输出合法 JSON 摘要（files/statics/safe_wrappers/findings 数与 code 列表），不含源码行正文。

### 10.5 P2.6 落地状态与验收结果

- **四个分片全部交付**：`core.life_service`（414 行 / 10 用例）、`api.ws_frame_rpc`（230 行 / 9 用例）、`data.pg_life_store`（157 行 / 9 用例）、`runtime.race_governance`（250 行 / 10 用例），合计 38 个新增离线用例；0 新增 `static mut`（静态槽位保持 26）。
- **集成完成**：`examples/healing_mvp.grace --self-test` 新增 `P2.6 gates passed: life-service/ws-frame-rpc/pg-life-plan/race-governance`；`src/cli/gmodu.grace` 的 `ci` 报告新增第 7 道 `race` 门禁（全仓源码级竞态治理，0 findings）。
- **最新 Grace 工具链**：`.github/workflows/ci.yml` 默认切换 `egoist/grace` `master`（`2be0a9e`），`tools/ci_check.sh` 增加 `--strict-ffi` 与 `static_mut_data_race` fail-closed 探针；README / ARCHITECTURE / ROUTE_TABLE 同步版本边界。
- **全量验收**：在最新 Grace 下 `./tools/ci_check.sh` EXIT=0（50 测试文件 / 343 用例；doctor 78 文件、harden 133 文件、check-sql 83 文件、audit-rules 81 文件、race-governance 133 文件均 0 findings）；本地 PostgreSQL 18.7 `--self-test --pg` 通过。
- **边界**：`race_governance` 是源码级治理模型，不能替代编译器的 `static_mut_data_race` / `captured_mut_data_race` 证明；`pg_life_store` 仅生成参数化 SQL 计划，真实表连接与业务 CRUD 路由仍待后续。

---

## 11. P2.7: 32 路由真实业务分发闭环（swarm 分片契约）

目标：把 `examples/healing_mvp.grace` 中 32 条 scope 路由从 `h_ok` 占位升级为真实业务分发，覆盖运行时路由匹配/鉴权、六原语业务编排、PG 参数化执行与 HTTP 请求桥接。四片按文件所有权并行，0 新增 `static mut`（静态槽位保持 26），全部使用最新 Grace `upstream/master`（`2be0a9e`，`build/grace` 0.5.7）。

### 11.1 `src/api/scope_dispatcher.grace`（P2.7-1）

```grace
pub const ERR_NO_ROUTE: str = "scope_no_route"
pub const ERR_FORBIDDEN: str = "scope_forbidden"

pub struct RouteMatch {
    pub ok: bool, pub scope: str, pub method: str, pub path: str,
    pub permission: str, pub public: bool, pub slug: str, pub resource_id: str,
    pub route_index: i64, pub code: str, pub findings: StrVec,
}
pub fn match_route(t: ScopeTable, method: str, full_path: str) -> RouteMatch
pub fn authorize(m: RouteMatch, take permissions: StrVec, take flags: StrVec) -> RouteMatch
pub fn report_json(take m: RouteMatch) -> str
```
- `api` 层只 import `core`/`api.*`/`std.*`；纯值，无 `static mut`，无 `net.Tcp`。
- `match_route`：对每个 `ScopeRoute` 计算 `app_scope.full_path(r.scope, r.path)`，先精确匹配，再对路径中含 `:slug` / `:id` 的段做**单段字面对齐**（参数段只接受 `[a-zA-Z0-9_-]` 长度 1..64），填入 `slug`/`resource_id`；禁止 `*` 通配与跨 scope 命中；无匹配 → `ok=false, code=ERR_NO_ROUTE` + `fatal|scope_*` finding。
- `authorize`：public 路由免权限但不得与非空 `permission` 并存；非 public 路由必须 `permissions` 命中 `m.permission` 且 `app_scope.enabled_for_flags(m.scope, flags)` 为真，否则 `ok=false, code=ERR_FORBIDDEN`；失败不修改授权前字段。
- `report_json` 输出合法 JSON 摘要，不含 body/secret。

### 11.2 `src/cli/healing_app.grace`（P2.7-2）

```grace
pub const ERR_TENANT: str = "app_tenant_mismatch"
pub const ERR_BAD_REQUEST: str = "app_bad_request"

pub struct AppRequest {
    pub route: scope_dispatcher.RouteMatch,
    pub tenant: str, pub actor_id: str, pub event_key: str, pub body_json: str,
}
pub struct AppReply { pub status: i64, pub body: str, pub code: str, pub findings: StrVec }
pub struct HealingApp {
    pub tenant: str, pub svc: life_service.ServiceState,
    pub rag: rag.RagIndex, pub cron: cron.CronScheduler,
    pub fanout: fanout_driver.FanoutState,
    pub now_sec: i64, pub processed: i64, pub findings: StrVec,
}
pub struct AppStep { pub app: HealingApp, pub reply: AppReply }
pub fn new_app(tenant: str, now_sec: i64) -> HealingApp
pub fn handle(take app: HealingApp, take req: AppRequest) -> AppStep
pub fn report_json(take step: AppStep) -> str
```
- `cli` 层可跨层 import；纯值，无 `static mut`，无网络/SQL I/O。
- 校验 `req.route.ok`、`life_primitives.valid_tenant(req.tenant)`、`req.tenant == app.tenant`、`req.body_json` 为空或 `std.json.validate` 合法、`event_key` 非空；失败返回 `status` ∈ {400,403,404} 与 `code`，保持 `app` 状态不变。
- 按 `route.scope + "|" + route.method + "|" + route.path` 覆盖全部 32 条路由：六原语 GET/POST 接 `core.life_service`；评估/危机审查接 `apply_assessment` 与 `svc.findings`；pack 三路由接 `core.industry_pack`；public 三路由仅返回落地页/评估/UTM 摘要且不含租户私有数据；check-in/mood/milestone 接 `consume_session` 与 `data.rag`；AI 三路由接 `ai.llm_client.guard_prompt`（无 api_key 时只返回 guard 决策，不发网络）；WS 两路由接 `runtime.fanout_driver.report_json`。
- 写操作用 `req.event_key` 走 `life_service` 幂等，`processed += 1`；所有 `AppReply.body` 为合法 JSON；`report_json` 不输出 `body_json`/`actor_id`/prompt。

### 11.3 `src/data/pg_life_executor.grace`（P2.7-3）

```grace
pub struct PgLifeResult {
    pub ok: bool, pub count: i64, pub affected: i64,
    pub ids: StrVec, pub sql: str, pub code: str, pub findings: StrVec,
}
pub fn exec_select(mut conn: postgres.PgConn, take plan: pg_life_store.LifeQueryPlan,
    tenant: str, limit: i64) -> PgLifeResult with net.Tcp
pub fn exec_count(mut conn: postgres.PgConn, take plan: pg_life_store.LifeQueryPlan,
    tenant: str) -> PgLifeResult with net.Tcp
pub fn exec_update(mut conn: postgres.PgConn, take plan: pg_life_store.LifeQueryPlan,
    tenant: str, take value: str, id: i64) -> PgLifeResult with net.Tcp
pub fn report_json(take res: PgLifeResult) -> str
```
- `data` 层只 import `core`/`data.*`/`std.*`；无新增 `static mut`；`with net.Tcp`。
- 严格校验 `plan.ok`、tenant 非空/长度 <=64、limit 1..=200、update value 非空/长度 <=128；`conn.prepare(plan.*_sql)` 后 1-based bind（1=tenant, 2=limit 或 value, 3=id）；SELECT/COUNT 只读取 `id` 列填 `ids`/`count`；任何失败返回 `ok=false` + 明确 `code` + `fatal|pg_life_*` finding，绝不 panic 或回退默认租户。
- `report_json` 输出合法 JSON 摘要（ok/count/affected/ids 长度/code/findings 数），不含 tenant 值或 ids 正文。

### 11.4 `src/cli/healing_http.grace`（P2.7-4）

```grace
pub const ERR_UNAUTHENTICATED: str = "unauthenticated"
pub const ERR_INVALID_TOKEN: str = "invalid_token"

pub fn handle_request(take app: healing_app.HealingApp, take req: http.Request,
    take table: app_scope.ScopeTable, take flags: StrVec,
    secret: str, expected_aud: str, now_sec: i64) -> healing_app.AppStep
pub fn to_response(take step: healing_app.AppStep) -> http.Response
```
- `cli` 层；纯值，无 `static mut`，无 `net.Tcp`。
- 从 `req` 取 `method()`/`path()`/`header("Authorization")`/`header("X-Tenant")`/`header("X-Event-Key")`/`body()`；先 `scope_dispatcher.match_route`；public 路由免 JWT；非 public 路由必须 `jwt.bearer_token` 非空（否则 `ERR_UNAUTHENTICATED`）+ `jwt.verify` 成功（否则 `ERR_INVALID_TOKEN`），并把 `claims.permissions` 按 `|` 拆为 `StrVec` 交 `scope_dispatcher.authorize`，`X-Tenant` 存在时必须等于 `claims.tenant`。
- `to_response` 映射 `AppReply.status/body` 到 `Response.json`，附 `X-Gmodu-Code` 响应头；错误响应包含 `code` 且不含 secret/prompt/body 正文。

### 11.5 P2.7 落地状态与验收结果

- **四个分片全部交付**：`api.scope_dispatcher`（223 行 / 10 用例）、`cli.healing_app`（1056 行 / 11 用例）、`data.pg_life_executor`（174 行 / 8 用例）、`cli.healing_http`（144 行 / 9 用例），合计 38 个新增离线用例；四片自身 0 新增 `static mut`。
- **集成闭环**：`examples/healing_mvp.grace` 的 32 条路由全部改用 `h_dispatch`（无 `h_ok` 占位）；新增 `healing_app.clone()` / `clone_app()` 深拷贝以支持 `fn(Request) -> Response` 签名下的 `static mut` 借用；登记受控单 worker 槽位 `g_healing_app`（`runtime.guardrails` 26 → 27，测试同步）；`router_check` 用真实 HTTP 验证 public landing、401、RBAC 403、认证 GET、业务 POST 后的 `processed` 状态变化、404 与 public assessment 201。
- **PG 执行器联调**：`pg_check` 在事务内 `CREATE TEMP TABLE life_contract ... ON COMMIT DROP`，验证 `pg_life_executor.exec_select` / `exec_count` / `exec_update` 与跨租户更新拒绝，不触碰生产表。
- **接口契约微调**：`healing_http.handle_request` 的 `app` 与 `req` 改为借用参数（由函数内部 `clone_app` 取得所有权），`to_response` 保持 `AppStep -> Response` 契约；`h_dispatch` 先复制 reply 的 status/body/code 再写回 `g_app`，避免部分移动。
- **全量验收（最新 Grace `upstream/master` 2be0a9e）**：`./tools/ci_check.sh` EXIT=0（54 测试文件 / 381 用例；doctor 82、harden 141、check-sql 87、audit-rules 85、race-governance 141 均 0 findings）；本地 PG 18.7 `--self-test --pg` 通过。
- **边界**：内存业务状态仅在单 worker 进程内持久，未落盘到 `life_*` 表；PG 执行器由示例显式调用，尚未绑定到 HTTP 写路径；出站 TLS、完整 protobuf/GOB 与真实多副本网络 fanout 仍属后续。
