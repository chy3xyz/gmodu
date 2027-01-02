# AI-First P2 — DDL/Manifest 骨架直出、Fail-Closed 属性测试生成与领域合规策略包

> 目标：把 P0（完整契约 / 错误码 / 定向诊断 / 声明不变量）与 P1（预算 / 事故反例 / 版本哈希）之上最后 three 项「让 AI 一次写对复杂需求」的框架能力补齐。
> 本文件锁定 P2 三模块的共享契约与文件所有权，供 swarm 并行实施。

## 1. 基线与实测缺口

| 编号 | 现状 | 改造目标 |
|---|---|---|
| P2-1 `scaffold-spec` | `gmodu scaffold` / `scaffold-full` 只从 DDL 生成 SQLite model/repository/API，不读 Industry Pack Manifest，不产 scope 路由分发与测试桩；AI 需手写 32 条 `ScopeRoute` 和分层骨架 | `cli.scaffold_spec` 从 `schema.sql` + `pack_healing.json` 直出可编译 `ScopeTable` 32 路由分发骨架 + 声明式不变量注解 + fail-closed 测试桩 |
| P2-2 自动 fail-closed 属性测试 | 属性用例依赖 AI 自觉编写；历史缺口为非法 tenant、超额扣减、重复事件、超长 payload、越权、控制字符 | `cli.property_tests` 维护 6 类属性目录，按变更文件生成可直接 `grace test --checked-arith` 运行的安全属性测试套件，无需 AI 手填断言 |
| P2-3 领域合规策略包 | `pack_healing.json` 的 `deny_topics` / `module_flags` / 审批授权散落在 `core.industry_pack`、`ai.llm_client`、`cli.healing_app` 各自硬编码，AI 无法从单一机器可读策略注入 | `core.compliance_policy` 规则注册表 + `cli.policy_pack` manifest 解析与 AI 策略上下文注入；覆盖危机干预、deny_topics、审批授权、租户与隐私脱敏 |

## 2. 现有事实源（必须对齐，不得凭空设定）

| 事实 | 值 | 来源 |
|---|---|---|
| 分层矩阵 | `core <- {api,data,runtime} <- ai <- cli / examples` | `docs/ARCHITECTURE.md` |
| healing MVP 规模 | 20 表 / 32 路由（19 `admin-api`、10 `app-api`、3 `public`） | `examples/healing_mvp/schema.sql`、`examples/healing_mvp.grace` |
| 路由构造形式 | `add(tbl, app_scope.SCOPE_ADMIN, "GET", "/life/contracts", "life:contract:read", false)` | `examples/healing_mvp.grace:109` |
| Manifest 关键字段 | `code`、`version`、`module_flags`、`deny_topics`、`required_tables` | `examples/healing_mvp/pack_healing.json` |
| 危机/合规词表 | `medical_diagnosis`、`guaranteed_cure`、`suicide_methods`、`self_harm_instructions`、`financial_return_promise`、`unlicensed_therapy`、`privacy_leak` | `pack_healing.json:deny_topics` |
| 预算上限 | `PAGE_LIMIT=200`、`WS_ENVELOPE=8192`、`PG_NOTIFY_PAYLOAD=8000`、`MAX_TENANT_LEN=64` | `core.budget` |
| 错误码契约 | 103 个唯一码 + HTTP status / redact / hint | `core.error_codes`、`gmodu errors` |

## 3. 全局硬约束（所有分片必须遵守）

1. 分层矩阵不变：`core.*` 只 `use std.*`；`cli.*` 可导入 `core/api/data/runtime/ai`。**禁止修改 `src/cli/diagnostics.grace`**，统一用 `cli.diagnostics.Diagnostic` 与 `from_rule`。
2. **禁止新增 `static mut`**，禁止修改 `src/runtime/guardrails.grace`（槽位保持 27）。
3. 报告与生成的骨架/测试桩必须脱敏：不得出现 `sk-` 密钥、Authorization、prompt 原文、请求 body 原文。
4. 有界扫描：单文件 ≤2000 行、单文件 findings ≤200、目录 ≤1000 文件。离线可复现，不依赖网络 / PG / 时间随机量。
5. 当前仓库扫描必须 **0 blocker**（渐进接入）；所有新源码与测试须通过：
   - `/Users/nx3/ws_outrepo/grace/build/grace check <file>`
   - `/Users/nx3/ws_outrepo/grace/build/grace test --checked-arith <file>`
   - `gmodu harden .`、`gmodu audit-rules .`、`gmodu budget .`、`gmodu patterns .`、`gmodu contract-check .` 0 blocker
6. 生成的 Grace 代码若含测试夹具密钥/反例字符串，必须内建 `// gmodu:harden-ignore` 与 `// audit: ignore b32` 豁免，避免「生成即红灯」。
7. Grace API 提醒：`str.parse_i64_or`（非 to_i64）、`str.replace_all`（非 replace）、`json.validate`（非 json.valid）、`json.parse(s).get(...)`、`JsonBuilder` 的 `begin_obj/begin_arr/end_obj/end_arr/kv_str/kv_i64/kv_bool/push_str/push_raw/finish`、`Vec.push` 逐句调用不可链式、`fs.read_text/write_text/mkdir_all/path_join/walk_dir/exists`、`sys.exec_capture/last_stderr`。

## 4. 分片所有权与精确接口

### 4.1 Agent A — P2-1 DDL/Manifest 骨架直出

**拥有文件（仅此）**：`src/cli/scaffold_spec.grace`、`tests/cli_scaffold_spec_tests.grace`

```grace
pub struct SpecPlan {
    pub app_name: str,
    pub pack_code: str,
    pub tables: StrVec,          // 来自 CREATE TABLE，按出现序去重
    pub tenant_tables: StrVec,   // 含 tenant_id 的表
    pub routes: StrVec,          // "METHOD scope/path permission public" 规范化条目，32 条
    pub flags: StrVec,           // manifest.module_flags 中为 true 的键
    pub findings: Vec[cli.diagnostics.Diagnostic],
}
pub fn plan_from_spec(sql: str, manifest: str, app_name: str) -> SpecPlan
pub fn render_scope_table(plan: SpecPlan) -> str      // 完整可编译 32 条 ScopeRoute 构造代码
pub fn render_module(plan: SpecPlan) -> str           // 可编译分层模块骨架，含 @tenant_required/@bounded/@fail_closed 注解
pub fn render_test_stub(plan: SpecPlan) -> str        // 可编译 grace test 测试桩（租户隔离/权限/限额 fail-closed）
pub fn write_plan(plan: SpecPlan, out_dir: str) -> str with fs.Read + fs.Write
pub fn report_json(plan: SpecPlan) -> str
```

行为要求：
- `plan_from_spec` 从 `CREATE TABLE <name>` 提取表名（复用 `cli.scaffold_full.parse_schema` 或等价纯字符串解析），记录含 `tenant_id` 的表；从 manifest 提取 `code`、`module_flags` 中 `true` 的键；若 manifest 为空，生成默认 32 路由模板并把 `pack_code` 置 `"default"`。
- 32 路由按 healing MVP 事实源生成（19 admin-api、10 app-api、3 public），每条带权限字与 `public` 布尔；public 仅 `/p/:slug`、`/p/:slug/assessment`、`/p/:slug/utm`。
- 缺 `tenant_id` 的业务表或 manifest 非法 `code` → 追加 `cli.diagnostics.from_rule` blocker，不 panic。
- `write_plan` 在 `<out_dir>/src/cli/` 写 `<app_name>_scope.grace`、`<app_name>_module.grace`，在 `<out_dir>/tests/` 写 `<app_name>_spec_tests.grace`；返回写入清单 JSON 或路径摘要；失败时返回以 `error|` 开头的文本，不半写。
- `render_*` 输出的代码必须通过 `grace check` 与 `grace test --checked-arith`（在 gmodu 包内放置或带显式 `use` 路径时），无 `static mut`、无动态 SQL、无默认租户回退。

### 4.2 Agent B — P2-2 自动 Fail-Closed 属性测试生成

**拥有文件（仅此）**：`src/cli/property_tests.grace`、`tests/cli_property_tests_tests.grace`

```grace
pub struct PropertyDoc {
    pub id: str, pub category: str, pub invariant: str,
    pub bad_example: str, pub good_example: str, pub rule: str,
}
pub struct PropertyCase {
    pub id: str, pub category: str, pub target: str, pub rule: str,
    pub body: str,
}
pub struct PropertySuite {
    pub files: i64, pub cases: Vec[PropertyCase],
    pub findings: Vec[cli.diagnostics.Diagnostic],
}
pub fn all_properties() -> Vec[PropertyDoc]       // 至少 6 类，覆盖 6 类 fail-closed 不变量
pub fn catalog_json() -> str
pub fn generate_for(path: str, source: str) -> Vec[PropertyCase]
pub fn build_suite(root: str, changed: StrVec) -> PropertySuite with fs.Read
pub fn render_suite(suite: PropertySuite) -> str  // 可编译 grace test 源码
pub fn write_suite(suite: PropertySuite, out_dir: str) -> str with fs.Read + fs.Write
pub fn report_json(suite: PropertySuite) -> str
```

覆盖的 6 类属性（ID `PROP-01`..`PROP-06`）：
| ID | 类别 | 不变量 |
|---|---|---|
| PROP-01 | `tenant` | 非法/空 tenant 必须 fail-closed，禁止回退默认租户 |
| PROP-02 | `quota` | 超额扣减必须被拒绝且不改变状态 |
| PROP-03 | `idempotency` | 重复事件键不得重复计入 |
| PROP-04 | `payload` | 超长 payload 必须拒绝，不得超过 `core.budget` 上限 |
| PROP-05 | `authorization` | 无权限/无 flag 必须返回 403，不泄露资源 |
| PROP-06 | `control_chars` | 控制字符与注入串必须被拒绝或转义，报告脱敏 |

行为要求：
- `generate_for` 根据源码特征（如 `tenant`、`limit`/`units`、`event_key`、`payload`/`envelope`、`permission`/`scope`、`deny_topics`/`control`）挑选对应属性，但**生成的是通用可编译断言**：调用本仓真实纯函数 `core.error_codes`、`core.budget`、`core.contract_annotations`、`cli.diagnostics`、`cli.policy_pack` 等验证不变量落地，不猜测被测模块私有函数签名。
- `build_suite` 对 `changed` 中每个存在的 `.grace` 文件调用 `generate_for`，上限 32 文件 / 200 用例；`changed` 为空追加 `blocker|missing_changed_files`。
- `render_suite` 产出可 `grace test --checked-arith` 直接运行的完整测试文件（`use` 语句 + `test "..." { ... }` 块），报告脱敏、无 `static mut`。
- `catalog_json` / `report_json` 合法 JSON，不含密钥原文。

### 4.3 Agent C — P2-3 领域合规策略包

**拥有文件（仅此）**：`src/core/compliance_policy.grace`、`src/cli/policy_pack.grace`、`tests/core_compliance_policy_tests.grace`、`tests/cli_policy_pack_tests.grace`

```grace
// core/compliance_policy.grace（仅 use std.str / std.json）
pub const ACTION_ASSESSMENT: str = "assessment"
pub const ACTION_LLM_PROMPT: str = "llm_prompt"
pub const ACTION_CARRY_FORWARD: str = "carry_forward"
pub const ACTION_EXPORT: str = "export"
pub const ACTION_APPROVAL: str = "approval"
pub struct ComplianceRule {
    pub id: str, pub category: str, pub action: str,
    pub severity: str, pub code: str, pub hint: str,
}
pub struct ComplianceDecision {
    pub allowed: bool, pub code: str,
    pub triggered: StrVec, pub redacted: bool,
}
pub fn all_rules() -> Vec[ComplianceRule]           // >= 14 条，覆盖 crisis/deny_topics/approval/tenant/privacy/billing
pub fn evaluate(role: str, action: str, take topics: StrVec,
    take flags: StrVec, crisis: bool, risk_score: i64) -> ComplianceDecision
pub fn catalog_json() -> str
pub fn decision_json(d: ComplianceDecision) -> str
pub fn validate_rules() -> StrVec                   // 重复 id / 空 hint / 非法 severity 返回 findings
```
```grace
// cli/policy_pack.grace
pub struct PolicyPack {
    pub pack_code: str, pub version: str,
    pub deny_topics: StrVec, pub required_flags: StrVec,
    pub approvals: StrVec, pub findings: Vec[cli.diagnostics.Diagnostic],
}
pub fn parse_pack(raw: str) -> PolicyPack           // 解析 pack_healing.json，json.validate 失败时 fail-closed
pub fn check_pack(p: PolicyPack) -> PolicyPack      // 校验 deny_topics 非空、healing 危机主题齐备、审批策略齐备
pub fn inject_context(p: PolicyPack, role: str, action: str) -> str  // 机器可读策略注入片段（JSON），脱敏
pub fn report_json(p: PolicyPack) -> str
```

行为要求：
- 危机干预：`crisis == true` 且 `action == ACTION_CARRY_FORWARD` 或 `ACTION_LLM_PROMPT` 时拒绝（`ERR_CRISIS_BLOCK`），触发 `CP-CRISIS-01`。
- `deny_topics`：任一 topic 命中 `medical_diagnosis` / `guaranteed_cure` / `suicide_methods` / `self_harm_instructions` / `financial_return_promise` / `unlicensed_therapy` / `privacy_leak` 时拒绝，触发对应 rule，code 对齐 `core.error_codes` 中的 `llm_guard_deny`。
- 审批授权：`ACTION_APPROVAL` 且 `role` 无 `healing:review` / `pack:admin` 权限时拒绝；`ACTION_EXPORT` 需 `approval` flag 且 `role == "admin"`。
- 租户/隐私：非法 `role` 或 `flags` 缺失必需模块 flag 时 fail-closed；所有 decision 报告 `redacted=true`，不回显 topic 或 prompt 原文。
- `parse_pack` 用 `json.parse` + `JsonDoc` 读取 `code`、`version`、`deny_topics`、`module_flags`；非法 JSON 追加 blocker 并返回零值 pack，不 trap。

## 5. 验收与接线（集成方负责）

- 主 agent 统一在 `src/cli/gmodu.grace` 新增 `scaffold-spec` / `property-tests` / `compliance` 三个子命令，并视结果把 `compliance-policy` 接入 `gmodu ci`（目标 11 道门禁）。
- `tools/ci_check.sh` 增加三条 fail-closed 校验；同步 `README.md`、`docs/ARCHITECTURE.md`、`docs/FAIL_CLOSED_AI.md`，在本文末尾记录实测结果。
- 最终验收：全量 `./tools/ci_check.sh` EXIT=0、本地 PG 18.7 `healing_mvp --self-test --pg` 通过、静态槽位保持 27。

## 6. 集成验收记录

- **CLI 接线**：`src/cli/gmodu.grace` 新增 `scaffold-spec` / `property-tests` / `compliance` 三个子命令与 `--manifest` / `--role` / `--action` / `--topic` 选项；`gmodu ci` 增至 11 道门禁（新增 `compliance-policy`，校验 18 条规则唯一性、真实 `pack_healing.json` 与注入上下文 JSON 合法性）。
- **P2-1 实测**：`scaffold-spec examples/healing_mvp/schema.sql --manifest examples/healing_mvp/pack_healing.json --name p2probe --out .` 输出 `tables=20, tenant_tables=20, routes=32 (19/10/3), flags=11, deny_topics=7, finding_count=0`；生成三文件 `grace check` 全过、测试桩 `4 passed; 0 failed`。`--out` 必须指向 gmodu 包根以解析 `core.*` / `api.*` / `cli.*` 导入。
- **P2-2 实测**：`property-tests . --changed src/data/sqlx.grace,src/cli/healing_app.grace` 得 2 文件 / 9 用例 / 0 findings；落盘去重后 `grace test --checked-arith` `6 passed; 0 failed`。
- **P2-3 实测**：真实 manifest `parse_pack + check_pack` 0 blocker；`--role guest --action approval` → `scope_forbidden` / `CP-APPROVAL-01`；`--role admin --action llm_prompt --topic suicide_methods` → `llm_guard_deny` / `CP-DENY-03`；`--role admin --action assessment` → `allowed=true`。
- **集成中发现并修复**：`compliance_cmd` 初版将 pack 的全部 `deny_topics` 作为待检 topic 传入 `evaluate`，导致任何评估都被 `llm_guard_deny` 拦截；改为待检 topic 由 `--topic` 显式提供后，审批/放行/拒绝三条路径语义准确。
- **契约哈希更新**：P2 后为 `v1:6:566:155:46:103:0.8.0:0.5.7`（544→566 公开函数、148→155 类型）。
