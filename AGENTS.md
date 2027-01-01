# gmodu — AI Agent Guide

> 面向 AI 编码助手的权威入口。写代码前先读「文档地图」与「工程 DO / DON'T」。

## 文档地图

| 任务 | 先读 |
|---|---|
| 架构、分层与 zmodu 对照 | `docs/ARCHITECTURE.md` |
| 新路由、鉴权与 RBAC | `docs/ROUTE_TABLE.md` |
| AI Guard、审批、审计与回放 | `docs/FAIL_CLOSED_AI.md` |
| 编码规范与门禁 | 本文 + `tools/ci_check.sh` |
| 完整示例 | `examples/shop_api.grace` |

## 分层依赖矩阵（由 `gmodu doctor` 强制）

| 层 | 允许导入 |
|---|---|
| `core` | `core`（禁止导入任何上层） |
| `api` | `core`, `api` |
| `data` | `core`, `data` |
| `runtime` | `core`, `runtime` |
| `ai` | `core`, `data`, `runtime`, `ai` |
| `cli` / `examples` | 全部 |

## 工程 DO / DON'T

| DO | DON'T |
|----|-------|
| 所有 `RouteSpec` 走 `Router.validate()` 预检后再 `install` | 绕过路由器直接 `HttpServer.get` 注册需鉴权路由 |
| 敏感写操作经 `ai.Guard` + 过期审批 + `AuditLog` | 在 handler 内自行 `if role == "admin"` 放行而不走 RBAC 目录 |
| SQL 值用 `data.migrate.sql_quote` 或参数化绑定 | 字符串拼接外部输入构造 SQL（`gmodu harden` 阻断） |
| 邮箱/日志/审计/HotBus/指标写满时返回失败并计数 | 静默丢弃事件或允许无界队列增长 |
| 同 key 并发任务走 `Singleflight.begin/finish`；Outbox 重试走 `data.retry.drain_with_policy` | 重复计算在途请求或无限重试造成热点放大 |
| 指标与 span 分别走 `api.metrics.Registry` 与 `api.tracing.TraceLog` | 在 handler 内手写无界全局日志数组 |
| 策略配置以 `ai.policy_bundle` Ed25519 签名包分发并 `verify_policy` 后再驱动 Guard | 直接信任未签名的 mode/allow_tools 文本 |
| 租约锁以 fencing token 校验有效性（`dlock.fence`），过期后重取新 token | 仅按 holder 名称判断锁归属 |
| Redis 命令走有界 `pipeline`，响应帧经 `decode_frame` 校验 | 无上限缓冲或忽略错误帧 |
| 新增 host 能力时同步收紧 `package.grace caps` 并跑 `audit --strict-ffi`（当前 `ffi: .Deny`） | 为图省事放宽 `caps` 或引入未审计 `extern` |
| 哈希/校验和等有意环绕运算用 `.wrapping_*` 或位掩码，保证 `--checked-arith` 下无 trap | 依赖默认截断乘法或对 `INT64_MIN` 直接取负 |
| 启动调用 `runtime.guardrails.enforce_single_worker(1)`；新增 `static mut` 槽位同步登记 `default_gmodu_slots` | 开启多 worker 或悄悄新增无登记全局状态 |
| 跨实例状态（租约、审批）走 `data.durable_state` + SQLite，handler 不直接改内存 Dict | 用内存 Map 冒充“分布式锁”或持久化审批 |
| 生产密钥经 `core.secret.validate_secret` 准入，轮换走 `ai.keyring` + `api.router.set_signing_secret`；不得保留默认弱口令 | 在源码写入默认密钥或只改局部副本导致验签密钥不同步 |
| 请求参数使用 `api.extract` 与 `api.validator` 声明式校验，失败返回 422 RFC7807 | handler 内手写零散判空或信任未校验 JSON |
| SQL 占位符与注入风险由 `gmodu check-sql` 纳入 CI，负向样本置于 `tests/` | 用字符串拼接构造 WHERE 条件或跳过占位符核对 |
| 多段 SQL 组合走 `data.scope_sql.render_scoped` 自动重编号 `$N`，避免参数撞号 | 手工拼接 `scope` 导致 `$1` 覆盖业务参数或绑定进租户条件 |
| 多租户读写走 `data.repository.find_tenant/update_tenant/delete_tenant` | 只按 `id` 查询/更新而未带租户条件 |
| 生成 Agent 数据绑定走 `gmodu entity-spec`，敏感列不得进入可读视图 | 把 `password_hash`/`token` 等列暴露给模型或 Agent 工具 |
| 密钥来源走 `ai.kms` provider（env/sealed），诊断输出只含元数据 | 在日志/统计中打印密钥明文或直接读未校验 env |
| 高流量 span 经 `api.sampling` 确定性采样与有界上限 | 无上限记录每个 trace 导致内存膨胀 |
| 租户业务表按 id 读写必须带 tenant 谓词（`cli.audit_rules` b32 阻断）；豁免需行级 `// audit: ignore b32` 或 `// tenant: global` | 仅按 `id` 查询/更新跨租户数据 |
| JWT 路由显式声明 `.permission`/`.roles`（b34 advisory）；响应不直接序列化裸实体敏感字段（b35） | 隐式放宽鉴权或把 `password_hash`/`token` 写进 JSON 响应 |
| 对外暴露模块边界用 `gmodu context --module <name>`，规则用法查 `gmodu explain-rule <id>` | 直接向 Agent 交付实现体或凭记忆解释门禁规则 |
| `take` 转移含 RAII handle 的 struct（如 `ModuleGraph`） | 把 `Vec`/`StrVec`/`Dict` 容器按值嵌入多个 struct 并重复 drop |
| 密钥从 `sys.env("GMODU_SECRET")` 读取 | 源码硬编码 `sk-` 类密钥（`gmodu harden` 阻断） |
| 纯函数默认无 `with` 能力；I/O 显式声明 `with fs.Read` | 隐式依赖环境能力（编译报 `unhandled_effect`） |
| 每个新特性补 `tests/*.grace` 回归 | 只靠手动跑示例验证 |

## 验证命令

```sh
GRACE_BIN=../grace/build/grace ./tools/ci_check.sh
$GRACE_BIN run src/cli/gmodu.grace -- ci .
$GRACE_BIN run src/cli/gmodu.grace -- ci . --json
$GRACE_BIN run examples/shop_api.grace -- --self-test
```

`ci` 返回非 0 即禁止提交/合并。
