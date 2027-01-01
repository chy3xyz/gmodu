# Fail-Closed AI Guard & Evidence Kit

> 没有证据，Agent 就拿不到执行权限。

## 1. 默认拒绝模型

`ai.guard.Guard` 以 `.enforce` 或 `.shadow` 模式构造：

- 工具必须在显式 `allow_tool` 白名单内，否则 `ai_denied`；
- `risk = read`（只读）在两种模式下都允许执行；
- `risk = write | destructive`（变更型）必须持有 `grant(proposal_id, expires_at)` 且未过期才允许；
- 未知 `risk` 值、非法 guard 模式一律 `ai_denied`（fail closed）；
- `.shadow` 下未经批准的变更动作返回 `ai_shadow_would_execute`（`shadow = true`），**不执行**；
- `.enforce` 下直接 `ai_denied`。

## 2. 审批与审计

- 内存态 `Guard.approvals` 适合单测；生产审批由 `data.durable_state` 落 SQLite `gmodu_approvals`（`grant_approval` / `approval_valid` / `revoke_approval`），跨进程与重启有效，并在 `h_ai_propose` 中作为唯一批准来源。
- 租约互斥同样持久化在 SQLite `gmodu_leases`，以单调递增 fencing token 防止过期持有者误操作；`POST /ai/approve` 与 `POST /outbox/drain` 分别演示持久化审批与租约栅栏。
- 审批以 `proposal_id -> expires_at(unix_sec)` 记录，过期自动失效，可 `revoke`。
- `ai.audit.AuditLog` 为有界追加日志：满时拒绝写入并累加 `dropped`，不静默淘汰证据。
- `audit.redact` 屏蔽 `Bearer <tok>`、`sk-<key>` 与 `password=<val>`，输出 JSONL 前默认脱敏。

## 3. 离线 EvalSuite 与策略 Diff

TraceLog 每行是一个 JSON 对象：

```json
{"name":"p-1","tool":"orders.cancel","risk":"destructive","target":"orders/1","args":"{}","approved":false,"expect":"shadow"}
```

- `evalsuite.replay_trace(jsonl, mode, allow_tools, now_sec)` 在指定模式下回放并返回 `EvalReport`（`passed`/`failed`/失败明细）。
- `evalsuite.policy_diff(jsonl, from_mode, to_mode, allow_tools, now_sec)` 对比两种策略，统计 `changed` 与 `escalated`（`.shadow` 放行/影子 → `.enforce` 拒绝）。
- 所有评估为纯函数，给定 `now_sec` 完全确定，可放进 CI 作为上线门禁。

## 4. 观测联动

`api.tracing.TraceLog` 为有界 span 日志，可按 `begin` / `finish` 记录 Guard 决策与审批链路并导出 OTLP JSON；`api.metrics.Registry` 可累计 `ai_denied` / `ai_shadow_would_execute` 计数并输出 Prometheus `/metrics`。两者均为有界结构，满时拒绝并计数。

## 5. 签名策略包

`ai.policy_bundle` 对 `{mode, allow_tools, max_risk, expires_at}` 规范 JSON 做 Ed25519 签名（`to_bundle_json` / `from_bundle_json` 往返），`verify_policy` 同时校验 canonical 重算与签名，任何字段篡改（即便同步改 canonical）均返回 `false`。CLI 门禁：

```sh
gmodu policy demo                 # 生成并自验签示例 bundle
gmodu policy check bundle.json    # 验签失败返回退出码 1
```

`examples/shop_api.grace` 在启动时验签策略包，再由其 `mode` 驱动 `ai.Guard`，确保策略来源可审计、不可在传输中替换。

## 6. 密钥轮换

`ai.keyring.KeyRing` 以 `kid` 管理多版本 HS256 密钥：`rotate(kid, secret, now)` 将旧密钥转入宽限验签窗口并激活新密钥，`revoke(kid)` 立即撤销；`shop_api` 的 `POST /auth/rotate` 同步刷新 `api.router.set_signing_secret`，轮换后旧 JWT 立即 401、重新登录获得新签名 token，全程写入审计日志。

## 7. EntitySpec 与 Agent 绑定

`gmodu entity-spec <schema.sql>` 从 SQL 生成只读、按租户隔离的 `EntitySpec`（`readable_columns` 自动排除 `password`/`secret`/`token`/`hash` 等敏感列）与 fail-closed Agent 绑定（`mode: shadow`、`max_risk: read`、`tenant_scope`、`allow_tools: read:<table>`）。结合 `data.scope_sql.render_scoped` 的 `$N` 重编号，业务参数与租户条件不会撞号，避免把参数误绑进租户过滤。

## 8. 采样与密钥来源

`api.sampling.SamplingPolicy` 提供 `always_on` / `always_off` / `trace_id_ratio`（FNV-1a 千分比）与有界 `max_traces`，`shop_api` 在写 `TraceLog` 前执行采样门禁。`ai.kms.KmsProvider` 从环境变量或密封清单加载密钥并按 `core.secret` 准入，`stats_json` 仅输出 `kind`/`source`/`active_kid`/`loaded`/`rejected`，绝不泄漏密钥明文（外部云 KMS/HSM 网络后端仍属 P3-d）。

## 9. 契约摘要与静态治理门禁

`gmodu context <dir> --module <name> [--format json|compact]` 抽取模块的公开文件、函数签名、类型、路由与依赖，不输出私有函数和实现体，可直接作为 Agent 的模块边界上下文；`gmodu explain-rule <id | --list>` 给出每条门禁规则的触发条件、正反例、豁免语法与修复建议。

`cli.audit_rules` 将 fail-closed 原则延伸到静态审计：b32 阻断缺租户谓词的按 id SQL（框架 `gmodu_*` 元数据表豁免，支持 `// audit: ignore b32` 与 `// tenant: global`），b33 提醒硬编码默认租户回落、b34 提醒 JWT 路由缺显式 permission、b35 提醒响应 JSON 暴露敏感实体字段；三者作为 advisory 输出但不阻断既有构建。`gmodu ci --json` 汇总 6 道门禁的通过状态并将失败日志限制在 40 行内。
