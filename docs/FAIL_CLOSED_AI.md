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
