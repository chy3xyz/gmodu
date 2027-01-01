# Changelog

## 0.2.0 (2027-01-01)

- **swarm P1 — data 韧性**：`data.singleflight`（同 key 在途去重 + 有界结果缓存）、`data.retry`（指数退避上限 + `drain_with_policy` + `gmodu_dead_letter` 死信表）。
- **swarm P1 — runtime**：`runtime.supervisor`（`one_for_one` / `one_for_all` / `rest_for_one` + 重启预算）、`runtime.hotbus`（有界扇出）、`runtime.pool`（独占状态 WorkerPool + 有界队列）。
- **swarm P2 — 可观测性与脚手架**：`api.metrics.Registry`（Prometheus 文本 exposition）、`api.tracing.TraceLog`（有界 span + OTLP JSON 导出）、`gmodu scaffold <schema.sql> --name ... [--out dir]`。
- **api**：`RouteMeta.with_request_body` 与 OpenAPI `requestBody` schema 导出。
- **examples / CLI**：`shop_api` 集成 `/metrics`、`/traces`、`/runtime` 与 Singleflight/Outbox retry/HotBus/Pool；`gmodu check` 与帮助文本更新到 0.2.0。
- **tests**：新增 3 个测试文件，共 36/36 用例通过；`gmodu doctor` 25 文件、`harden` 35 文件均 0 finding。

## 0.1.0 (2027-01-01)

- **core**: `ModuleGraph`（缺依赖/自依赖/重名/环路径/允许依赖/internal 边界/拓扑序）、`Application.from_graph` 预检门禁、RFC 7807 `Problem`、有界 `EventBus` 与日志回放。
- **api**: `RouteSpec`/`RouteMeta` 声明表与预检、路径模板匹配与冲突检测、OpenAPI 3.0.3 导出、HS256 JWT（恒定时间验签、过期与 audience）、多门户 RBAC 目录、租户声明隔离、令牌桶限流与 pre-handler 门禁。
- **data**: 版本化 SQLite 迁移与事务回滚、`sql_quote`、事务性 Outbox 与背压投递、分片有界缓存与确定性 TTL 抖动。
- **runtime**: 有界 FIFO 邮箱（满时拒绝）、处理器步进与重启预算。
- **ai**: 默认拒绝 Guard（`.enforce`/`.shadow`、审批过期、未知风险 fail-closed）、有界脱敏审计日志、JSONL EvalSuite 回放与策略 Diff。
- **cli**: `doctor`（分层导入扫描）、`harden`（动态 SQL/硬编码密钥/裸 FFI 门禁）、`ci`、`check`、`selftest`。
- **examples**: `shop_api.grace` 参考应用，端到端覆盖认证、RBAC、租户隔离、Outbox 与 AI Guard。
- **tests**: 5 个测试文件共 20 个回归用例；`tools/ci_check.sh` 与 GitHub Actions CI。
