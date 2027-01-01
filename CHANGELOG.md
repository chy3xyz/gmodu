# Changelog

## 0.1.0 (2027-01-01)

- **core**: `ModuleGraph`（缺依赖/自依赖/重名/环路径/允许依赖/internal 边界/拓扑序）、`Application.from_graph` 预检门禁、RFC 7807 `Problem`、有界 `EventBus` 与日志回放。
- **api**: `RouteSpec`/`RouteMeta` 声明表与预检、路径模板匹配与冲突检测、OpenAPI 3.0.3 导出、HS256 JWT（恒定时间验签、过期与 audience）、多门户 RBAC 目录、租户声明隔离、令牌桶限流与 pre-handler 门禁。
- **data**: 版本化 SQLite 迁移与事务回滚、`sql_quote`、事务性 Outbox 与背压投递、分片有界缓存与确定性 TTL 抖动。
- **runtime**: 有界 FIFO 邮箱（满时拒绝）、处理器步进与重启预算。
- **ai**: 默认拒绝 Guard（`.enforce`/`.shadow`、审批过期、未知风险 fail-closed）、有界脱敏审计日志、JSONL EvalSuite 回放与策略 Diff。
- **cli**: `doctor`（分层导入扫描）、`harden`（动态 SQL/硬编码密钥/裸 FFI 门禁）、`ci`、`check`、`selftest`。
- **examples**: `shop_api.grace` 参考应用，端到端覆盖认证、RBAC、租户隔离、Outbox 与 AI Guard。
- **tests**: 5 个测试文件共 20 个回归用例；`tools/ci_check.sh` 与 GitHub Actions CI。
