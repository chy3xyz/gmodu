# Changelog

## 0.8.0 (2027-01-01)

- **swarm P3-d 三轨并行**：
  - `runtime.raft_cluster`：确定性错峰选举超时、投票授权与多数派当选、leader 心跳、日志多数派提交、落后节点 `install_snapshot` 追赶与同 term 单 leader 脑裂防护。
  - `cli.context` + `cli.rules`：单模块公开契约摘要（`public_files`/`public_functions`/`public_types`/`routes`/`dependencies`，不含实现体）与 12 条规则解释（summary/exact_condition/bad_example/good_example/ignore_syntax/fix_hint）。
  - `cli.audit_rules` + `cli.ci_report`：b32 阻断（缺租户谓词按 id SQL，`gmodu_*` 元数据表豁免）、b33/b34/b35 advisory 与行级 `// audit: ignore` 豁免；`ci --json` 精简报告与 40 行限流日志。
- **主线集成**：CLI 新增 `context` / `explain-rule` / `ci --json`；`gmodu ci` 纳入 `audit-rules`；`shop_api` 启动三节点确定性选举并在订单提交时推进集群复制；修复 b32 对框架内部表的误报与脚手架模板豁免；版本升 0.8.0。
- 验收：32 个测试文件 185/185 用例在 `--checked-arith` 下通过，`doctor`/`harden`/`check-sql`/`audit-rules` 0 阻断，`gmodu ci --json` ok=true，`shop_api --self-test` 通过。

## 0.7.0 (2027-01-01)

- **swarm P3-c 三轨并行**：
  - `runtime.raft_transport`：Raft RPC（Vote/Append/Heartbeat/Snapshot）JSON 编解码、`handle_rpc_with_stats` 状态分发、确定性心跳调度与带超时 TCP 发送。
  - `api.grpc_server`：基于 `std.h2.H2ServerConn` 的 unary gRPC 服务端（方法注册表、帧分发、`grpc-status` trailer、每连接 16 请求上限）。
  - `api.sampling` + `ai.kms`：确定性 trace_id_ratio/上限采样；env/密封清单 kid 密钥 provider（强度准入、白名单、统计脱敏）。
- **主线集成**：`shop_api` 用采样门禁控制 span 写入、由密封清单 provider 管理签名密钥，并在 `/runtime` 输出采样/KMS/Raft 传输/gRPC 服务状态；版本升 0.7.0。
- 验收：29 个测试文件 161/161 用例在 `--checked-arith` 下通过，`doctor` 51 / `harden` 82 / `check-sql` 53 文件 0 issue，`gmodu ci: PASS`。

## 0.6.0 (2027-01-01)

- **swarm P3-b 三轨并行**：
  - `runtime.raft_store`：SQLite 持久化 Raft 日志/元数据/快照，支持 `to_bytes`/`from_bytes` 重启恢复与日志压缩。
  - `data.scope_sql` + `cli.entity_spec`：`$N` 无撞号重编号、白名单租户作用域；只读 EntitySpec 自动排除敏感列并输出 fail-closed `shadow` Agent 绑定；CLI 新增 `gmodu entity-spec`。
  - `api.otlp_client` + `data.repository`：基于 `std.h2` 的 HTTP/2+gRPC OTLP 上报（TLS/h2c、`fail_open`）；标识符白名单 + `sql_quote` 租户作用域 CRUD 仓储。
- **主线集成**：`shop_api` 订单事件落持久化 Raft 日志、按仓储租户作用域查询、输出 EntitySpec 与 Raft-store 统计；修复 `check_sql.check_source` 跳过注释行（消除文档注释误报）。
- 验收：25 个测试文件 139/139 用例在 `--checked-arith` 下通过，`doctor` 47 / `harden` 74 / `check-sql` 49 文件 0 issue，`gmodu ci: PASS`。

## 0.5.0 (2027-01-01)

- **swarm P3-a 三轨并行**：
  - `api.extract` + `api.validator`：类型化 path/query/header/JSON 提取与声明式 `FieldRule` 校验，422 `validation_failed` RFC7807。
  - `data.check_sql` + `gmodu check-sql`：离线 SQL 占位符平衡与单引号插值注入检查，纳入 `gmodu ci`。
  - `runtime.raft`：确定性 Raft-lite 状态机（term/选举/日志复制/多数派提交/joint 成员变更安全边界）。
  - `ai.keyring` + `cli.scaffold_full`：kid 版本化密钥轮换/撤销/HS256 验签；从 SQL 生成可 `grace check` 通过的 model/repository/api/package 分层模块。
- **主线集成**：`api.router.set_signing_secret` 实现签发密钥实时轮换；`shop_api` 接入 DTO 校验、Raft 订单日志、密钥轮换与 `POST /auth/rotate`；CLI 新增 `check-sql` 与 `scaffold-full` 子命令；文档同步。
- 验收：20 个测试文件 110/110 用例在 `--checked-arith` 下通过，`doctor` 42 文件 / `harden` 64 文件 / `check-sql` 44 文件 0 issue，`gmodu ci: PASS`；生成代码在 gmodu 包内 3/3 `grace check` 通过；旧 token 轮换后立即 401。

## 0.4.0 (2027-01-01)

- **P0 生产门禁（swarm 三轨并行）**：
  - `runtime.guardrails`：单 worker 强约束 `enforce_single_worker(1)`、受控静态槽位清单与启动报告；`shop_api` 显式 `srv.workers(1)`。
  - `data.durable_state`：SQLite 持久化租约表 `gmodu_leases`（fencing token/过期接管/fence/release）与审批表 `gmodu_approvals`（grant/valid/revoke），含 `to_bytes`/`from_bytes` 重启持久化回归测试。
  - `api.timeout` + `core.secret`：header/read/idle 分阶段超时预算与 body 限额、`X-Gmodu-Timeout-Budget` 响应头；默认开发口令/短/低熵密钥在启动时 fail-closed 拒绝。
- **主线集成**：`shop_api` 由 SQLite 审批驱动 Guard，新增 `POST /ai/approve` 与 `POST /outbox/drain`（租约栅栏）；`gmodu ci` 接入 `$GRACE_BIN test --checked-arith` 扫描全部测试文件；`tools/ci_check.sh` 导出 `GRACE_BIN`。
- 验收：15 个测试文件 77/77 用例在 `--checked-arith` 下通过，`doctor` 36 文件 / `harden` 53 文件 0 finding，audit 0 extern，弱口令与默认口令启动均 exit 1。

## 0.3.1 (2027-01-01)

- 基于 Grace v0.5.3 生产加固补丁收紧 `package.grace`：`ffi: .Deny`、最小权限 `caps`/`test_caps`（含 `net.Tcp` 供 Redis 客户端）、`std` 依赖 `caps: []`/`ffi: .Deny`。
- `tools/ci_check.sh` 全链路启用 `--checked-arith`、`grace audit src/cli/gmodu.grace --strict-ffi` 与 `NO_COLOR=1`。
- 修复 `data.cache.hash` 在 `--checked-arith` 下的有符号乘法溢出：改用 `.wrapping_mul` + 清符号位，避免 `INT64_MIN` 取负 trap。
- 验收：59/59 用例在 `--checked-arith` 下通过，`shop_api --self-test` 与 `build/gmodu` 通过，audit 0 extern。

## 0.3.0 (2027-01-01)

- **swarm P2 — 数据与协议**：`data.redis`（RESP2 编解码、GET/SET/DEL/INCR/PING、有界 Pipeline、4 KiB 读缓冲）、`api.grpc`（gRPC 帧、Varint、Protobuf 字段、`grpc-status` trailer）、`api.otlp_export`（ExportTraceServiceRequest wire + `/v1/traces`）、`api.schema`（有界 OpenAPI JSON Schema 构造器）。
- **swarm P2 — 集群与安全**：`runtime.cluster.ClusterView`（确定性读侧路由、健康度、Quorum）、`runtime.dlock.LockManager`（单调递增 fencing token 租约锁、过期接管、防误删）、`ai.policy_bundle`（Ed25519 canonical 策略签名与篡改拒绝）。
- **cli**：新增 `gmodu policy demo|check <bundle.json>`；`gmodu check` 输出 P1/P2 能力摘要；版本升 0.3.0。
- **examples**：`shop_api` 由验签策略驱动 Guard，集成 ClusterView/dlock、OpenAPI Schema-builder 请求体、`/v1/traces` OTLP/gRPC wire 端点；`/runtime` 输出策略验签与集群 Quorum。
- **tests**：新增 4 个测试文件，12 个文件共 59/59 用例通过；`doctor` 32 文件、`harden` 46 文件均 0 finding。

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
