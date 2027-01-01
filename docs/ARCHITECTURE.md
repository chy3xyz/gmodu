# Architecture

## 1. 设计目标

gmodu 把 zmodu 的“模块化单体 + Fail-Closed AI 后端”核心契约移植到 Grace：

1. **接流量前先失败**：模块图、路由表、鉴权元数据与源码边界全部在监听之前校验。
2. **显式背压**：邮箱、事件日志、审计日志、缓存分片都有固定容量，写满返回失败并计数，不静默膨胀。
3. **零隐藏权限**：Grace `with` 能力行 + `package.grace caps` + `core.module` internal 边界 + `ai.Guard` fail-closed 默认拒绝。
4. **确定性证据**：`task.deterministic` 与 `EvalSuite` / `TraceLog` 让策略升级前可离线回放。

## 2. 分层与依赖方向

```
core  <-  { api, data, runtime }  <-  ai  <-  cli / examples
```

- `core` 不依赖任何上层；`api`/`data`/`runtime` 只依赖 `core`；`ai` 可依赖 `core`/`data`/`runtime`。
- `ModuleGraph` 额外支持 `allowed`（收紧允许依赖集合）与 `internal`（禁止非 internal 模块依赖），检查 `duplicate_name`、`self_dependency`、`missing_dependency`、`dependency_not_allowed`、`internal_dependency`、`cycle`（含闭环路径）、`orphan`（warn）、`too_many_dependencies`（warn），并计算拓扑初始化顺序。
- `gmodu doctor <dir>` 做源码级导入扫描，防止“声明了分层但在代码里直接跨层 import”。

## 3. 与 zmodu 的实现差异（事实边界）

| 机制 | zmodu (Zig 0.17.1) | gmodu (Grace v0.5.3) |
|---|---|---|
| 路由表展开 | `pub const routes` + `inline for` 编译期展开 | `Vec[RouteSpec]` 显式表 + `Router.validate()` / `gmodu check` 接流量前强校验 |
| 代码生成 | `zmodu scaffold` 生成模块与 Agent 规格 | `gmodu scaffold <schema.sql> --name ... [--out dir]` 纯字符串模板生成器（不写任意 AST；上游 Grace 无 `@ast_macro`） |
| 身份传递 | `ctx.user_data` / `ctx.getAttr("tenant_id")` | router 层验签后直接执行 auth/RBAC/tenant 门禁，不向 handler 注入客户端可伪造的身份头 |
| Worker | Actor + `error.Full` + 监督树 + HotBus | `WorkerMailbox` + `Supervisor`（三种策略）+ `HotBus` + `WorkerPool`，满时返回 `false` |
| 数据层 | SQLx 驱动（SQLite/Postgres/MySQL）+ ORM + Outbox + RESP Redis | 纯 Grace `std.sqlite`/`std.postgres` + 迁移 + Outbox 重试/死信 + Singleflight + `data.redis` RESP2；无 ORM/MySQL |
| 集群与锁 | Raft + ClusterView + 分布式表锁 | `runtime.cluster.ClusterView`（确定性读侧路由/Quorum）+ `runtime.dlock`（fencing token 租约锁）；无 Raft 日志复制 |
| 观测与导出 | Prometheus + OTLP | `api.metrics` 文本 exposition + `api.tracing` OTLP JSON + `api.grpc`/`api.otlp_export` wire 编码；无完整 HTTP/2 gRPC 服务端传输 |
| AI 策略包 | 策略签名与审计 | `ai.policy_bundle` Ed25519 签名/canonical JSON 防篡改 + `gmodu policy check` |
| FFI 沙箱 | 可选 sandbox | Grace 两级 FFI + `std.wasm_sandbox` SFI + Landlock/Seatbelt（由 std 提供） |

## 4. Grace 所有权与 RAII 约束

Grace 的 `Vec`/`StrVec`/`Dict`/`Sqlite` 等是 RAII handle。把含这些字段的 struct 作为另一个 struct 的字段再调用 `mut self` 方法会产生浅拷贝与双重释放风险。因此：

- `Application.from_graph(name, take graph)` 消费 `ModuleGraph`，只保留纯值预检结果（`report` / `start_order` / `started`）。
- `Router.install(take self, ...)` 消费路由器并把表移动到进程级静态槽位，供非捕获 `fn(Request) -> Response` 入口使用。
- 事件与回调尽量传借用参数，或显式 `copy_str` 后再存入容器。

## 5. 路线图

- **P0（已交付，含 0.4.0 生产门禁）**：模块图、路由门禁、JWT/RBAC/多租户、SQLite+Outbox、有界邮箱、Fail-Closed AI Guard + EvalSuite + CLI 门禁 + 参考应用；单 worker 强约束与静态槽位清单（`runtime.guardrails`）、SQLite 持久化租约/审批（`data.durable_state`）、密钥准入（`core.secret`）、HTTP 分阶段超时预算（`api.timeout`）、`gmodu ci` 接入 `grace test`。
- **P1（已交付）**：Singleflight、Outbox 指数退避重试与死信、监督树（`one_for_one`/`one_for_all`/`rest_for_one`）、HotBus、WorkerPool、OpenAPI 请求体 JSON Schema。
- **P2（已交付）**：`scaffold` SQL 骨架生成器、Prometheus 文本指标、OTLP JSON + gRPC/Protobuf wire 编码、`data.redis` RESP2 客户端、`ClusterView` + 租约分布式锁、Ed25519 策略包签名与 CLI 验签、OpenAPI JSON Schema 构造器。
- **P3-a（已交付，0.5.0）**：`runtime.raft` 确定性复制/成员变更状态机、`ai.keyring` kid 版本化密钥轮换与撤销、`api.extract` + `api.validator` 声明式提取与 DTO 校验、`data.check_sql` + `gmodu check-sql` 离线 SQL 门禁、`gmodu scaffold-full` 可编译分层代码生成。
- **P3-b（已交付，0.6.0）**：`runtime.raft_store` SQLite 日志/元数据持久化与快照压缩、`data.scope_sql` 无撞号 `$N` 重编号、`cli.entity_spec` 只读租户 EntitySpec 与 fail-closed Agent 绑定、`api.otlp_client` HTTP/2+gRPC 上报客户端（含 fail_open）、`data.repository` 租户作用域参数化 CRUD。
- **P3-c（已交付，0.7.0）**：`runtime.raft_transport` RPC 编解码/心跳/带超时 TCP 发送、`api.grpc_server` 基于 `std.h2` 的 unary gRPC 服务端传输、`api.sampling` 确定性 OTLP 采样、`ai.kms` 本地密封清单/环境密钥 provider 抽象（非外部 HSM 网络协议）。
- **P3-d（部分交付，0.8.0）**：`runtime.raft_cluster` 确定性多节点选举/投票/心跳/多数派提交/快照追赶与脑裂防护；`cli.context` 单模块公开契约摘要、`cli.rules.explain` 规则解释、`cli.audit_rules` b32/b33/b34/b35 治理门禁与 `cli.ci_report` JSON/限流日志。
- **P3-d（剩余）**：外部云 KMS/HSM 网络后端、真正多 worker 状态独占/无锁模型（需 Grace 静态 race freedom 支撑）；另有 MySQL 驱动、Raft 真实网络心跳自动驱动与慢连接物理超时内核接入。
