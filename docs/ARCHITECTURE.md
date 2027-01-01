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
| 代码生成 | `zmodu scaffold` 生成模块与 Agent 规格 | 未实现；上游 Grace 无 `@ast_macro`，需外部生成器 |
| 身份传递 | `ctx.user_data` / `ctx.getAttr("tenant_id")` | router 层验签后直接执行 auth/RBAC/tenant 门禁，不向 handler 注入客户端可伪造的身份头 |
| Worker | Actor + `error.Full` + 监督树 + HotBus | 有界 `WorkerMailbox`（满返回 `false`）+ 重启预算，单 worker 独占状态 |
| 数据层 | SQLx 驱动（SQLite/Postgres/MySQL）+ ORM + Outbox | 纯 Grace `std.sqlite`/`std.postgres` + 版本化迁移 + 事务性 Outbox；无 ORM/MySQL/Redis |
| FFI 沙箱 | 可选 sandbox | Grace 两级 FFI + `std.wasm_sandbox` SFI + Landlock/Seatbelt（由 std 提供） |

## 4. Grace 所有权与 RAII 约束

Grace 的 `Vec`/`StrVec`/`Dict`/`Sqlite` 等是 RAII handle。把含这些字段的 struct 作为另一个 struct 的字段再调用 `mut self` 方法会产生浅拷贝与双重释放风险。因此：

- `Application.from_graph(name, take graph)` 消费 `ModuleGraph`，只保留纯值预检结果（`report` / `start_order` / `started`）。
- `Router.install(take self, ...)` 消费路由器并把表移动到进程级静态槽位，供非捕获 `fn(Request) -> Response` 入口使用。
- 事件与回调尽量传借用参数，或显式 `copy_str` 后再存入容器。

## 5. 路线图

- **P0（已交付）**：模块图、路由门禁、JWT/RBAC/多租户、SQLite+Outbox、有界邮箱、Fail-Closed AI Guard + EvalSuite + CLI 门禁 + 参考应用。
- **P1**：Singleflight、Outbox 重试调度器、监督树与多 worker 状态独占模型、OpenAPI 请求体 JSON Schema。
- **P2**：`scaffold` 外部生成器、Prometheus/OTLP、gRPC/Redis 适配、策略包签名。
