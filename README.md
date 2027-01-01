# gmodu

**用 Grace 构建的模块化单体与 Fail-Closed AI 后端框架** —— 单一原生二进制、零 GC、零外部链接器、能力衰减与静态验证。

gmodu 以 [zmodu](https://github.com/chy3xyz/zmodu) 的核心架构契约为蓝本，在 [Grace v0.5.3](https://github.com/egoist/grace) 上重新实现：模块依赖图预检、声明式路由与鉴权目录、事务性 Outbox、有界邮箱 Worker、默认拒绝的 AI Guard，以及确定性离线 EvalSuite / TraceLog 回放。

## 快速开始

需要 Grace v0.5.3 编译器（`$GRACE_BIN`，默认 `../grace/build/grace`）：

```sh
# 内置门禁与自检
$GRACE_BIN run src/cli/gmodu.grace -- ci .

# 端到端 HTTP 参考应用自检（临时端口）
$GRACE_BIN run examples/shop_api.grace -- --self-test

# 启动参考应用
GMODU_SECRET='your-32-byte-secret' $GRACE_BIN run examples/shop_api.grace -- --port 8080

# 从 SQL schema 生成分层骨架（默认打印；--out 显式落盘）
$GRACE_BIN run src/cli/gmodu.grace -- scaffold schema.sql --name shop --out ./out

# 全量测试
./tools/ci_check.sh
```

## 分层架构

```
core  <-  { api, data, runtime }  <-  ai  <-  cli / examples
```

| 层 | 模块 | 职责 |
|---|---|---|
| `core` | `module`, `app`, `problem`, `eventbus` | 模块图校验、拓扑序、pre-serve 门禁、RFC 7807 错误、有界事件日志 |
| `api` | `route`, `router`, `middleware`, `jwt`, `rbac` | 声明式路由表、路径/冲突校验、HS256 JWT、多门户 RBAC、租户隔离、令牌桶限流、OpenAPI |
| `data` | `migrate`, `outbox`, `cache` | 版本化 SQLite 迁移、事务性 Outbox、分片有界缓存（确定性 TTL 抖动） |
| `runtime` | `worker`, `supervisor`, `hotbus`, `pool` | 有界邮箱（满时拒绝而非静默膨胀）、三种监督策略（`one_for_one` / `one_for_all` / `rest_for_one`）、有界 HotBus 扇出、独占状态 WorkerPool |
| `ai` | `guard`, `audit`, `evalsuite` | 默认拒绝 Guard（`.enforce`/`.shadow`）、审批过期、脱敏审计、JSONL 回放与策略 Diff |
| `cli` | `gmodu`, `scaffold` | `doctor` / `harden` / `ci` / `check` / `selftest` 门禁；`scaffold` 从 SQL 生成分层骨架 |

## 与 zmodu 核心能力对照

| zmodu 能力 | gmodu 实现 | 状态 |
|---|---|---|
| `ModuleGraph`（缺依赖/成环/重名/_allowed_dependencies_/internal） | `core.module.ModuleGraph` + `Application.from_graph` | 已实现 |
| `ComptimeRouter`（路由表/鉴权元数据/OpenAPI） | `api.route` + `api.router` + 启动前 fail-closed 校验 | 已实现（预检门禁，非 Zig `inline for`） |
| JWT + 多门户 RBAC + 多租户 | `api.jwt` + `api.rbac`（恒定时间验签、租户声明校验） | 已实现 |
| HTTP/1.1 + HTTP/2 + TLS 1.3 + WS + SSE | 复用 `std.http` / `std.h2` / `std.tls` / `std.ws` / `std.sse` | 底座已具备，框架未额外封装 |
| SQLx / ORM / Migration / Outbox | `std.sqlite` + `data.migrate` + `data.outbox` | 核心已实现（无 ORM / MySQL / Redis） |
| ShardedCache / Singleflight | `data.cache.ShardedCache` + `data.singleflight.Singleflight` | 核心已实现（TTL 抖动、满拒绝、同 key 去重） |
| Outbox 重试与死信 | `data.retry.drain_with_policy`（指数退避 + `gmodu_dead_letter`） | 已实现 |
| 有界邮箱 Worker / 监督树 | `runtime.worker` + `supervisor` + `hotbus` + `pool` | 已实现（有界邮箱、三种监督策略、Fanout、WorkerPool） |
| Fail-Closed `ai.Guard` / EvalSuite / TraceLog | `ai.guard` + `ai.audit` + `ai.evalsuite` | 核心已实现 |
| `scaffold` / `doctor` / `harden` / `ci` | `gmodu scaffold` / `doctor` / `harden` / `ci` | 已实现（SQL -> 分层模块与 AGENTS 骨架） |
| Prometheus `/metrics` / OTLP JSON | `api.metrics.Registry` + `api.tracing.TraceLog` | 已实现（文本 exposition + OTLP JSON spans） |
| gRPC / Redis / Raft / OTLP gRPC exporter | — | 未实现（见 `docs/ARCHITECTURE.md`） |

## 设计边界（诚实说明）

- **预检而非 Zig 编译期 `inline for`**：Grace v0.5.3 没有 `@ast_macro` 或 comptime tuple 展开，`RouteSpec` 表由 `Router.validate()` 与 `gmodu check/doctor` 在接流量前强校验并阻断，等价于 zmodu 的 `doctor` 门而非 `comptime` 报错。
- **零运行期反射**：依赖注入与路由必须显式声明；不提供全局状态注入黑魔法。
- **显式所有权**：含 RAII handle 的图对象通过 `take` 转移所有权（`Application.from_graph`），避免浅拷贝与双重释放。
- **单进程身份校验**：鉴权在 router 层完成，不向 handler 转发客户端可篡改的身份头；多 worker 下鉴权结果仍一致。

详见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)、[docs/ROUTE_TABLE.md](docs/ROUTE_TABLE.md)、[docs/FAIL_CLOSED_AI.md](docs/FAIL_CLOSED_AI.md) 与 [AGENTS.md](AGENTS.md)。

## 许可证

MIT
