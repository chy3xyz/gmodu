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

# 生成可编译的 Grace 分层模块（需置于 gmodu 包/工作区内）
$GRACE_BIN run src/cli/gmodu.grace -- scaffold-full schema.sql --name shop --out ./src/app

# 离线 SQL 占位符与注入风险检查
$GRACE_BIN run src/cli/gmodu.grace -- check-sql .

# 从 SQL 生成只读、租户隔离的 EntitySpec 与 fail-closed Agent 绑定
$GRACE_BIN run src/cli/gmodu.grace -- entity-spec schema.sql

# 签发/校验 Ed25519 策略包（防篡改）
$GRACE_BIN run src/cli/gmodu.grace -- policy demo
$GRACE_BIN run src/cli/gmodu.grace -- policy check bundle.json

# 单模块公开契约摘要（配置 AI/Agent 工具边界，不输出实现体）
$GRACE_BIN run src/cli/gmodu.grace -- context . --module api --format compact

# 规则目录与单条规则解释
$GRACE_BIN run src/cli/gmodu.grace -- explain-rule --list
$GRACE_BIN run src/cli/gmodu.grace -- explain-rule b32

# 全量门禁（JSON 精简报告）
$GRACE_BIN run src/cli/gmodu.grace -- ci . --json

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
| `api` | `route`, `router`, `middleware`, `jwt`, `rbac`, `metrics`, `tracing`, `schema`, `grpc`, `otlp_export` | 声明式路由表、OpenAPI+JSON Schema、JWT/RBAC/租户、令牌桶、Prometheus/OTLP、gRPC wire 编码 |
| `data` | `migrate`, `outbox`, `cache`, `singleflight`, `retry`, `redis` | SQLite 迁移、事务性 Outbox+重试/死信、分片缓存、同 key 去重、RESP2 Redis 客户端与有界 Pipeline |
| `runtime` | `worker`, `supervisor`, `hotbus`, `pool`, `cluster`, `dlock` | 有界邮箱、三种监督策略、HotBus、WorkerPool、ClusterView 读侧路由、租约分布式锁 |
| `ai` | `guard`, `audit`, `evalsuite`, `policy_bundle` | 默认拒绝 Guard、审批过期、脱敏审计、JSONL 回放与策略 Diff、Ed25519 签名策略包 |
| `cli` | `gmodu`, `scaffold` | `doctor` / `harden` / `ci` / `check` / `scaffold` / `policy` / `selftest` |

## 与 zmodu 核心能力对照

| zmodu 能力 | gmodu 实现 | 状态 |
|---|---|---|
| `ModuleGraph`（缺依赖/成环/重名/_allowed_dependencies_/internal） | `core.module.ModuleGraph` + `Application.from_graph` | 已实现 |
| `ComptimeRouter`（路由表/鉴权元数据/OpenAPI） | `api.route` + `api.router` + 启动前 fail-closed 校验 | 已实现（预检门禁，非 Zig `inline for`） |
| JWT + 多门户 RBAC + 多租户 | `api.jwt` + `api.rbac`（恒定时间验签、租户声明校验） | 已实现 |
| HTTP/1.1 + HTTP/2 + TLS 1.3 + WS + SSE | 复用 `std.http` / `std.h2` / `std.tls` / `std.ws` / `std.sse` | 底座已具备，框架未额外封装 |
| SQLx / ORM / Migration / Outbox | `std.sqlite` + `data.migrate` + `data.outbox` | 核心已实现（无 ORM / MySQL） |
| Redis RESP 客户端 | `data.redis`（GET/SET/DEL/INCR/PING + 有界 Pipeline） | 已实现（RESP2 编解码 + TCP） |
| ShardedCache / Singleflight | `data.cache.ShardedCache` + `data.singleflight.Singleflight` | 核心已实现（TTL 抖动、满拒绝、同 key 去重） |
| Outbox 重试与死信 | `data.retry.drain_with_policy`（指数退避 + `gmodu_dead_letter`） | 已实现 |
| 有界邮箱 Worker / 监督树 | `runtime.worker` + `supervisor` + `hotbus` + `pool` | 已实现（有界邮箱、三种监督策略、Fanout、WorkerPool） |
| Fail-Closed `ai.Guard` / EvalSuite / TraceLog | `ai.guard` + `ai.audit` + `ai.evalsuite` | 核心已实现 |
| `scaffold` / `doctor` / `harden` / `ci` | `gmodu scaffold` / `doctor` / `harden` / `ci` | 已实现（SQL -> 分层模块与 AGENTS 骨架） |
| Prometheus `/metrics` / OTLP JSON | `api.metrics.Registry` + `api.tracing.TraceLog` | 已实现（文本 exposition + OTLP JSON spans） |
| gRPC / OTLP wire 编码 | `api.grpc` + `api.otlp_export` + `api.grpc_server` | 已实现（帧/Varint/Protobuf/`grpc-status` trailer + HTTP/2 unary 服务端传输） |
| ClusterView / 分布式锁 / 策略包 | `runtime.cluster` + `runtime.dlock` + `ai.policy_bundle` | 读侧路由 + Quorum + fencing token + Ed25519 策略验签 |
| Raft 复制 / 策略审批持久化 | `runtime.raft` + `runtime.raft_store` + `runtime.raft_transport` + `runtime.raft_cluster` + `data.durable_state` | 已实现（确定性多节点选举/快照追赶 + SQLite 持久化；外部网络传输由调用方驱动） |
| `context --module` / `explain-rule` / `ci --json` | `cli.context` + `cli.rules` + `cli.ci_report` | 已实现（公开契约摘要、规则解释、限流 JSON 报告） |

## 0.8.0 新增能力

- **Raft 多节点集群驱动**：`runtime.raft_cluster` 以确定性错峰选举超时、投票授权与多数派判定、leader 心跳、日志多数派提交与落后节点 `install_snapshot` 追赶串起 `raft`/`raft_store`/`raft_transport`；同 term 单 leader 脑裂防护可静态检查。`shop_api` 启动完成三节点确定性选举并在订单提交时推进集群复制。
- **模块公开契约摘要**：`gmodu context <dir> [--module name] [--format json|compact|text]` 抽取 `public_files`/`public_functions`/`public_types`/`routes`/`dependencies`，不输出私有函数与实现体（对齐 zmodu `context --module`）。
- **规则解释与治理门禁**：`gmodu explain-rule <id | --list>` 输出 summary/exact_condition/bad_example/good_example/ignore_syntax/fix_hint；`cli.audit_rules` 新增 b32（缺租户列 WHERE，阻断）、b33/b34/b35（advisory）与 `// audit: ignore <rule>` 豁免；`gmodu ci --json` 输出精简报告与限流错误日志。

## 0.7.0 新增能力

- **Raft RPC 传输**：`runtime.raft_transport` 提供 `RequestVote`/`AppendEntries`/`Heartbeat`/`InstallSnapshot` JSON 编解码、`handle_rpc_with_stats` 状态机分发、确定性心跳节奏与带超时的 TCP 发送（失败优雅降级）。
- **HTTP/2 gRPC 服务端**：`api.grpc_server` 基于 `std.h2.H2ServerConn` 实现 unary 方法注册、5 字节帧分发、`grpc-status` trailer 与每连接 16 请求上限的 `serve_one_tcp`。
- **OTLP 采样与 KMS Provider**：`api.sampling` 提供 always_on/off 与确定性 `trace_id_ratio`（千分比 + 有界 `max_traces`）；`ai.kms` 提供环境变量与密封清单 provider（密钥准入 + kid 白名单，统计信息永不输出明文）。`shop_api` 用采样门禁控制 span 写入，用密封清单 provider 管理签名密钥。

## 0.6.0 新增能力

- **Raft 持久化与快照**：`runtime.raft_store` 将 term/投票/commit/日志/快照写入 SQLite（`gmodu_raft_log`/`gmodu_raft_meta`/`gmodu_raft_snapshot`），支持 `to_bytes`/`from_bytes` 重启恢复与日志压缩；`shop_api` 订单事件同时落持久化日志。
- **租户作用域 SQL**：`data.scope_sql.render_scoped` 将 scope 的 `$N` 自动重编号到 `head_args` 之后，避免参数撞号把值绑进租户条件；`tenant_scope` 做标识符白名单校验。
- **FDE EntitySpec / Agent 绑定**：`gmodu entity-spec <schema.sql>` 输出只读、租户隔离的 `EntitySpec`（自动排除 `password`/`secret`/`token`/`hash` 等敏感列）与 fail-closed `shadow` Agent 绑定。
- **OTLP/gRPC 上报客户端**：`api.otlp_client` 走 `std.h2` HTTP/2 + gRPC 帧，支持 TLS/h2c 与 `fail_open`（上报失败不影响主请求；由独立 exporter 进程调用以避开 handler 的 `with net.Tcp` 能力行）。
- **租户作用域仓储**：`data.repository` 提供标识符白名单 + `sql_quote` 参数化的 `insert`/`find_tenant`/`update_tenant`/`delete_tenant`。

## 0.5.0 新增能力

- **声明式提取与校验**：`api.extract`（path/query/header/JSON 类型化提取与范围检查）、`api.validator`（`FieldRule` 必填/长度/整数范围，422 `validation_failed` RFC7807）。
- **离线 SQL 检查**：`data.check_sql` + `gmodu check-sql <dir>`，静态核对 `?` / `$N` 占位符平衡与单引号插值注入风险，已纳入 `gmodu ci`。
- **Raft 复制状态机**：`runtime.raft`（term/选举/多数派提交/日志复制/joint 成员变更的确定性状态机，网络传输留待后续）。
- **版本化密钥环**：`ai.keyring`（kid 轮换、旧密钥验签宽限期、撤销、`sign_hs256`/`verify_hs256`）；`POST /auth/rotate` 演示签发密钥实时轮换，旧 token 立即失效。
- **可编译脚手架**：`gmodu scaffold-full` 从 SQL 生成可直接 `grace check` 通过的 model/repository/api/package 分层模块。

## P0 生产门禁（0.4.0）

- **单 worker 强约束**：`runtime.guardrails.enforce_single_worker(1)` 在启动前拒绝 `workers != 1`（Grace v0.5.3 无 race freedom 证明，`static mut` 仅允许受控单 worker）；`WorkerPolicy.gate` 可校验允许的静态槽位清单。
- **持久化租约与审批**：`data.durable_state` 把 fencing token 租约与 AI 审批写入 SQLite（`gmodu_leases` / `gmodu_approvals`），跨进程/重启有效；`POST /ai/approve` 写审批、`POST /outbox/drain` 校验 leader 租约后执行重试。
- **密钥准入**：`core.secret.validate_secret` 拒绝空、默认开发口令、短与低熵串；生产启动要求 `GMODU_SECRET` ≥32 高熵字符，否则 fail-closed 退出。
- **HTTP 超时预算**：`api.timeout.TimeoutBudget` 提供 header/read/idle 阶段预算与 body 限额，响应头 `X-Gmodu-Timeout-Budget` 公开预算契约。
- **CI 测试门禁**：`gmodu ci` 现直接调用 `$GRACE_BIN test --checked-arith` 扫描 `tests/*.grace` 并汇总失败。

## 生产加固（基于 Grace v0.5.3 加固补丁）

`package.grace` 与 `tools/ci_check.sh` 默认启用 Grace 生产加固：

- `ffi: .Deny`：根清单与 `std` 依赖均拒绝外部 FFI，`grace audit src/cli/gmodu.grace --strict-ffi` 报告 `0 extern block(s)`；
- 最小权限 `caps` / `test_caps`：仅授予实际使用的 `[.Stdio, .FsRead, .FsWrite, .NetListen, .NetHttp, .NetTcp, .Clock, .Env]`，新增能力需经最小权限评估；
- `--checked-arith`：所有 `grace test`、`grace run`、`grace build` 均开启有符号整数溢出陷阱；哈希等有意环绕运算显式用 `.wrapping_mul` 与位掩码（见 `data.cache.hash`）；
- `NO_COLOR=1`：CI 中 grepping CLI 输出时避免 TTY/颜色干扰；
- 运行时 trap 自带 `file:line`，便于定位负向用例。

## 设计边界（诚实说明）

- **预检而非 Zig 编译期 `inline for`**：Grace v0.5.3 没有 `@ast_macro` 或 comptime tuple 展开，`RouteSpec` 表由 `Router.validate()` 与 `gmodu check/doctor` 在接流量前强校验并阻断，等价于 zmodu 的 `doctor` 门而非 `comptime` 报错。
- **零运行期反射**：依赖注入与路由必须显式声明；不提供全局状态注入黑魔法。
- **显式所有权**：含 RAII handle 的图对象通过 `take` 转移所有权（`Application.from_graph`），避免浅拷贝与双重释放。
- **单进程身份校验**：鉴权在 router 层完成，不向 handler 转发客户端可篡改的身份头；多 worker 下鉴权结果仍一致。

详见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)、[docs/ROUTE_TABLE.md](docs/ROUTE_TABLE.md)、[docs/FAIL_CLOSED_AI.md](docs/FAIL_CLOSED_AI.md) 与 [AGENTS.md](AGENTS.md)。

## 许可证

MIT
