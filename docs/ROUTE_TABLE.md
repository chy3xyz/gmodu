# Route Table, Auth & Tenant Isolation

## 1. 声明式路由

每个路由是 `api.route.RouteSpec`：

```grace
routes.push(RouteSpec.new(
    "DELETE", "/orders/:id", h_delete_order,
    RouteMeta.new()
        .with_permission("order:cancel")
        .with_roles("admin|ops")
        .with_summary("cancel order"),
))
```

默认鉴权为 `AUTH_JWT`（`RouteMeta.new()`）；显式 `.public()` 或 `.optional()` 可放宽。
**Fail-closed 校验**：`public` 路由不得携带 `permission` 或 `roles` 元数据，否则 `validate_routes` 报 `fatal|public_route_with_auth_metadata`。

## 2. 预检清单（接流量前执行）

`validate_routes` + `gmodu doctor` 检查：

- 路径以 `/` 开头、无 `//`、无尾斜杠、`:param` 为合法标识符、`*wild` 仅在末段；
- HTTP method 合法（`GET|POST|PUT|PATCH|DELETE|*`）；
- 同 method + 同 pattern 冲突 → `route_conflict`；
- `auth` 模式合法，public 路由不得带鉴权元数据。

`Router.install` 在发现任何 fatal finding 时返回 `false`，应用不得调用 `listen`。

## 3. 请求门禁顺序

`api.middleware.authorize` 按固定顺序执行，任一步失败即返回 RFC 7807 `Problem`，handler 不被调用：

1. 请求体大小 > `max_body_bytes` → `413 payload_too_large`
2. 令牌桶无可用令牌 → `429 rate_limited`
3. `auth == public` → 放行
4. 无 `Authorization: Bearer` → `401 unauthenticated`
5. HS256 验签（恒定时间比较）/ 过期 / audience → `401 token_invalid | token_expired`
6. `X-Gmodu-Tenant` 与签名 tenant claim 不一致 → `403 tenant_mismatch`
7. `roles` 与门户策略检查、细粒度 `permission`（token claim 或 RBAC 目录）→ `403 forbidden`

`auth == optional` 在缺失或无效 token 时放行，有效 token 时仍执行 tenant/roles/permission 检查。

## 5. 声明式提取与 DTO 校验

handler 可通过 `api.extract`（`param_i64`、`query_str`、`header_str`、`json_str`、`json_i64`）做类型化范围提取，并用 `api.validator.FieldRule` 声明必填、长度与整数范围；校验失败统一返回 RFC 7807 `422 validation_failed`，附带 `errors` 明细。`data.check_sql` 与 `gmodu check-sql` 在 CI 中静态核对 SQL 占位符与单引号插值风险。

## 6. 超时预算与并发约束

`api.timeout.TimeoutBudget` 定义 `header_ms` / `read_ms` / `idle_ms` 与 `max_body_bytes`；`Router.new` 的 body 限额来自预算，响应头 `X-Gmodu-Timeout-Budget` 公开预算契约。生产应用必须在 `HttpServer` 构造时锁定 `workers(1)`，并由 `runtime.guardrails.enforce_single_worker` 在启动前强校验——Grace v0.5.3 尚无 race freedom 静态证明，`static mut` 路由/策略槽位仅允许受控单 worker。

## 4. OpenAPI

`api.route.openapi_json(service, routes)` 导出 OpenAPI 3.0.3 路径与 `x-gmodu` 鉴权元数据（`auth`/`permission`/`roles`），使文档同时充当可审阅的鉴权目录。
