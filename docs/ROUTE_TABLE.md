# Route Table, Auth & Tenant Isolation

## 1. Declarative Routes

Each route is an `api.route.RouteSpec`:

```grace
routes.push(RouteSpec.new(
    "DELETE", "/orders/:id", h_delete_order,
    RouteMeta.new()
        .with_permission("order:cancel")
        .with_roles("admin|ops")
        .with_summary("cancel order"),
))
```

The default auth mode is `AUTH_JWT` (`RouteMeta.new()`); explicitly call `.public()` or `.optional()` to relax it.
**Fail-closed validation**: a `public` route must not carry `permission` or `roles` metadata; otherwise `validate_routes` reports `fatal|public_route_with_auth_metadata`.

## 2. Preflight Checklist (before serving traffic)

`validate_routes` + `gmodu doctor` check:

- Path starts with `/`, contains no `//`, has no trailing slash, `:param` is a valid identifier, and `*wild` appears only in the final segment;
- HTTP method is valid (`GET|POST|PUT|PATCH|DELETE|*`);
- Same method + same pattern conflict -> `route_conflict`;
- `auth` mode is valid, and public routes carry no auth metadata.

`Router.install` returns `false` on any fatal finding; the application must not call `listen`.

## 3. Request Gate Order

`api.middleware.authorize` executes in a fixed order; any failure returns an RFC 7807 `Problem` and the handler is never called:

1. Body size > `max_body_bytes` -> `413 payload_too_large`
2. No token available in the token bucket -> `429 rate_limited`
3. `auth == public` -> allow
4. Missing `Authorization: Bearer` -> `401 unauthenticated`
5. HS256 signature verification (constant-time comparison) / expiry / audience -> `401 token_invalid | token_expired`
6. `X-Gmodu-Tenant` does not match the signed tenant claim -> `403 tenant_mismatch`
7. `roles` and portal policy check, fine-grained `permission` (token claim or RBAC catalog) -> `403 forbidden`

`auth == optional` allows requests with a missing or invalid token, but still enforces tenant/roles/permission checks when a valid token is present.

## 4. OpenAPI

`api.route.openapi_json(service, routes)` exports OpenAPI 3.0.3 paths with `x-gmodu` auth metadata (`auth`/`permission`/`roles`), so the documentation doubles as a reviewable auth catalog.

## 5. Declarative Extraction and DTO Validation

Handlers can use `api.extract` (`param_i64`, `query_str`, `header_str`, `json_str`, `json_i64`) for typed, range-checked extraction, and `api.validator.FieldRule` to declare required fields, lengths, and integer ranges; validation failures uniformly return RFC 7807 `422 validation_failed` with `errors` details. `data.check_sql` and `gmodu check-sql` statically check SQL placeholders and single-quote interpolation risks in CI.

## 6. Timeout Budgets and Concurrency Constraints

`api.timeout.TimeoutBudget` defines `header_ms` / `read_ms` / `idle_ms` and `max_body_bytes`; `Router.new` derives its body limit from the budget, and response header `X-Gmodu-Timeout-Budget` exposes the budget contract. Production applications must lock `workers(1)` when constructing `HttpServer`, with `runtime.guardrails.enforce_single_worker` enforcing it before startup — latest Grace adds race-freedom prototype diagnostics (`static_mut_data_race` / `captured_mut_data_race`), but full lock-free multi-worker proof is still absent, so `static mut` route/policy slots remain restricted to a controlled single worker.
