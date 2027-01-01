// Tenant-scoped SQL rendering: placeholder renumbering and identifier safety.

use std.str
use data.scope_sql

test "render_scoped shifts $$1..$$n past head_args without collision" {
    let head = "SELECT id FROM orders WHERE user_id = $$1 AND status = $$2"
    let scope = " AND (orders.tenant_id = $$1 OR orders.org_id = $$2)"
    let r = scope_sql.render_scoped(head, scope, 2)
    assert r.valid
    assert str.eq(r.code, "")
    assert r.arg_count == 4
    assert str.eq(r.sql, head + " AND (orders.tenant_id = $$3 OR orders.org_id = $$4)")
}

test "render_scoped composes with tenant_scope and preserves reverse placeholder order" {
    let head = "SELECT id FROM orders WHERE status = $$1"
    let scope = scope_sql.tenant_scope("orders", "tenant_id")
    let r = scope_sql.render_scoped(head, scope, 1)
    assert r.valid
    assert r.arg_count == 2
    assert str.eq(r.sql, "SELECT id FROM orders WHERE status = $$1 AND \"orders\".\"tenant_id\" = $$2")

    let rev = scope_sql.render_scoped("SELECT 1", " AND a = $$2 AND b = $$1", 3)
    assert rev.valid
    assert rev.arg_count == 5
    assert str.eq(rev.sql, "SELECT 1 AND a = $$5 AND b = $$4")
}

test "render_scoped rejects gaps, zero, duplicates, empty scope and negative head_args" {
    let gap = scope_sql.render_scoped("SELECT 1", " AND a = $$1 AND b = $$3", 2)
    assert !gap.valid
    assert str.eq(gap.code, scope_sql.ERR_PARAM_GAP)
    assert gap.arg_count == 0

    let zero = scope_sql.render_scoped("SELECT 1", " AND a = $$0", 2)
    assert !zero.valid
    assert str.eq(zero.code, scope_sql.ERR_PARAM_ZERO)

    let dup = scope_sql.render_scoped("SELECT 1", " AND a = $$1 AND b = $$1", 1)
    assert !dup.valid
    assert str.eq(dup.code, scope_sql.ERR_PARAM_GAP)

    let empty = scope_sql.render_scoped("SELECT 1", " AND a = 1", 2)
    assert !empty.valid
    assert str.eq(empty.code, scope_sql.ERR_SCOPE_EMPTY)

    let neg = scope_sql.render_scoped("SELECT 1", " AND a = $$1", -1)
    assert !neg.valid
    assert str.eq(neg.code, scope_sql.ERR_PARAM_GAP)
}

test "render_args counts positional ? placeholders and adds extra_args" {
    let a = scope_sql.render_args("SELECT id FROM t WHERE a = ? AND b = ?", 1)
    assert a.valid
    assert str.eq(a.code, "")
    assert a.arg_count == 3
    assert str.eq(a.sql, "SELECT id FROM t WHERE a = ? AND b = ?")

    let b = scope_sql.render_args("SELECT * FROM t WHERE s = '?' AND id = ? -- ?", 2)
    assert b.valid
    assert b.arg_count == 3

    let c = scope_sql.render_args("SELECT 1", 4)
    assert c.valid
    assert c.arg_count == 4

    let neg = scope_sql.render_args("SELECT ?", -1)
    assert !neg.valid
    assert str.eq(neg.code, scope_sql.ERR_PARAM_GAP)
}

test "tenant_scope quotes valid identifiers and rejects injection attempts" {
    assert str.eq(scope_sql.tenant_scope("orders", "tenant_id"), " AND \"orders\".\"tenant_id\" = $$1")
    assert str.eq(scope_sql.tenant_scope("_t2", "Org_Id"), " AND \"_t2\".\"Org_Id\" = $$1")
    assert str.eq(scope_sql.tenant_scope("orders; DROP TABLE users", "tenant_id"), "")
    assert str.eq(scope_sql.tenant_scope("orders", "tenant_id = 1 OR 1=1"), "")
    assert str.eq(scope_sql.tenant_scope("1orders", "tenant_id"), "")
    assert str.eq(scope_sql.tenant_scope("", "tenant_id"), "")
    assert str.eq(scope_sql.tenant_scope("orders", ""), "")
}

test "render_scoped ignores dollar placeholders inside SQL literals and comments" {
    let r = scope_sql.render_scoped("SELECT 1", " AND note = '$$1' -- $$9\n AND tenant_id = $$1", 2)
    assert r.valid
    assert r.arg_count == 3
    assert str.contains(r.sql, "note = '$$1'")
    assert str.contains(r.sql, "-- $$9")
    assert str.contains(r.sql, "tenant_id = $$3")
}
