// Offline tests for data.query_ir (Unified Data P0-2).
// Verifies both dialect renderings, tenant fail-closed, strict SQL fragment
// grammar, bind ordering, placeholder balance and redacted JSON reports.

use std.str
use std.json.{validate as json_valid}
use data.query_ir
use data.check_sql

fn cols(items: StrVec) -> StrVec {
    items.clone()
}

fn count_qmarks(s: str) -> i64 {
    let n = str.len(s)
    var c: i64 = 0
    var i: i64 = 0
    while i < n {
        if str.byte_at(s, i) == 63 { c += 1 }
        i += 1
    }
    c
}

fn assert_failed(plan: query_ir.QueryPlan, code: str) {
    assert !plan.ok
    assert str.eq(plan.sql, "")
    assert str.eq(plan.count_sql, "")
    assert plan.bind_count == 0
    assert str.eq(plan.code, code)
}

test "valid_tenant enforces non-empty 64-byte ASCII allowlist" {
    assert query_ir.valid_tenant("42")
    assert query_ir.valid_tenant("tenant-A_1")
    assert query_ir.valid_tenant("aB09_-")
    var long = StringBuilder.new()
    var i: i64 = 0
    while i < 64 { long.push_str("a"); i += 1 }
    assert query_ir.valid_tenant(long.finish())

    assert !query_ir.valid_tenant("")
    assert !query_ir.valid_tenant("   ")
    assert !query_ir.valid_tenant(" tenant")
    assert !query_ir.valid_tenant("tenant;DROP")
    assert !query_ir.valid_tenant("tenant'1")
    assert !query_ir.valid_tenant("tenant\"1")
    assert !query_ir.valid_tenant("tenant-1 OR 1=1")
    assert !query_ir.valid_tenant("tenant@x")
    assert !query_ir.valid_tenant("租户")
    long.push_str("b")
    assert !query_ir.valid_tenant(long.finish())
}

test "postgres build_select renders head tenant bind and count companion" {
    var c = StrVec.new()
    c.push("id")
    c.push("status")
    let plan = query_ir.build_select("postgres", "life_contract", "tenant_id",
        c.clone(), "", "", 20, 0, "42")
    assert plan.ok
    assert str.eq(plan.dialect, "postgres")
    assert str.eq(plan.table, "life_contract")
    assert str.eq(plan.tenant_col, "tenant_id")
    assert str.eq(plan.sql, "SELECT id, status FROM life_contract WHERE tenant_id = $$1 LIMIT 20")
    assert str.eq(plan.count_sql, "SELECT count(*) FROM life_contract WHERE tenant_id = $$1")
    assert plan.bind_count == 1
    assert str.eq(plan.code, "")
    assert str.eq(check_sql.check_placeholder_balance(plan.sql), "")
    assert str.eq(check_sql.check_placeholder_balance(plan.count_sql), "")
}

test "postgres select renumbers where_sql placeholders past tenant bind" {
    let plan = query_ir.build_select("postgres", "healing_assessment", "tenant_id",
        StrVec.new(), "status = $$1 AND risk_score >= $$2 AND customer_id = $$3",
        "created_at desc", 50, 40, "tenant-7")
    assert plan.ok
    assert str.eq(plan.sql,
        "SELECT * FROM healing_assessment WHERE tenant_id = $$1 AND status = $$2 AND risk_score >= $$3 AND customer_id = $$4 ORDER BY created_at DESC LIMIT 50 OFFSET 40")
    assert str.eq(plan.count_sql,
        "SELECT count(*) FROM healing_assessment WHERE tenant_id = $$1 AND status = $$2 AND risk_score >= $$3 AND customer_id = $$4")
    assert plan.bind_count == 4
    assert str.eq(check_sql.check_placeholder_balance(plan.sql), "")
    assert str.eq(check_sql.check_placeholder_balance(plan.count_sql), "")
    assert str.contains(plan.sql, "customer_id = $$4")
    assert !str.contains(plan.sql, "customer_id = $$3")
}

test "sqlite select lowers numbered where placeholders to sequential question marks" {
    let plan = query_ir.build_select("sqlite", "life_contract", "tenant_id",
        StrVec.new(), "status = $$1 AND score > $$2", "id ASC", 10, 0, "acme_1")
    assert plan.ok
    assert str.eq(plan.dialect, "sqlite")
    assert str.eq(plan.sql,
        "SELECT * FROM life_contract WHERE tenant_id = ? AND status = ? AND score > ? ORDER BY id ASC LIMIT 10")
    assert str.eq(plan.count_sql,
        "SELECT count(*) FROM life_contract WHERE tenant_id = ? AND status = ? AND score > ?")
    assert plan.bind_count == 3
    assert count_qmarks(plan.sql) == 3
    assert count_qmarks(plan.count_sql) == 3
    assert !str.contains(plan.sql, "$")
}

test "build_count renders parameterized count for both dialects" {
    let pg = query_ir.build_count("postgres", "life_contract", "tenant_id",
        "status = $$1", "42")
    assert pg.ok
    assert str.eq(pg.sql, "SELECT count(*) FROM life_contract WHERE tenant_id = $$1 AND status = $$2")
    assert str.eq(pg.count_sql, pg.sql)
    assert pg.bind_count == 2
    assert str.eq(check_sql.check_placeholder_balance(pg.sql), "")

    let sq = query_ir.build_count("sqlite", "life_contract", "tenant_id",
        "status = $$1", "42")
    assert sq.ok
    assert str.eq(sq.sql, "SELECT count(*) FROM life_contract WHERE tenant_id = ? AND status = ?")
    assert str.eq(sq.count_sql, sq.sql)
    assert sq.bind_count == 2
    assert count_qmarks(sq.sql) == 2

    let bare = query_ir.build_count("postgres", "life_contract", "tenant_id", "", "42")
    assert bare.ok
    assert str.eq(bare.sql, "SELECT count(*) FROM life_contract WHERE tenant_id = $$1")
    assert bare.bind_count == 1
    assert str.eq(check_sql.check_placeholder_balance(bare.sql), "")
}

test "build_update renders tenant as bind1 value as bind2 id as bind3" {
    let pg = query_ir.build_update("postgres", "life_contract", "tenant_id", "status", "42")
    assert pg.ok
    assert str.eq(pg.sql, "UPDATE life_contract SET status = $$2 WHERE id = $$3 AND tenant_id = $$1")
    assert str.eq(pg.count_sql, "")
    assert pg.bind_count == 3
    assert str.eq(check_sql.check_placeholder_balance(pg.sql), "")

    let sq = query_ir.build_update("sqlite", "life_contract", "tenant_id", "status", "42")
    assert sq.ok
    assert str.eq(sq.sql, "UPDATE life_contract SET status = ? WHERE id = ? AND tenant_id = ?")
    assert sq.count_sql == ""
    assert sq.bind_count == 3
    assert count_qmarks(sq.sql) == 3
    assert !str.contains(sq.sql, "$")
}

test "invalid tenant fails closed on select count and update" {
    var long = StringBuilder.new()
    var i: i64 = 0
    while i < 65 { long.push_str("x"); i += 1 }
    var bad = StrVec.new()
    bad.push("")
    bad.push("   ")
    bad.push(long.finish())
    bad.push("42; DROP TABLE life_contract")
    bad.push("tenant'1")
    bad.push("租户")

    var j: i64 = 0
    while j < bad.len() {
        let t = bad.get(j)
        assert_failed(query_ir.build_select("postgres", "life_contract", "tenant_id",
            StrVec.new(), "", "", 10, 0, t), query_ir.ERR_TENANT_MISSING)
        assert_failed(query_ir.build_count("sqlite", "life_contract", "tenant_id", "", t),
            query_ir.ERR_TENANT_MISSING)
        assert_failed(query_ir.build_update("sqlite", "life_contract", "tenant_id",
            "status", t), query_ir.ERR_TENANT_MISSING)
        j += 1
    }
}

test "invalid dialect identifiers and keywords fail closed" {
    assert_failed(query_ir.build_select("mysql", "life_contract", "tenant_id",
        StrVec.new(), "", "", 10, 0, "42"), query_ir.ERR_INVALID_PLAN)
    assert_failed(query_ir.build_count("", "life_contract", "tenant_id", "", "42"),
        query_ir.ERR_INVALID_PLAN)
    assert_failed(query_ir.build_update("postgres", "life_contract; DROP TABLE x", "tenant_id",
        "status", "42"), query_ir.ERR_INVALID_PLAN)
    assert_failed(query_ir.build_update("mysql", "life_contract", "tenant_id", "status", "42"),
        query_ir.ERR_INVALID_PLAN)

    assert_failed(query_ir.build_count("postgres", "life_contract; DROP TABLE x", "tenant_id",
        "", "42"), query_ir.ERR_INVALID_PLAN)
    assert_failed(query_ir.build_count("postgres", "select", "tenant_id", "", "42"),
        query_ir.ERR_INVALID_PLAN)
    assert_failed(query_ir.build_count("postgres", "1table", "tenant_id", "", "42"),
        query_ir.ERR_INVALID_PLAN)
    assert_failed(query_ir.build_count("postgres", "life_contract", "tenant_id = 1 OR 1=1",
        "", "42"), query_ir.ERR_INVALID_PLAN)
    assert_failed(query_ir.build_count("postgres", "life_contract", "union", "", "42"),
        query_ir.ERR_INVALID_PLAN)
    assert_failed(query_ir.build_update("postgres", "life_contract", "tenant_id", "DROP", "42"),
        query_ir.ERR_INVALID_PLAN)
    assert_failed(query_ir.build_update("postgres", "life_contract", "tenant_id",
        "status; DELETE FROM x", "42"), query_ir.ERR_INVALID_PLAN)

    var c = StrVec.new()
    c.push("id")
    c.push("status, (SELECT password_hash FROM system_user)")
    assert_failed(query_ir.build_select("postgres", "life_contract", "tenant_id",
        c.clone(), "", "", 10, 0, "42"), query_ir.ERR_INVALID_PLAN)
    var kw = StrVec.new()
    kw.push("SELECT")
    assert_failed(query_ir.build_select("sqlite", "life_contract", "tenant_id",
        kw.clone(), "", "", 10, 0, "42"), query_ir.ERR_INVALID_PLAN)
}

test "limit and offset boundaries fail closed beyond contract" {
    let p1 = query_ir.build_select("postgres", "life_contract", "tenant_id",
        StrVec.new(), "", "", 1, 0, "42")
    assert p1.ok
    assert str.eq(check_sql.check_placeholder_balance(p1.sql), "")
    let p200 = query_ir.build_select("postgres", "life_contract", "tenant_id",
        StrVec.new(), "", "", 200, 1000000000, "42")
    assert p200.ok
    assert str.contains(p200.sql, "LIMIT 200")
    assert str.contains(p200.sql, "OFFSET 1000000000")
    assert str.eq(check_sql.check_placeholder_balance(p200.sql), "")

    assert_failed(query_ir.build_select("postgres", "life_contract", "tenant_id",
        StrVec.new(), "", "", 0, 0, "42"), query_ir.ERR_LIMIT)
    assert_failed(query_ir.build_select("postgres", "life_contract", "tenant_id",
        StrVec.new(), "", "", -5, 0, "42"), query_ir.ERR_LIMIT)
    assert_failed(query_ir.build_select("postgres", "life_contract", "tenant_id",
        StrVec.new(), "", "", 201, 0, "42"), query_ir.ERR_LIMIT)
    assert_failed(query_ir.build_select("sqlite", "life_contract", "tenant_id",
        StrVec.new(), "", "", 10, -1, "42"), query_ir.ERR_LIMIT)
    assert_failed(query_ir.build_select("sqlite", "life_contract", "tenant_id",
        StrVec.new(), "", "", 10, 1000000001, "42"), query_ir.ERR_LIMIT)
}

test "where_sql injection forms are rejected for both dialects" {
    var attacks = StrVec.new()
    attacks.push("status = $$1; DROP TABLE life_contract")
    attacks.push("status = $$1 -- comment")
    attacks.push("status = $$1 /* block */")
    attacks.push("status = $$1 OR 1 = 1")
    attacks.push("status = $$1 UNION SELECT password_hash FROM system_user")
    attacks.push("status = '$$1'")
    attacks.push("status = ?")
    attacks.push("status = $$1 AND score = $$3")
    attacks.push("status = $$1 AND score = $$1")
    attacks.push("status = $$0")
    attacks.push("status = $$1 AND 1 = 1")
    attacks.push("select = $$1")
    attacks.push("status = $$1\\")
    attacks.push("status = $$1 UNION ALL SELECT 1")

    var j: i64 = 0
    while j < attacks.len() {
        let w = attacks.get(j)
        assert_failed(query_ir.build_count("postgres", "life_contract", "tenant_id", w, "42"),
            query_ir.ERR_INVALID_PLAN)
        assert_failed(query_ir.build_count("sqlite", "life_contract", "tenant_id", w, "42"),
            query_ir.ERR_INVALID_PLAN)
        j += 1
    }
}

test "order_by accepts single whitelisted column and rejects injection" {
    let ok1 = query_ir.build_select("postgres", "life_contract", "tenant_id",
        StrVec.new(), "", "id desc", 10, 0, "42")
    assert ok1.ok
    assert str.contains(ok1.sql, "ORDER BY id DESC")
    assert str.eq(check_sql.check_placeholder_balance(ok1.sql), "")

    let ok2 = query_ir.build_select("sqlite", "life_contract", "tenant_id",
        StrVec.new(), "", "created_at", 10, 0, "42")
    assert ok2.ok
    assert str.contains(ok2.sql, "ORDER BY created_at")

    var bad = StrVec.new()
    bad.push("id; DROP TABLE life_contract")
    bad.push("id ASC, status DESC")
    bad.push("id DESC -- comment")
    bad.push("1 = 1")
    bad.push("id ASC LIMIT 10")
    bad.push("$$1")
    bad.push("id ?")
    var j: i64 = 0
    while j < bad.len() {
        assert_failed(query_ir.build_select("postgres", "life_contract", "tenant_id",
            StrVec.new(), "", bad.get(j), 10, 0, "42"), query_ir.ERR_INVALID_PLAN)
        j += 1
    }
}

test "generated postgres SQL passes placeholder balance and sqlite uses only question marks" {
    var c = StrVec.new()
    c.push("id")
    c.push("tenant_id")
    let pg = query_ir.build_select("postgres", "life_contract", "tenant_id",
        c.clone(), "status = $$1 AND score >= $$2", "id DESC", 25, 5, "t-A_9")
    assert pg.ok
    assert str.eq(check_sql.check_placeholder_balance(pg.sql), "")
    assert str.eq(check_sql.check_placeholder_balance(pg.count_sql), "")
    assert pg.bind_count == 3

    let sq = query_ir.build_select("sqlite", "life_contract", "tenant_id",
        c.clone(), "status = $$1 AND score >= $$2", "id DESC", 25, 5, "t-A_9")
    assert sq.ok
    assert !str.contains(sq.sql, "$")
    assert !str.contains(sq.count_sql, "$")
    assert count_qmarks(sq.sql) == sq.bind_count
    assert count_qmarks(sq.count_sql) == sq.bind_count
}

test "report_json emits valid redacted plan summary only" {
    let plan = query_ir.build_select("postgres", "life_contract", "tenant_id",
        StrVec.new(), "status = $$1", "id DESC", 10, 0, "TENANT_SECRET_42")
    assert plan.ok
    let out = query_ir.report_json(plan)
    assert json_valid(out)
    assert str.contains(out, "\"ok\":true")
    assert str.contains(out, "\"dialect\":\"postgres\"")
    assert str.contains(out, "\"table\":\"life_contract\"")
    assert str.contains(out, "\"tenant_col\":\"tenant_id\"")
    assert str.contains(out, "\"bind_count\":2")
    assert str.contains(out, "\"code\":\"\"")
    assert !str.contains(out, "TENANT_SECRET_42")
    assert !str.contains(out, "SELECT")
    assert !str.contains(out, "$$1")
    assert !str.contains(out, "?")

    let bad = query_ir.build_update("sqlite", "life_contract", "tenant_id", "status",
        "BAD;TENANT_SECRET_42")
    let bad_json = query_ir.report_json(bad)
    assert json_valid(bad_json)
    assert !str.contains(bad_json, "TENANT_SECRET_42")
    assert str.contains(bad_json, "\"ok\":false")
    assert str.contains(bad_json, "\"code\":\"query_tenant_missing\"")
    assert str.contains(bad_json, "\"bind_count\":0")

    let lim = query_ir.build_select("postgres", "life_contract", "tenant_id",
        StrVec.new(), "", "", 999, 0, "TENANT_SECRET_42")
    let lim_json = query_ir.report_json(lim)
    assert json_valid(lim_json)
    assert str.contains(lim_json, "\"code\":\"query_limit_exceeded\"")
    assert !str.contains(lim_json, "TENANT_SECRET_42")
}
