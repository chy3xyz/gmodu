// Offline tests for data.mysql_plan (P3.1-4).
// Verifies backtick-quoted allowlisted identifiers, tenant fail-closed,
// strict where_sql/order_by grammar, `$N` -> `?` lowering, LIMIT/OFFSET bounds,
// bind counts, canonical UPDATE bind-order divergence, driver-unavailable gate
// and redacted JSON reports. No database or network access.

use std.str
use std.json.{validate as json_valid}
use core.error_codes
use data.check_sql
use data.mysql_plan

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

fn assert_failed(plan: mysql_plan.MysqlPlan) {
    assert !plan.ok
    assert str.eq(plan.sql, "")
    assert str.eq(plan.count_sql, "")
    assert plan.bind_count == 0
    assert str.eq(plan.code, mysql_plan.ERR_MYSQL_PLAN)
}

test "constants and registered error codes match contract" {
    assert str.eq(mysql_plan.DIALECT_MYSQL, "mysql")
    assert str.eq(mysql_plan.ERR_MYSQL_PLAN, "mysql_invalid_plan")
    assert str.eq(mysql_plan.ERR_MYSQL_DRIVER_UNAVAILABLE, "mysql_driver_unavailable")
    assert mysql_plan.MAX_LIMIT == 200
    assert error_codes.valid_code(mysql_plan.ERR_MYSQL_PLAN)
    assert error_codes.valid_code(mysql_plan.ERR_MYSQL_DRIVER_UNAVAILABLE)
}

test "placeholder_at emits question mark only for index >= 1" {
    assert str.eq(mysql_plan.placeholder_at(-7), "")
    assert str.eq(mysql_plan.placeholder_at(0), "")
    assert str.eq(mysql_plan.placeholder_at(1), "?")
    assert str.eq(mysql_plan.placeholder_at(2), "?")
    assert str.eq(mysql_plan.placeholder_at(512), "?")
}

test "render_ident returns backtick-quoted allowlisted identifier" {
    assert str.eq(mysql_plan.render_ident("life_contract"), "`life_contract`")
    assert str.eq(mysql_plan.render_ident("_private_9"), "`_private_9`")
    assert str.eq(mysql_plan.render_ident("status"), "`status`")
    assert str.eq(mysql_plan.render_ident("created_at"), "`created_at`")
    assert str.eq(mysql_plan.render_ident(""), "")
}

test "render_ident blacklists keywords and rejects injection bytes" {
    var bad = StrVec.new()
    bad.push("SELECT")
    bad.push("union")
    bad.push("DROP")
    bad.push("Or")
    bad.push("COALESCE")
    bad.push("WHERE")
    bad.push("id; DROP TABLE x")
    bad.push("life`contract")
    bad.push("`id`")
    bad.push("1table")
    bad.push("a-b")
    bad.push("a b")
    bad.push("租户")
    var i: i64 = 0
    while i < bad.len() {
        assert str.eq(mysql_plan.render_ident(bad.get(i)), "")
        i += 1
    }
    var long = StringBuilder.new()
    var j: i64 = 0
    while j < 65 { long.push_str("a"); j += 1 }
    assert str.eq(mysql_plan.render_ident(long.finish()), "")
}

test "valid_tenant enforces 1..=64 ASCII allowlist" {
    assert mysql_plan.valid_tenant("42")
    assert mysql_plan.valid_tenant("tenant-A_1")
    assert mysql_plan.valid_tenant("aB09_-")
    var exact = StringBuilder.new()
    var i: i64 = 0
    while i < 64 { exact.push_str("a"); i += 1 }
    assert mysql_plan.valid_tenant(exact.finish())
    exact.push_str("b")
    assert !mysql_plan.valid_tenant(exact.finish())

    var bad = StrVec.new()
    bad.push("")
    bad.push(" ")
    bad.push(" tenant")
    bad.push("tenant;DROP")
    bad.push("tenant'1")
    bad.push("tenant\"1")
    bad.push("tenant`1")
    bad.push("tenant-1 OR 1=1")
    bad.push("tenant@x")
    bad.push("租户")
    var j: i64 = 0
    while j < bad.len() {
        assert !mysql_plan.valid_tenant(bad.get(j))
        j += 1
    }
}

test "build_select renders exact MySQL shape with backticks and count companion" {
    var c = StrVec.new()
    c.push("id")
    c.push("status")
    let plan = mysql_plan.build_select("life_contract", "tenant_id",
        c.clone(), "", "", 20, 0, "42")
    assert plan.ok
    assert str.eq(plan.sql,
        "SELECT `id`, `status` FROM `life_contract` WHERE `tenant_id` = ? LIMIT 20")
    assert str.eq(plan.count_sql,
        "SELECT count(*) FROM `life_contract` WHERE `tenant_id` = ?")
    assert plan.bind_count == 1
    assert str.eq(plan.code, "")
    assert count_qmarks(plan.sql) == 1
    assert count_qmarks(plan.count_sql) == 1
    assert str.eq(check_sql.check_placeholder_balance(plan.sql), "")
    assert str.eq(check_sql.check_placeholder_balance(plan.count_sql), "")
}

test "build_select lowers numbered where placeholders and renders order by" {
    let plan = mysql_plan.build_select("healing_assessment", "tenant_id",
        StrVec.new(), "status = $$1 AND risk_score >= $$2 AND customer_id = $$3",
        "created_at desc", 50, 40, "tenant-7")
    assert plan.ok
    assert str.eq(plan.sql,
        "SELECT * FROM `healing_assessment` WHERE `tenant_id` = ? AND `status` = ? AND `risk_score` >= ? AND `customer_id` = ? ORDER BY `created_at` DESC LIMIT 50 OFFSET 40")
    assert str.eq(plan.count_sql,
        "SELECT count(*) FROM `healing_assessment` WHERE `tenant_id` = ? AND `status` = ? AND `risk_score` >= ? AND `customer_id` = ?")
    assert plan.bind_count == 4
    assert count_qmarks(plan.sql) == 4
    assert count_qmarks(plan.count_sql) == 4
    assert !str.contains(plan.sql, "$")
    assert str.eq(check_sql.check_placeholder_balance(plan.sql), "")
    assert str.eq(check_sql.check_placeholder_balance(plan.count_sql), "")
}

test "build_count mirrors parameterized count in sql and count_sql" {
    let plan = mysql_plan.build_count("life_contract", "tenant_id",
        "status = $$1 AND score > $$2", "acme_1")
    assert plan.ok
    assert str.eq(plan.sql,
        "SELECT count(*) FROM `life_contract` WHERE `tenant_id` = ? AND `status` = ? AND `score` > ?")
    assert str.eq(plan.count_sql, plan.sql)
    assert plan.bind_count == 3
    assert count_qmarks(plan.sql) == 3
    assert !str.contains(plan.sql, "$")

    let bare = mysql_plan.build_count("life_contract", "tenant_id", "", "42")
    assert bare.ok
    assert str.eq(bare.sql, "SELECT count(*) FROM `life_contract` WHERE `tenant_id` = ?")
    assert str.eq(bare.count_sql, bare.sql)
    assert bare.bind_count == 1
}

test "build_update emits canonical MySQL SQL with documented bind divergence" {
    // MySQL positional bind order here is #1 value / #2 id / #3 tenant,
    // differing from data.query_ir PG/SQLite (#1 tenant / #2 value / #3 id).
    // No MySQL executor exists; this is an offline plan only.
    let plan = mysql_plan.build_update("life_contract", "tenant_id",
        "status", "42")
    assert plan.ok
    assert str.eq(plan.sql,
        "UPDATE `life_contract` SET `status` = ? WHERE id = ? AND `tenant_id` = ?")
    assert str.eq(plan.count_sql, "")
    assert plan.bind_count == 3
    assert count_qmarks(plan.sql) == 3
    assert str.contains(plan.sql, "AND `tenant_id` = ?")
    assert str.eq(check_sql.check_placeholder_balance(plan.sql), "")
}

test "LIMIT and OFFSET boundaries fail closed outside contract" {
    let low = mysql_plan.build_select("life_contract", "tenant_id",
        StrVec.new(), "", "", 1, 0, "42")
    assert low.ok
    assert str.contains(low.sql, "LIMIT 1")
    assert !str.contains(low.sql, "OFFSET")

    let high = mysql_plan.build_select("life_contract", "tenant_id",
        StrVec.new(), "", "", 200, 1000000000, "42")
    assert high.ok
    assert str.contains(high.sql, "LIMIT 200 OFFSET 1000000000")

    assert_failed(mysql_plan.build_select("life_contract", "tenant_id",
        StrVec.new(), "", "", 0, 0, "42"))
    assert_failed(mysql_plan.build_select("life_contract", "tenant_id",
        StrVec.new(), "", "", -5, 0, "42"))
    assert_failed(mysql_plan.build_select("life_contract", "tenant_id",
        StrVec.new(), "", "", 201, 0, "42"))
    assert_failed(mysql_plan.build_select("life_contract", "tenant_id",
        StrVec.new(), "", "", 10, -1, "42"))
    assert_failed(mysql_plan.build_select("life_contract", "tenant_id",
        StrVec.new(), "", "", 10, 1000000001, "42"))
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
    bad.push("tenant`1")
    bad.push("租户")

    var j: i64 = 0
    while j < bad.len() {
        let t = bad.get(j)
        assert_failed(mysql_plan.build_select("life_contract", "tenant_id",
            StrVec.new(), "", "", 10, 0, t))
        assert_failed(mysql_plan.build_count("life_contract", "tenant_id", "", t))
        assert_failed(mysql_plan.build_update("life_contract", "tenant_id",
            "status", t))
        j += 1
    }
}

test "bad table tenant_col and column identifiers fail closed" {
    assert_failed(mysql_plan.build_select("life_contract; DROP TABLE x",
        "tenant_id", StrVec.new(), "", "", 10, 0, "42"))
    assert_failed(mysql_plan.build_select("SELECT", "tenant_id",
        StrVec.new(), "", "", 10, 0, "42"))
    assert_failed(mysql_plan.build_select("life`contract", "tenant_id",
        StrVec.new(), "", "", 10, 0, "42"))
    assert_failed(mysql_plan.build_count("life_contract", "tenant_id = 1 OR 1=1",
        "", "42"))
    assert_failed(mysql_plan.build_count("life_contract", "union", "", "42"))
    assert_failed(mysql_plan.build_update("life_contract", "tenant_id",
        "DROP", "42"))
    assert_failed(mysql_plan.build_update("life_contract", "tenant_id",
        "status; DELETE FROM x", "42"))

    var c = StrVec.new()
    c.push("id")
    c.push("status, (SELECT password_hash FROM system_user)")
    assert_failed(mysql_plan.build_select("life_contract", "tenant_id",
        c.clone(), "", "", 10, 0, "42"))
    var kw = StrVec.new()
    kw.push("COALESCE")
    assert_failed(mysql_plan.build_select("life_contract", "tenant_id",
        kw.clone(), "", "", 10, 0, "42"))
}

test "where_sql injections and placeholder gaps fail closed" {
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
    attacks.push("status = $$1 AND score > $$2 AND extra = $$2")
    var i: i64 = 0
    while i < attacks.len() {
        let w = attacks.get(i)
        assert_failed(mysql_plan.build_count("life_contract", "tenant_id", w, "42"))
        assert_failed(mysql_plan.build_select("life_contract", "tenant_id",
            StrVec.new(), w, "", 10, 0, "42"))
        i += 1
    }
}

test "order_by accepts single allowlisted column and rejects injection" {
    let ok1 = mysql_plan.build_select("life_contract", "tenant_id",
        StrVec.new(), "", "id desc", 10, 0, "42")
    assert ok1.ok
    assert str.contains(ok1.sql, "ORDER BY `id` DESC")

    let ok2 = mysql_plan.build_select("life_contract", "tenant_id",
        StrVec.new(), "", "created_at ASC", 10, 0, "42")
    assert ok2.ok
    assert str.contains(ok2.sql, "ORDER BY `created_at` ASC")

    let ok3 = mysql_plan.build_select("life_contract", "tenant_id",
        StrVec.new(), "", "created_at", 10, 0, "42")
    assert ok3.ok
    assert str.contains(ok3.sql, "ORDER BY `created_at`")

    var bad = StrVec.new()
    bad.push("id; DROP TABLE life_contract")
    bad.push("id ASC, status DESC")
    bad.push("id DESC -- comment")
    bad.push("1 = 1")
    bad.push("id ASC LIMIT 10")
    bad.push("$$1")
    bad.push("id ?")
    bad.push("DROP")
    var j: i64 = 0
    while j < bad.len() {
        assert_failed(mysql_plan.build_select("life_contract", "tenant_id",
            StrVec.new(), "", bad.get(j), 10, 0, "42"))
        j += 1
    }
}

test "driver_status honestly reports unavailable mysql driver" {
    let s = mysql_plan.driver_status()
    assert !s.available
    assert str.eq(s.code, mysql_plan.ERR_MYSQL_DRIVER_UNAVAILABLE)
    assert str.eq(s.reason,
        "no std.mysql client; --strict-ffi forbids a C driver")
}

test "report_json emits valid redacted ok bind_count code only" {
    let plan = mysql_plan.build_select("life_contract", "tenant_id",
        StrVec.new(), "status = $$1", "id DESC", 10, 0, "TENANT_SECRET_42")
    assert plan.ok
    let out = mysql_plan.report_json(plan)
    assert json_valid(out)
    assert str.contains(out, "\"ok\":true")
    assert str.contains(out, "\"bind_count\":2")
    assert str.contains(out, "\"code\":\"\"")
    assert !str.contains(out, "TENANT_SECRET_42")
    assert !str.contains(out, "SELECT")
    assert !str.contains(out, "life_contract")
    assert !str.contains(out, "?")
    assert !str.contains(out, "mysql")

    let bad = mysql_plan.build_update("life_contract", "tenant_id",
        "status", "BAD;TENANT_SECRET_42")
    let bad_json = mysql_plan.report_json(bad)
    assert json_valid(bad_json)
    assert str.contains(bad_json, "\"ok\":false")
    assert str.contains(bad_json, "\"bind_count\":0")
    assert str.contains(bad_json, "\"code\":\"mysql_invalid_plan\"")
    assert !str.contains(bad_json, "TENANT_SECRET_42")
    assert !str.contains(bad_json, "UPDATE")
}
