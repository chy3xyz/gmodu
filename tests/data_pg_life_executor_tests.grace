// Offline fail-closed tests for the parameterized life query executor.
// No live PostgreSQL server is required; invalid connections never dial.

use std.postgres
use std.str
use std.json.{JsonDoc, validate as json_valid}
use data.pg_store
use data.pg_life_store
use data.pg_life_executor

fn offline_conn() -> postgres.PgConn {
    pg_store.closed_pool().acquire_timeout(0)
}

fn good_plan() -> pg_life_store.LifeQueryPlan {
    pg_life_store.plan_for(pg_life_store.TABLE_CONTRACT, "tenant_id", "918273", "status")
}

fn bad_plan(take code: str, take sel: str, take cnt: str, take upd: str) -> pg_life_store.LifeQueryPlan {
    pg_life_store.LifeQueryPlan {
        ok: true, table: pg_life_store.TABLE_CONTRACT, tenant_col: "tenant_id",
        select_sql: sel, count_sql: cnt, update_sql: upd, code: code,
    }
}

fn has_fatal(res: pg_life_executor.PgLifeResult, code: str) -> bool {
    if res.findings.len() <= 0 { return false }
    str.starts_with(res.findings[0], str.concat("fatal|", code))
}

test "error code constants are explicit and stable" {
    assert str.eq(pg_life_executor.ERR_INVALID_PLAN, "pg_life_invalid_plan")
    assert str.eq(pg_life_executor.ERR_INVALID_TENANT, "pg_life_invalid_tenant")
    assert str.eq(pg_life_executor.ERR_INVALID_LIMIT, "pg_life_invalid_limit")
    assert str.eq(pg_life_executor.ERR_INVALID_VALUE, "pg_life_invalid_value")
    assert str.eq(pg_life_executor.ERR_INVALID_ID, "pg_life_invalid_id")
    assert str.eq(pg_life_executor.ERR_EXEC_ERROR, "pg_life_exec_error")
}

test "invalid plans fail closed on all three executors with explicit code" {
    let rejected = pg_life_store.plan_for("NOT_A_TABLE", "tenant_id", "918273", "status")
    assert !rejected.ok

    var plans = Vec[pg_life_store.LifeQueryPlan].new()
    plans.push(rejected)
    plans.push(bad_plan("", "", "x = $$1", "x = $$1"))
    plans.push(bad_plan("sql_param_gap", "x = $$2", "x = $$1", "x = $$1, $$3"))
    plans.push(bad_plan("", "x = $$1, $$3", "x = $$1", "x = $$1, $$2, $$3"))
    plans.push(bad_plan("", "x = $$1", "x = $$1", "x = $$1, $$2"))

    var i: i64 = 0
    while i < plans.len() {
        let sel = pg_life_executor.exec_select(offline_conn(), plans[i], "918273", 10)
        assert !sel.ok && sel.count == 0 && sel.affected == 0 && sel.ids.len() == 0
        assert str.eq(sel.code, pg_life_executor.ERR_INVALID_PLAN)
        assert str.eq(sel.sql, "")
        assert has_fatal(sel, pg_life_executor.ERR_INVALID_PLAN)

        let cnt = pg_life_executor.exec_count(offline_conn(), plans[i], "918273")
        assert !cnt.ok && cnt.count == 0 && cnt.affected == 0
        assert str.eq(cnt.code, pg_life_executor.ERR_INVALID_PLAN)
        assert has_fatal(cnt, pg_life_executor.ERR_INVALID_PLAN)

        let upd = pg_life_executor.exec_update(offline_conn(), plans[i], "918273", "active", 1)
        assert !upd.ok && upd.count == 0 && upd.affected == 0
        assert str.eq(upd.code, pg_life_executor.ERR_INVALID_PLAN)
        assert has_fatal(upd, pg_life_executor.ERR_INVALID_PLAN)
        i += 1
    }
}

test "invalid tenant fails closed for all executors with no default tenant" {
    var bad = StrVec.new()
    bad.push("")
    bad.push("   ")
    bad.push("918273 OR 1=1")
    bad.push("918273; DROP TABLE life_contract")
    bad.push("918273'::bigint")
    bad.push("租户42")
    var long = "a"
    var i: i64 = 0
    while i < 65 {
        long += "a"
        i += 1
    }
    bad.push(long)

    i = 0
    while i < bad.len() {
        let sel = pg_life_executor.exec_select(offline_conn(), good_plan(), bad.get(i), 10)
        assert !sel.ok && str.eq(sel.code, pg_life_executor.ERR_INVALID_TENANT)
        assert has_fatal(sel, pg_life_executor.ERR_INVALID_TENANT)
        assert str.eq(sel.sql, "")

        let cnt = pg_life_executor.exec_count(offline_conn(), good_plan(), bad.get(i))
        assert !cnt.ok && str.eq(cnt.code, pg_life_executor.ERR_INVALID_TENANT)
        assert has_fatal(cnt, pg_life_executor.ERR_INVALID_TENANT)

        let upd = pg_life_executor.exec_update(offline_conn(), good_plan(), bad.get(i), "active", 1)
        assert !upd.ok && str.eq(upd.code, pg_life_executor.ERR_INVALID_TENANT)
        assert has_fatal(upd, pg_life_executor.ERR_INVALID_TENANT)
        i += 1
    }

    // A 64-byte tenant is accepted by validation and only fails at prepare.
    var t64 = ""
    i = 0
    while i < 64 {
        t64 += "a"
        i += 1
    }
    let edge = pg_life_executor.exec_count(offline_conn(), good_plan(), t64)
    assert !edge.ok && str.eq(edge.code, pg_life_executor.ERR_EXEC_ERROR)
}

test "limit must be within 1..=200" {
    var bad = Vec[i64].new()
    bad.push(-5)
    bad.push(0)
    bad.push(201)
    bad.push(100000)
    var i: i64 = 0
    while i < bad.len() {
        let res = pg_life_executor.exec_select(offline_conn(), good_plan(), "918273", bad[i])
        assert !res.ok && res.count == 0 && res.ids.len() == 0
        assert str.eq(res.code, pg_life_executor.ERR_INVALID_LIMIT)
        assert has_fatal(res, pg_life_executor.ERR_INVALID_LIMIT)
        i += 1
    }

    let lo = pg_life_executor.exec_select(offline_conn(), good_plan(), "918273", 1)
    let hi = pg_life_executor.exec_select(offline_conn(), good_plan(), "918273", 200)
    assert str.eq(lo.code, pg_life_executor.ERR_EXEC_ERROR)
    assert str.eq(hi.code, pg_life_executor.ERR_EXEC_ERROR)
}

test "update value and id bounds are enforced before prepare" {
    let empty = pg_life_executor.exec_update(offline_conn(), good_plan(), "918273", "", 1)
    assert !empty.ok && str.eq(empty.code, pg_life_executor.ERR_INVALID_VALUE)
    assert has_fatal(empty, pg_life_executor.ERR_INVALID_VALUE)

    var v129 = "a"
    var i: i64 = 0
    while i < 129 {
        v129 += "a"
        i += 1
    }
    let big = pg_life_executor.exec_update(offline_conn(), good_plan(), "918273", v129, 1)
    assert !big.ok && str.eq(big.code, pg_life_executor.ERR_INVALID_VALUE)
    assert has_fatal(big, pg_life_executor.ERR_INVALID_VALUE)

    let neg = pg_life_executor.exec_update(offline_conn(), good_plan(), "918273", "active", -1)
    assert !neg.ok && str.eq(neg.code, pg_life_executor.ERR_INVALID_ID)
    assert has_fatal(neg, pg_life_executor.ERR_INVALID_ID)

    var v128 = ""
    i = 0
    while i < 128 {
        v128 += "a"
        i += 1
    }
    let edge = pg_life_executor.exec_update(offline_conn(), good_plan(), "918273", v128, 0)
    assert str.eq(edge.code, pg_life_executor.ERR_EXEC_ERROR)
}

test "prepare failure on closed connection returns exec_error with template SQL only" {
    let plan = good_plan()
    let value = "secret-update-value"
    let sel = pg_life_executor.exec_select(offline_conn(), plan, "918273", 10)
    assert !sel.ok && str.eq(sel.code, pg_life_executor.ERR_EXEC_ERROR)
    assert has_fatal(sel, pg_life_executor.ERR_EXEC_ERROR)
    assert str.eq(sel.sql, good_plan().select_sql)
    assert !str.contains(sel.sql, "918273")

    let cnt = pg_life_executor.exec_count(offline_conn(), good_plan(), "918273")
    assert !cnt.ok && str.eq(cnt.code, pg_life_executor.ERR_EXEC_ERROR)
    assert has_fatal(cnt, pg_life_executor.ERR_EXEC_ERROR)
    assert str.eq(cnt.sql, good_plan().count_sql)

    let upd = pg_life_executor.exec_update(offline_conn(), good_plan(), "918273", str.concat(value, ""), 7)
    assert !upd.ok && str.eq(upd.code, pg_life_executor.ERR_EXEC_ERROR)
    assert has_fatal(upd, pg_life_executor.ERR_EXEC_ERROR)
    assert str.eq(upd.sql, good_plan().update_sql)
    assert !str.contains(upd.sql, value)
    assert !str.contains(upd.sql, "918273")
}

test "report_json emits valid redacted summary without tenant ids or values" {
    var ids = StrVec.new()
    ids.push("918273")
    ids.push("424242")
    var findings = StrVec.new()
    findings.push("fatal|pg_life_exec_error|query_select")
    let ok_res = pg_life_executor.PgLifeResult {
        ok: true, count: 2, affected: 0, ids: ids,
        sql: "MASKED", code: "", findings: StrVec.new(),
    }
    let raw = pg_life_executor.report_json(ok_res)
    assert json_valid(raw)
    let doc = JsonDoc.parse(raw)
    assert doc.get_bool("ok")
    assert doc.get_i64("count") == 2
    assert doc.get_i64("affected") == 0
    assert doc.get_i64("ids") == 2
    assert doc.get_i64("ids_len") == 2
    assert str.eq(doc.get_str("code"), "")
    assert doc.get_i64("findings") == 0
    assert !str.contains(raw, "918273")
    assert !str.contains(raw, "424242")
    assert !str.contains(raw, "MASKED")

    let fail_res = pg_life_executor.PgLifeResult {
        ok: false, count: 0, affected: 0, ids: StrVec.new(),
        sql: "MASKED", code: pg_life_executor.ERR_EXEC_ERROR, findings: findings,
    }
    let fail_raw = pg_life_executor.report_json(fail_res)
    assert json_valid(fail_raw)
    let fail_doc = JsonDoc.parse(fail_raw)
    assert !fail_doc.get_bool("ok")
    assert str.eq(fail_doc.get_str("code"), pg_life_executor.ERR_EXEC_ERROR)
    assert fail_doc.get_i64("findings") == 1
    assert fail_doc.get_i64("ids_len") == 0
    assert !str.contains(fail_raw, "query_select")
}

test "all six whitelisted tables yield valid plan templates for execution" {
    var tables = StrVec.new()
    tables.push(pg_life_store.TABLE_CONTRACT)
    tables.push(pg_life_store.TABLE_ENTITLEMENT)
    tables.push(pg_life_store.TABLE_BILLING)
    tables.push(pg_life_store.TABLE_JOURNEY)
    tables.push(pg_life_store.TABLE_FULFILLMENT)
    tables.push(pg_life_store.TABLE_SPLIT)

    var i: i64 = 0
    while i < tables.len() {
        let t = tables.get(i)
        let plan = pg_life_store.plan_for(t, "tenant_id", "918273", "status")
        assert plan.ok
        let sel = pg_life_executor.exec_select(offline_conn(), plan, "918273", 25)
        assert str.eq(sel.code, pg_life_executor.ERR_EXEC_ERROR)
        assert str.eq(sel.sql, pg_life_store.plan_for(t, "tenant_id", "918273", "status").select_sql)
        assert !str.contains(sel.sql, "918273")

        let cnt = pg_life_executor.exec_count(offline_conn(), pg_life_store.plan_for(t, "tenant_id", "918273", "status"), "918273")
        assert str.eq(cnt.code, pg_life_executor.ERR_EXEC_ERROR)
        assert str.eq(cnt.sql, pg_life_store.plan_for(t, "tenant_id", "918273", "status").count_sql)

        let upd = pg_life_executor.exec_update(offline_conn(), pg_life_store.plan_for(t, "tenant_id", "918273", "status"), "918273", "active", 3)
        assert str.eq(upd.code, pg_life_executor.ERR_EXEC_ERROR)
        assert str.eq(upd.sql, pg_life_store.plan_for(t, "tenant_id", "918273", "status").update_sql)
        i += 1
    }
}
