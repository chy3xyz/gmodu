// Offline fail-closed tests for data.pg_executor (Unified Data P2-3).
// No live PostgreSQL server is required: pg_store.closed_pool() produces a
// PgConn whose prepare() never dials. Covers plan validation, SQL/bind checks,
// redaction, query_ir PG contract and exec_result JSON redaction.

use std.postgres
use std.str
use std.json.{JsonDoc, validate as json_valid}
use data.check_sql
use data.exec_result
use data.pg_store
use data.query_ir
use data.pg_executor

fn offline_conn() -> postgres.PgConn {
    pg_store.closed_pool().acquire_timeout(0)
}

fn pg_select() -> query_ir.QueryPlan {
    var c = StrVec.new()
    c.push("id")
    c.push("status")
    query_ir.build_select("postgres", "life_contract", "tenant_id",
        c, "", "", 20, 0, "918273")
}

fn pg_count() -> query_ir.QueryPlan {
    query_ir.build_count("postgres", "life_contract", "tenant_id", "", "918273")
}

fn pg_update() -> query_ir.QueryPlan {
    query_ir.build_update("postgres", "life_contract", "tenant_id", "status", "918273")
}

fn dup_plan(plan: query_ir.QueryPlan) -> query_ir.QueryPlan {
    query_ir.QueryPlan {
        ok: plan.ok, dialect: str.concat(plan.dialect, ""),
        table: str.concat(plan.table, ""), tenant_col: str.concat(plan.tenant_col, ""),
        sql: str.concat(plan.sql, ""), count_sql: str.concat(plan.count_sql, ""),
        bind_count: plan.bind_count, code: str.concat(plan.code, ""),
    }
}

fn has_fatal(res: exec_result.ExecResult, code: str) -> bool {
    if res.findings.len() <= 0 { return false }
    str.starts_with(res.findings.get(0), str.concat("fatal|", code))
}

fn detail_of(res: exec_result.ExecResult) -> str {
    if res.findings.len() <= 0 { return "" }
    res.findings.get(0)
}

test "error code constants match the shared exec_result dictionary" {
    assert str.eq(exec_result.ERR_INVALID_PLAN, "exec_invalid_plan")
    assert str.eq(exec_result.ERR_DIALECT_MISMATCH, "exec_dialect_mismatch")
    assert str.eq(exec_result.ERR_BIND_MISMATCH, "exec_bind_mismatch")
    assert str.eq(exec_result.ERR_INVALID_TENANT, "invalid_tenant")
    assert str.eq(exec_result.ERR_INVALID_IDENT, "invalid_identifier")
    assert str.eq(exec_result.ERR_ROW_LIMIT, "row_limit_exceeded")
    assert str.eq(exec_result.ERR_SQL_CHECK, "sql_check_failed")
    assert str.eq(exec_result.ERR_EXEC_ERROR, "sql_error")
    assert exec_result.http_status(exec_result.ERR_INVALID_PLAN) == 400
    assert exec_result.http_status(exec_result.ERR_DIALECT_MISMATCH) == 400
    assert exec_result.http_status(exec_result.ERR_BIND_MISMATCH) == 400
    assert exec_result.is_redacted(exec_result.ERR_INVALID_PLAN)
    assert exec_result.is_redacted(exec_result.ERR_EXEC_ERROR)
}

test "query_ir postgres plans carry head tenant bind and balanced placeholders" {
    let sel = pg_select()
    assert sel.ok && str.eq(sel.dialect, "postgres")
    assert str.contains(sel.sql, "tenant_id = $$1")
    assert str.eq(check_sql.check_placeholder_balance(sel.sql), "")
    assert str.eq(check_sql.check_placeholder_balance(sel.count_sql), "")
    assert sel.bind_count == 1

    let cnt = pg_count()
    assert cnt.ok && str.contains(cnt.sql, "tenant_id = $$1")
    assert str.eq(cnt.sql, cnt.count_sql)
    assert str.eq(check_sql.check_placeholder_balance(cnt.sql), "")
    assert cnt.bind_count == 1

    let upd = pg_update()
    assert upd.ok && upd.bind_count == 3
    assert str.contains(upd.sql, "= $$2 WHERE id = $$3 AND tenant_id = $$1")
    assert str.eq(upd.count_sql, "")
    assert str.eq(check_sql.check_placeholder_balance(upd.sql), "")
    assert !str.contains(upd.sql, "918273")
}

test "filtered postgres plan renumbers binds in order with count companion" {
    let plan = query_ir.build_select("postgres", "healing_assessment", "tenant_id",
        StrVec.new(), "status = $$1 AND risk_score >= $$2 AND customer_id = $$3",
        "created_at DESC", 50, 40, "tenant-7")
    assert plan.ok
    assert str.contains(plan.sql, "tenant_id = $$1 AND status = $$2")
    assert str.contains(plan.sql, "customer_id = $$4")
    assert str.contains(plan.sql, "LIMIT 50 OFFSET 40")
    assert str.contains(plan.count_sql, "customer_id = $$4")
    assert str.eq(check_sql.check_placeholder_balance(plan.sql), "")
    assert str.eq(check_sql.check_placeholder_balance(plan.count_sql), "")
    assert plan.bind_count == 4

    var args = StrVec.new()
    args.push("active")
    args.push("80")
    args.push("c-42")
    let res = pg_executor.exec_select(offline_conn(), plan, "tenant-7", args)
    assert !res.ok && str.eq(res.code, exec_result.ERR_EXEC_ERROR)
    assert str.eq(detail_of(res), "fatal|sql_error|prepare_select")
}

test "invalid plan and dialect mismatch fail closed on all executors" {
    let rejected = query_ir.build_select("postgres", "bad;table", "tenant_id",
        StrVec.new(), "", "", 10, 0, "918273")
    assert !rejected.ok

    let bad = query_ir.QueryPlan {
        ok: false, dialect: "postgres", table: "life_contract", tenant_col: "tenant_id",
        sql: "SELECT 1 WHERE FALSE", count_sql: "SELECT 1 WHERE FALSE",
        bind_count: 1, code: "query_invalid_plan",
    }
    let empty = query_ir.QueryPlan {
        ok: true, dialect: "postgres", table: "life_contract", tenant_col: "tenant_id",
        sql: "", count_sql: "", bind_count: 1, code: "",
    }
    let sqlite = query_ir.build_select("sqlite", "life_contract", "tenant_id",
        StrVec.new(), "", "", 10, 0, "918273")
    assert sqlite.ok && str.eq(sqlite.dialect, "sqlite")

    var plans = Vec[query_ir.QueryPlan].new()
    plans.push(rejected)
    plans.push(bad)
    plans.push(empty)

    var i: i64 = 0
    while i < plans.len() {
        let sel = pg_executor.exec_select(offline_conn(), plans[i], "918273", StrVec.new())
        assert !sel.ok && str.eq(sel.code, exec_result.ERR_INVALID_PLAN)
        assert has_fatal(sel, exec_result.ERR_INVALID_PLAN)
        assert str.eq(sel.dialect, "postgres")

        let cnt = pg_executor.exec_count(offline_conn(), plans[i], "918273", StrVec.new())
        assert !cnt.ok && str.eq(cnt.code, exec_result.ERR_INVALID_PLAN)
        assert has_fatal(cnt, exec_result.ERR_INVALID_PLAN)

        let upd = pg_executor.exec_update(offline_conn(), plans[i], "918273", "active", 1)
        assert !upd.ok && str.eq(upd.code, exec_result.ERR_INVALID_PLAN)
        assert has_fatal(upd, exec_result.ERR_INVALID_PLAN)
        i += 1
    }

    let m1 = pg_executor.exec_select(offline_conn(), dup_plan(sqlite), "918273", StrVec.new())
    assert !m1.ok && str.eq(m1.code, exec_result.ERR_DIALECT_MISMATCH)
    assert has_fatal(m1, exec_result.ERR_DIALECT_MISMATCH)
    let m2 = pg_executor.exec_count(offline_conn(), dup_plan(sqlite), "918273", StrVec.new())
    assert !m2.ok && str.eq(m2.code, exec_result.ERR_DIALECT_MISMATCH)
    let m3 = pg_executor.exec_update(offline_conn(), sqlite, "918273", "active", 1)
    assert !m3.ok && str.eq(m3.code, exec_result.ERR_DIALECT_MISMATCH)
}

test "select requires a non-empty count_sql companion" {
    let p = pg_select()
    let no_count = query_ir.QueryPlan {
        ok: p.ok, dialect: p.dialect, table: p.table, tenant_col: p.tenant_col,
        sql: p.sql, count_sql: "", bind_count: p.bind_count, code: "",
    }
    let res = pg_executor.exec_select(offline_conn(), no_count, "918273", StrVec.new())
    assert !res.ok && str.eq(res.code, exec_result.ERR_INVALID_PLAN)
    assert str.eq(detail_of(res), "fatal|exec_invalid_plan|plan_check")
}

test "invalid tenant fails closed on all executors with no default tenant" {
    var bad = StrVec.new()
    bad.push("")
    bad.push("   ")
    bad.push("918273 OR 1=1")
    bad.push("918273; DROP TABLE life_contract")
    bad.push("918273'::bigint")
    bad.push("租户42")
    var long = StringBuilder.new()
    var i: i64 = 0
    while i < 65 { long.push_str("a"); i += 1 }
    bad.push(long.finish())

    i = 0
    while i < bad.len() {
        let t = bad.get(i)
        let sel = pg_executor.exec_select(offline_conn(), pg_select(), t, StrVec.new())
        assert !sel.ok && str.eq(sel.code, exec_result.ERR_INVALID_TENANT)
        assert has_fatal(sel, exec_result.ERR_INVALID_TENANT)
        if str.len(t) > 0 { assert !str.contains(detail_of(sel), t) }

        let cnt = pg_executor.exec_count(offline_conn(), pg_count(), t, StrVec.new())
        assert !cnt.ok && str.eq(cnt.code, exec_result.ERR_INVALID_TENANT)
        assert has_fatal(cnt, exec_result.ERR_INVALID_TENANT)

        let upd = pg_executor.exec_update(offline_conn(), pg_update(), t, "active", 1)
        assert !upd.ok && str.eq(upd.code, exec_result.ERR_INVALID_TENANT)
        assert has_fatal(upd, exec_result.ERR_INVALID_TENANT)
        i += 1
    }
}

test "tampered identifiers fail closed with invalid_identifier before prepare" {
    let p = pg_select()
    let bad_table = query_ir.QueryPlan {
        ok: p.ok, dialect: p.dialect, table: "life_contract; DROP TABLE x",
        tenant_col: p.tenant_col, sql: p.sql, count_sql: p.count_sql,
        bind_count: p.bind_count, code: "",
    }
    let bad_col = query_ir.QueryPlan {
        ok: p.ok, dialect: p.dialect, table: p.table,
        tenant_col: "tenant_id OR 1=1", sql: p.sql, count_sql: p.count_sql,
        bind_count: p.bind_count, code: "",
    }
    let sel = pg_executor.exec_select(offline_conn(), dup_plan(bad_table), "918273", StrVec.new())
    assert !sel.ok && str.eq(sel.code, exec_result.ERR_INVALID_IDENT)
    assert has_fatal(sel, exec_result.ERR_INVALID_IDENT)
    let cnt = pg_executor.exec_count(offline_conn(), bad_col, "918273", StrVec.new())
    assert !cnt.ok && str.eq(cnt.code, exec_result.ERR_INVALID_IDENT)
    let upd = pg_executor.exec_update(offline_conn(), bad_table, "918273", "active", 1)
    assert !upd.ok && str.eq(upd.code, exec_result.ERR_INVALID_IDENT)
}

test "placeholder imbalance in sql or count_sql fails closed with sql_check_failed" {
    let p = query_ir.build_select("postgres", "life_contract", "tenant_id",
        StrVec.new(), "status = $$1", "", 10, 0, "918273")
    assert p.ok && str.eq(check_sql.check_placeholder_balance(p.sql), "")
    assert !str.eq(check_sql.check_placeholder_balance(str.replace_all(p.sql, "$$1", "")), "")

    let bad_sql = query_ir.QueryPlan {
        ok: p.ok, dialect: p.dialect, table: p.table, tenant_col: p.tenant_col,
        sql: str.replace_all(p.sql, "$$1", ""), count_sql: p.count_sql,
        bind_count: p.bind_count, code: "",
    }
    let bad_count = query_ir.QueryPlan {
        ok: p.ok, dialect: p.dialect, table: p.table, tenant_col: p.tenant_col,
        sql: p.sql, count_sql: str.replace_all(p.count_sql, "$$1", ""),
        bind_count: p.bind_count, code: "",
    }
    let s1 = pg_executor.exec_select(offline_conn(), dup_plan(bad_sql), "918273", StrVec.new())
    assert !s1.ok && str.eq(s1.code, exec_result.ERR_SQL_CHECK)
    assert has_fatal(s1, exec_result.ERR_SQL_CHECK)
    let s2 = pg_executor.exec_select(offline_conn(), bad_count, "918273", StrVec.new())
    assert !s2.ok && str.eq(s2.code, exec_result.ERR_SQL_CHECK)
    let c1 = pg_executor.exec_count(offline_conn(), dup_plan(bad_sql), "918273", StrVec.new())
    assert !c1.ok && str.eq(c1.code, exec_result.ERR_SQL_CHECK)
    let u1 = pg_executor.exec_update(offline_conn(), bad_sql, "918273", "active", 1)
    assert !u1.ok && str.eq(u1.code, exec_result.ERR_SQL_CHECK)
}

test "bind count mismatch fails closed before prepare for all executors" {
    var extra = StrVec.new()
    extra.push("active")
    let sel = pg_executor.exec_select(offline_conn(), pg_select(), "918273", extra.clone())
    assert !sel.ok && str.eq(sel.code, exec_result.ERR_BIND_MISMATCH)
    assert str.eq(detail_of(sel), "fatal|exec_bind_mismatch|bind_check")

    let cnt = pg_executor.exec_count(offline_conn(), pg_count(), "918273", extra)
    assert !cnt.ok && str.eq(cnt.code, exec_result.ERR_BIND_MISMATCH)

    let upd = pg_executor.exec_update(offline_conn(), pg_select(), "918273", "active", 1)
    assert !upd.ok && str.eq(upd.code, exec_result.ERR_BIND_MISMATCH)
    assert has_fatal(upd, exec_result.ERR_BIND_MISMATCH)
}

test "update value length and id bounds are enforced before prepare" {
    let empty = pg_executor.exec_update(offline_conn(), pg_update(), "918273", "", 1)
    assert !empty.ok && str.eq(empty.code, exec_result.ERR_INVALID_PLAN)
    assert str.eq(detail_of(empty), "fatal|exec_invalid_plan|value_id_check")

    var v129 = StringBuilder.new()
    var i: i64 = 0
    while i < 129 { v129.push_str("a"); i += 1 }
    let big = pg_executor.exec_update(offline_conn(), pg_update(), "918273", v129.finish(), 1)
    assert !big.ok && str.eq(big.code, exec_result.ERR_INVALID_PLAN)
    assert !str.contains(detail_of(big), "aaaaaaaa")

    let neg = pg_executor.exec_update(offline_conn(), pg_update(), "918273", "active", -1)
    assert !neg.ok && str.eq(neg.code, exec_result.ERR_INVALID_PLAN)
    assert !str.contains(detail_of(neg), "-1")

    var v128 = StringBuilder.new()
    i = 0
    while i < 128 { v128.push_str("b"); i += 1 }
    let edge = pg_executor.exec_update(offline_conn(), pg_update(), "918273", v128.finish(), 0)
    assert !edge.ok && str.eq(edge.code, exec_result.ERR_EXEC_ERROR)
    assert str.eq(detail_of(edge), "fatal|sql_error|prepare_update")
}

test "closed connection prepare returns exec_error with redacted fixed detail" {
    let secret = "secret-update-value-918273"
    let sel = pg_executor.exec_select(offline_conn(), pg_select(), "918273", StrVec.new())
    assert !sel.ok && str.eq(sel.code, exec_result.ERR_EXEC_ERROR)
    assert str.eq(sel.dialect, "postgres")
    assert str.eq(detail_of(sel), "fatal|sql_error|prepare_select")
    assert str.eq(exec_result.finding_code(sel), exec_result.ERR_EXEC_ERROR)

    let cnt = pg_executor.exec_count(offline_conn(), pg_count(), "918273", StrVec.new())
    assert !cnt.ok && str.eq(detail_of(cnt), "fatal|sql_error|prepare_count")

    let upd = pg_executor.exec_update(offline_conn(), pg_update(), "918273", str.concat(secret, ""), 7)
    assert !upd.ok && str.eq(detail_of(upd), "fatal|sql_error|prepare_update")
    assert !str.contains(detail_of(upd), secret)
    assert !str.contains(detail_of(upd), "918273")
    assert !str.contains(detail_of(upd), "UPDATE")
    assert upd.ids.len() == 0 && upd.rows == 0 && upd.affected == 0 && upd.count == 0
}

test "report_json emits valid redacted summary without tenant ids values or SQL" {
    var ids = StrVec.new()
    ids.push("918273")
    ids.push("424242")
    let ok_res = exec_result.ok_result("postgres", 2, 0, 2, take ids)
    let ok_raw = exec_result.report_json(ok_res)
    assert json_valid(ok_raw)
    let doc = JsonDoc.parse(ok_raw)
    assert doc.get_bool("ok")
    assert str.eq(doc.get_str("dialect"), "postgres")
    assert doc.get_i64("rows") == 2
    assert doc.get_i64("affected") == 0
    assert doc.get_i64("count") == 2
    assert doc.get_i64("id_count") == 2
    assert doc.get_i64("findings") == 0
    assert str.eq(doc.get_str("code"), "")
    assert doc.get_i64("http_status") == 500
    assert !str.contains(ok_raw, "918273")
    assert !str.contains(ok_raw, "424242")

    let fail_res = exec_result.fail_result("postgres", exec_result.ERR_BIND_MISMATCH,
        "bind_check")
    let fail_raw = exec_result.report_json(fail_res)
    assert json_valid(fail_raw)
    let fdoc = JsonDoc.parse(fail_raw)
    assert !fdoc.get_bool("ok")
    assert str.eq(fdoc.get_str("code"), exec_result.ERR_BIND_MISMATCH)
    assert fdoc.get_i64("http_status") == 400
    assert fdoc.get_bool("redacted")
    assert fdoc.get_i64("findings") == 1
    assert fdoc.get_i64("id_count") == 0
    assert !str.contains(fail_raw, "bind_check")
    assert !str.contains(fail_raw, "tenant_id")
    assert !str.contains(fail_raw, "SELECT")
}
