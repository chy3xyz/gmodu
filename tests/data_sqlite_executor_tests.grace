//! Tests for data.sqlite_executor over real in-memory SQLite (Unified Data P2-2).
//! Covers SELECT/COUNT/UPDATE, bind order, tenant isolation, fail-closed checks,
//! SQL-injection resistance and redacted JSON reports.

use std.sqlite.{Sqlite}
use std.str
use std.json.{validate as json_valid}
use data.query_ir
use data.exec_result
use data.sqlite_executor

const SCHEMA: str = "CREATE TABLE items (id INTEGER PRIMARY KEY, tenant_id TEXT, status TEXT)"

fn seed_db() -> Sqlite {
    var db = Sqlite.open_memory()
    assert db.exec(SCHEMA)
    assert db.exec("INSERT INTO items (id, tenant_id, status) VALUES (1, 'tenantA', 'active')")
    assert db.exec("INSERT INTO items (id, tenant_id, status) VALUES (2, 'tenantA', 'closed')")
    assert db.exec("INSERT INTO items (id, tenant_id, status) VALUES (3, 'tenantA', 'active')")
    assert db.exec("INSERT INTO items (id, tenant_id, status) VALUES (4, 'tenantB', 'active')")
    assert db.exec("INSERT INTO items (id, tenant_id, status) VALUES (5, 'tenantB', 'closed')")
    db
}

fn id_status_cols() -> StrVec {
    var c = StrVec.new()
    c.push("id")
    c.push("status")
    c
}

fn str_args(values: StrVec) -> StrVec {
    values.clone()
}

fn dup_plan(plan: query_ir.QueryPlan) -> query_ir.QueryPlan {
    query_ir.QueryPlan {
        ok: plan.ok,
        dialect: str.concat(plan.dialect, ""),
        table: str.concat(plan.table, ""),
        tenant_col: str.concat(plan.tenant_col, ""),
        sql: str.concat(plan.sql, ""),
        count_sql: str.concat(plan.count_sql, ""),
        bind_count: plan.bind_count,
        code: str.concat(plan.code, ""),
    }
}

fn dup_result(res: exec_result.ExecResult) -> exec_result.ExecResult {
    exec_result.ExecResult {
        ok: res.ok,
        dialect: str.concat(res.dialect, ""),
        rows: res.rows,
        affected: res.affected,
        count: res.count,
        ids: res.ids.clone(),
        code: str.concat(res.code, ""),
        findings: res.findings.clone(),
    }
}

fn has_fatal(res: exec_result.ExecResult, code: str) -> bool {
    var sb = StringBuilder.new()
    sb.push_str("fatal|")
    sb.push_str(code)
    sb.push_str("|")
    let prefix = sb.finish()
    var i: i64 = 0
    while i < res.findings.len() {
        if str.starts_with(res.findings.get(i), prefix) { return true }
        i += 1
    }
    false
}

/// True when report_json is valid JSON and none of `secrets` appears in the
/// report or in any finding detail.
fn report_clean(res: exec_result.ExecResult, secrets: StrVec) -> bool {
    let j = exec_result.report_json(dup_result(res))
    if !json_valid(j) { return false }
    var i: i64 = 0
    while i < secrets.len() {
        let s = secrets.get(i)
        if str.len(s) > 0 {
            if str.contains(j, s) { return false }
            var k: i64 = 0
            while k < res.findings.len() {
                if str.contains(res.findings.get(k), s) { return false }
                k += 1
            }
        }
        i += 1
    }
    true
}

fn ids_of(res: exec_result.ExecResult) -> StrVec {
    res.ids.clone()
}

test "exec_select returns tenant rows, ids and count" {
    var db = seed_db()
    let plan = query_ir.build_select("sqlite", "items", "tenant_id",
        id_status_cols(), "", "id ASC", 200, 0, "tenantA")
    assert plan.ok && plan.bind_count == 1
    let res = sqlite_executor.exec_select(db, plan, "tenantA", StrVec.new())
    assert res.ok
    assert str.eq(res.dialect, "sqlite")
    assert res.rows == 3
    assert res.count == 3
    assert res.affected == 0
    assert str.eq(res.code, "")
    assert res.findings.len() == 0
    let ids = ids_of(res)
    assert ids.len() == 3
    assert str.eq(ids.get(0), "1")
    assert str.eq(ids.get(1), "2")
    assert str.eq(ids.get(2), "3")
}

test "exec_count returns one row with tenant count" {
    var db = seed_db()
    let plan = query_ir.build_count("sqlite", "items", "tenant_id", "", "tenantA")
    assert plan.ok && plan.bind_count == 1
    let res = sqlite_executor.exec_count(db, plan, "tenantA", StrVec.new())
    assert res.ok
    assert str.eq(res.dialect, "sqlite")
    assert res.rows == 1
    assert res.affected == 0
    assert res.count == 3
    assert res.ids.len() == 0
    assert str.eq(res.code, "")
}

test "tenant isolation holds for select and count" {
    var db = seed_db()
    let sel = query_ir.build_select("sqlite", "items", "tenant_id",
        StrVec.new(), "", "id ASC", 50, 0, "tenantB")
    let rows = sqlite_executor.exec_select(db, sel, "tenantB", StrVec.new())
    assert rows.ok && rows.rows == 2 && rows.count == 2
    let ids = ids_of(rows)
    assert ids.len() == 2
    assert str.eq(ids.get(0), "4")
    assert str.eq(ids.get(1), "5")
    let cnt = query_ir.build_count("sqlite", "items", "tenant_id", "", "tenantB")
    let cres = sqlite_executor.exec_count(db, cnt, "tenantB", StrVec.new())
    assert cres.ok && cres.count == 2
}

test "filter_args bind after tenant for select and count" {
    var db = seed_db()
    var args = StrVec.new()
    args.push("active")
    let sel = query_ir.build_select("sqlite", "items", "tenant_id",
        StrVec.new(), "status = $$1", "id ASC", 50, 0, "tenantA")
    assert sel.ok && sel.bind_count == 2
    let rows = sqlite_executor.exec_select(db, sel, "tenantA", str_args(args))
    assert rows.ok && rows.rows == 2 && rows.count == 2
    let ids = ids_of(rows)
    assert str.eq(ids.get(0), "1")
    assert str.eq(ids.get(1), "3")
    let cnt = query_ir.build_count("sqlite", "items", "tenant_id",
        "status = $$1", "tenantA")
    let cres = sqlite_executor.exec_count(db, cnt, "tenantA", str_args(args))
    assert cres.ok && cres.count == 2
}

test "multiple filter args preserve placeholder order" {
    var db = seed_db()
    var args = StrVec.new()
    args.push("active")
    args.push("3")
    let sel = query_ir.build_select("sqlite", "items", "tenant_id",
        StrVec.new(), "status = $$1 AND id >= $$2", "id ASC", 50, 0, "tenantA")
    assert sel.ok && sel.bind_count == 3
    let rows = sqlite_executor.exec_select(db, dup_plan(sel), "tenantA", str_args(args))
    assert rows.ok && rows.rows == 1
    let ids = ids_of(rows)
    assert str.eq(ids.get(0), "3")
    let other = sqlite_executor.exec_select(db, dup_plan(sel), "tenantB", str_args(args))
    assert other.ok && other.rows == 1
    assert str.eq(ids_of(other).get(0), "4")
}

test "exec_update binds tenant value id in order" {
    var db = seed_db()
    let plan = query_ir.build_update("sqlite", "items", "tenant_id", "status", "tenantA")
    assert plan.ok && plan.bind_count == 3
    let res = sqlite_executor.exec_update(db, plan, "tenantA", "archived", 1)
    assert res.ok
    assert str.eq(res.dialect, "sqlite")
    assert res.rows == 1 && res.affected == 1 && res.count == 1
    assert res.ids.len() == 0
    assert str.eq(db.query_str("SELECT status FROM items WHERE id = 1"), "archived")
    assert str.eq(db.query_str("SELECT status FROM items WHERE id = 4"), "active")
}

test "update cannot affect another tenant's row" {
    var db = seed_db()
    let plan = query_ir.build_update("sqlite", "items", "tenant_id", "status", "tenantA")
    let res = sqlite_executor.exec_update(db, plan, "tenantA", "hijacked", 4)
    assert res.ok && res.rows == 0 && res.affected == 0 && res.count == 0
    assert str.eq(db.query_str("SELECT status FROM items WHERE id = 4"), "active")
    assert db.row_count("items") == 5
}

test "fail closed on invalid plan" {
    var db = seed_db()
    let bad = query_ir.build_select("sqlite", "items", "tenant_id",
        StrVec.new(), "", "", 201, 0, "tenantA")
    assert !bad.ok
    let r1 = sqlite_executor.exec_select(db, dup_plan(bad), "tenantA", StrVec.new())
    assert !r1.ok && str.eq(r1.code, exec_result.ERR_INVALID_PLAN)
    assert has_fatal(r1, exec_result.ERR_INVALID_PLAN)
    let r2 = sqlite_executor.exec_count(db, dup_plan(bad), "tenantA", StrVec.new())
    assert !r2.ok && str.eq(r2.code, exec_result.ERR_INVALID_PLAN)
    assert has_fatal(r2, exec_result.ERR_INVALID_PLAN)
    let r3 = sqlite_executor.exec_update(db, dup_plan(bad), "tenantA", "x", 1)
    assert !r3.ok && str.eq(r3.code, exec_result.ERR_INVALID_PLAN)
    assert has_fatal(r3, exec_result.ERR_INVALID_PLAN)
    assert db.row_count("items") == 5
}

test "postgres plans are rejected by the sqlite executor" {
    var db = seed_db()
    let pg_sel = query_ir.build_select("postgres", "items", "tenant_id",
        StrVec.new(), "", "", 10, 0, "tenantA")
    assert pg_sel.ok
    let r1 = sqlite_executor.exec_select(db, pg_sel, "tenantA", StrVec.new())
    assert !r1.ok && str.eq(r1.code, exec_result.ERR_DIALECT_MISMATCH)
    assert has_fatal(r1, exec_result.ERR_DIALECT_MISMATCH)
    let pg_cnt = query_ir.build_count("postgres", "items", "tenant_id", "", "tenantA")
    let r2 = sqlite_executor.exec_count(db, pg_cnt, "tenantA", StrVec.new())
    assert !r2.ok && str.eq(r2.code, exec_result.ERR_DIALECT_MISMATCH)
    let pg_upd = query_ir.build_update("postgres", "items", "tenant_id", "status", "tenantA")
    let r3 = sqlite_executor.exec_update(db, pg_upd, "tenantA", "x", 1)
    assert !r3.ok && str.eq(r3.code, exec_result.ERR_DIALECT_MISMATCH)
    assert db.row_count("items") == 5
}

test "bad tenant fails closed and leaves table intact" {
    var db = seed_db()
    let plan = query_ir.build_select("sqlite", "items", "tenant_id",
        StrVec.new(), "", "", 10, 0, "tenantA")
    let r1 = sqlite_executor.exec_select(db, dup_plan(plan), "", StrVec.new())
    assert !r1.ok && str.eq(r1.code, exec_result.ERR_INVALID_TENANT)
    assert has_fatal(r1, exec_result.ERR_INVALID_TENANT)
    let r2 = sqlite_executor.exec_select(db, dup_plan(plan), "tenantA;DROP TABLE items", StrVec.new())
    assert !r2.ok && str.eq(r2.code, exec_result.ERR_INVALID_TENANT)
    let upd = query_ir.build_update("sqlite", "items", "tenant_id", "status", "tenantA")
    let r3 = sqlite_executor.exec_update(db, upd, "tenantA' OR '1'='1", "x", 1)
    assert !r3.ok && str.eq(r3.code, exec_result.ERR_INVALID_TENANT)
    assert db.has_table("items")
    assert db.row_count("items") == 5
}

test "bind count mismatch fails before preparing SQL" {
    var db = seed_db()
    let sel = query_ir.build_select("sqlite", "items", "tenant_id",
        StrVec.new(), "", "", 10, 0, "tenantA")
    var args = StrVec.new()
    args.push("active")
    let r1 = sqlite_executor.exec_select(db, sel, "tenantA", str_args(args))
    assert !r1.ok && str.eq(r1.code, exec_result.ERR_BIND_MISMATCH)
    assert has_fatal(r1, exec_result.ERR_BIND_MISMATCH)
    let cnt = query_ir.build_count("sqlite", "items", "tenant_id",
        "status = $$1", "tenantA")
    let r2 = sqlite_executor.exec_count(db, cnt, "tenantA", StrVec.new())
    assert !r2.ok && str.eq(r2.code, exec_result.ERR_BIND_MISMATCH)
    let upd = query_ir.build_update("sqlite", "items", "tenant_id", "status", "tenantA")
    var forged = upd
    forged.bind_count = 2
    let r3 = sqlite_executor.exec_update(db, forged, "tenantA", "x", 1)
    assert !r3.ok && str.eq(r3.code, exec_result.ERR_BIND_MISMATCH)
    assert db.row_count("items") == 5
}

test "empty or oversized value and negative id fail closed" {
    var db = seed_db()
    let plan = query_ir.build_update("sqlite", "items", "tenant_id", "status", "tenantA")
    let r1 = sqlite_executor.exec_update(db, dup_plan(plan), "tenantA", "", 1)
    assert !r1.ok && str.eq(r1.code, exec_result.ERR_INVALID_PLAN)
    assert has_fatal(r1, exec_result.ERR_INVALID_PLAN)
    let big = str.repeat("z", 129)
    let r2 = sqlite_executor.exec_update(db, dup_plan(plan), "tenantA", big, 1)
    assert !r2.ok && str.eq(r2.code, exec_result.ERR_INVALID_PLAN)
    let r3 = sqlite_executor.exec_update(db, dup_plan(plan), "tenantA", "ok", -1)
    assert !r3.ok && str.eq(r3.code, exec_result.ERR_INVALID_PLAN)
    let ok = sqlite_executor.exec_update(db, dup_plan(plan), "tenantA", str.repeat("z", 128), 1)
    assert ok.ok && ok.affected == 1
    assert db.row_count("items") == 5
}

test "injection payload in bound value stays data" {
    var db = seed_db()
    let plan = query_ir.build_update("sqlite", "items", "tenant_id", "status", "tenantA")
    let payload = "closed'; DROP TABLE items; --"
    let res = sqlite_executor.exec_update(db, plan, "tenantA", str.concat(payload, ""), 1)
    assert res.ok && res.affected == 1
    assert db.has_table("items")
    assert db.row_count("items") == 5
    assert str.eq(db.query_str("SELECT status FROM items WHERE id = 1"), payload)
    assert str.eq(db.query_str("SELECT status FROM items WHERE id = 4"), "active")
}

test "forged plan without tenant predicate is rejected" {
    var db = seed_db()
    var plan = query_ir.build_select("sqlite", "items", "tenant_id",
        StrVec.new(), "", "", 10, 0, "tenantA")
    plan.sql = "SELECT * FROM items WHERE id = ? LIMIT 10"
    plan.count_sql = "SELECT count(*) FROM items"
    let r1 = sqlite_executor.exec_select(db, dup_plan(plan), "tenantA", StrVec.new())
    assert !r1.ok && str.eq(r1.code, exec_result.ERR_SQL_CHECK)
    assert has_fatal(r1, exec_result.ERR_SQL_CHECK)
    let r2 = sqlite_executor.exec_count(db, dup_plan(plan), "tenantA", StrVec.new())
    assert !r2.ok && str.eq(r2.code, exec_result.ERR_SQL_CHECK)
    assert db.row_count("items") == 5
}

test "forged plan with semicolon or unbounded LIMIT is rejected" {
    var db = seed_db()
    var semi = query_ir.build_count("sqlite", "items", "tenant_id", "", "tenantA")
    semi.sql = "SELECT count(*) FROM items WHERE tenant_id = ?; DROP TABLE items"
    semi.count_sql = semi.sql
    let r1 = sqlite_executor.exec_count(db, semi, "tenantA", StrVec.new())
    assert !r1.ok && str.eq(r1.code, exec_result.ERR_SQL_CHECK)
    assert db.has_table("items")

    var over = query_ir.build_select("sqlite", "items", "tenant_id",
        StrVec.new(), "", "", 10, 0, "tenantA")
    over.sql = "SELECT * FROM items WHERE tenant_id = ? LIMIT 201"
    let r2 = sqlite_executor.exec_select(db, over, "tenantA", StrVec.new())
    assert !r2.ok && str.eq(r2.code, exec_result.ERR_SQL_CHECK)
    assert has_fatal(r2, exec_result.ERR_SQL_CHECK)
}

test "LIMIT 200 succeeds and query_ir rejects larger limits" {
    var db = seed_db()
    let plan = query_ir.build_select("sqlite", "items", "tenant_id",
        StrVec.new(), "", "id ASC", query_ir.MAX_LIMIT, 0, "tenantA")
    assert plan.ok && str.contains(plan.sql, "LIMIT 200")
    let res = sqlite_executor.exec_select(db, plan, "tenantA", StrVec.new())
    assert res.ok && res.rows == 3
    assert !query_ir.build_select("sqlite", "items", "tenant_id",
        StrVec.new(), "", "", query_ir.MAX_LIMIT + 1, 0, "tenantA").ok
}

test "report_json is valid and leaks no tenant, value or ids content" {
    var db = seed_db()
    let sel = query_ir.build_select("sqlite", "items", "tenant_id",
        StrVec.new(), "", "", 10, 0, "tenantA")
    let ok_res = sqlite_executor.exec_select(db, sel, "tenantA", StrVec.new())
    var secrets = StrVec.new()
    secrets.push("tenantA")
    secrets.push("tenantB")
    secrets.push("archived")
    secrets.push("DROP TABLE")
    secrets.push("\"1\"")
    secrets.push("SELECT")
    assert report_clean(ok_res, secrets)
    let j1 = exec_result.report_json(ok_res)
    assert str.contains(j1, "\"id_count\":3")
    assert str.contains(j1, "\"rows\":3")

    let upd = query_ir.build_update("sqlite", "items", "tenant_id", "status", "tenantA")
    let bad = sqlite_executor.exec_update(db, upd, "tenantA;DROP TABLE items",
        "secret-value', DROP TABLE items; --", 1)
    assert !bad.ok && str.eq(bad.code, exec_result.ERR_INVALID_TENANT)
    assert report_clean(bad, secrets)
    let j2 = exec_result.report_json(bad)
    assert str.contains(j2, "\"http_status\":400")
    assert str.contains(j2, "\"findings\":1")

    let pg = query_ir.build_select("postgres", "items", "tenant_id",
        StrVec.new(), "", "", 10, 0, "tenantA")
    let mism = sqlite_executor.exec_select(db, pg, "tenantA", StrVec.new())
    assert report_clean(mism, secrets)
    let j3 = exec_result.report_json(mism)
    assert str.contains(j3, "\"redacted\":true")
    assert str.contains(j3, "\"code\":\"exec_dialect_mismatch\"")
}

test "error code dictionary and finding_code agree" {
    var db = seed_db()
    let pg = query_ir.build_select("postgres", "items", "tenant_id",
        StrVec.new(), "", "", 10, 0, "tenantA")
    let res = sqlite_executor.exec_select(db, pg, "tenantA", StrVec.new())
    assert !res.ok
    assert str.eq(exec_result.finding_code(res), exec_result.ERR_DIALECT_MISMATCH)
    assert exec_result.is_redacted(exec_result.ERR_DIALECT_MISMATCH)
    assert exec_result.http_status(exec_result.ERR_DIALECT_MISMATCH) == 400
    assert str.eq(exec_result.ERR_INVALID_PLAN, "exec_invalid_plan")
    assert str.eq(exec_result.ERR_DIALECT_MISMATCH, "exec_dialect_mismatch")
    assert str.eq(exec_result.ERR_BIND_MISMATCH, "exec_bind_mismatch")
}
