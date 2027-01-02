// Offline tests for the six-primitive tenant-isolated SQL plan generator.
// No live PostgreSQL server is required.

use std.fs
use std.str
use std.json.{JsonDoc, validate as json_valid}
use data.check_sql
use data.pg_life_store

test "contract constants and valid_life_table accept only the six tables" {
    assert str.eq(pg_life_store.TABLE_CONTRACT, "life_contract")
    assert str.eq(pg_life_store.TABLE_ENTITLEMENT, "life_entitlement")
    assert str.eq(pg_life_store.TABLE_BILLING, "life_billing_schedule")
    assert str.eq(pg_life_store.TABLE_JOURNEY, "life_journey_instance")
    assert str.eq(pg_life_store.TABLE_FULFILLMENT, "life_fulfillment_event")
    assert str.eq(pg_life_store.TABLE_SPLIT, "life_attribution_split")

    assert pg_life_store.valid_life_table(pg_life_store.TABLE_CONTRACT)
    assert pg_life_store.valid_life_table(pg_life_store.TABLE_ENTITLEMENT)
    assert pg_life_store.valid_life_table(pg_life_store.TABLE_BILLING)
    assert pg_life_store.valid_life_table(pg_life_store.TABLE_JOURNEY)
    assert pg_life_store.valid_life_table(pg_life_store.TABLE_FULFILLMENT)
    assert pg_life_store.valid_life_table(pg_life_store.TABLE_SPLIT)

    var bad = StrVec.new()
    bad.push("")
    bad.push("LIFE_CONTRACT")
    bad.push("Life_Contract")
    bad.push("life_contract ")
    bad.push(" life_contract")
    bad.push("healing_assessment")
    bad.push("system_user")
    bad.push("life_contract; DROP TABLE system_user")
    bad.push("life_contract WHERE tenant_id = 1 OR 1=1")
    bad.push("life_contract$$1")
    var i: i64 = 0
    while i < bad.len() {
        assert !pg_life_store.valid_life_table(bad.get(i))
        i += 1
    }
}

test "plan_for renders exact parameterized SELECT, COUNT and UPDATE templates" {
    let plan = pg_life_store.plan_for(pg_life_store.TABLE_CONTRACT, "tenant_id", "42", "status")
    assert plan.ok
    assert str.eq(plan.code, "")
    assert str.eq(plan.table, "life_contract")
    assert str.eq(plan.tenant_col, "tenant_id")
    assert str.eq(plan.select_sql, "SELECT * FROM life_contract WHERE tenant_id = $$1 ORDER BY id DESC LIMIT $$2")
    assert str.eq(plan.count_sql, "SELECT count(*) FROM life_contract WHERE tenant_id = $$1")
    assert str.eq(plan.update_sql, "UPDATE life_contract SET status = $$2 WHERE id = $$3 AND tenant_id = $$1")

    assert str.eq(check_sql.check_placeholder_balance(plan.select_sql), "")
    assert str.eq(check_sql.check_placeholder_balance(plan.count_sql), "")
    assert str.eq(check_sql.check_placeholder_balance(plan.update_sql), "")
}

test "all six tables produce balanced tenant-scoped SQL with 1=tenant bind order" {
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
        let plan = pg_life_store.plan_for(t, "tenant_id", "1001", "status")
        assert plan.ok
        assert str.eq(plan.code, "")
        assert str.eq(plan.table, t)
        assert str.eq(plan.select_sql, "SELECT * FROM " + t + " WHERE tenant_id = $$1 ORDER BY id DESC LIMIT $$2") // gmodu:harden-ignore expected SQL template assertion
        assert str.eq(plan.count_sql, "SELECT count(*) FROM " + t + " WHERE tenant_id = $$1") // gmodu:harden-ignore expected SQL template assertion
        assert str.eq(plan.update_sql, "UPDATE " + t + " SET status = $$2 WHERE id = $$3 AND tenant_id = $$1") // gmodu:harden-ignore expected SQL template assertion
        assert str.eq(check_sql.check_placeholder_balance(plan.select_sql), "")
        assert str.eq(check_sql.check_placeholder_balance(plan.count_sql), "")
        assert str.eq(check_sql.check_placeholder_balance(plan.update_sql), "")
        i += 1
    }
}

test "update_col whitelist accepts four columns and rejects injections" {
    var good = StrVec.new()
    good.push("status")
    good.push("updated_at")
    good.push("stage")
    good.push("used_units")
    var i: i64 = 0
    while i < good.len() {
        let col = good.get(i)
        let plan = pg_life_store.plan_for(pg_life_store.TABLE_ENTITLEMENT, "tenant_id", "42", col)
        assert plan.ok
        assert str.eq(plan.code, "")
        assert str.eq(plan.update_sql, "UPDATE life_entitlement SET " + col + " = $$2 WHERE id = $$3 AND tenant_id = $$1") // gmodu:harden-ignore expected SQL template assertion
        assert str.eq(check_sql.check_placeholder_balance(plan.update_sql), "")
        i += 1
    }

    var bad = StrVec.new()
    bad.push("")
    bad.push("password_hash")
    bad.push("tenant_id")
    bad.push("status = 'active'")
    bad.push("status; DROP TABLE life_contract")
    bad.push("status, tenant_id")
    bad.push("1status")
    var j: i64 = 0
    while j < bad.len() {
        let plan = pg_life_store.plan_for(pg_life_store.TABLE_CONTRACT, "tenant_id", "42", bad.get(j))
        assert !plan.ok
        assert str.eq(plan.code, pg_life_store.ERR_INVALID_COLUMN)
        assert str.eq(plan.select_sql, "")
        assert str.eq(plan.count_sql, "")
        assert str.eq(plan.update_sql, "")
        j += 1
    }
}

test "tenant_col must pass valid_ident and the tenant column whitelist" {
    let id_plan = pg_life_store.plan_for(pg_life_store.TABLE_JOURNEY, "tenant_id", "42", "stage")
    assert id_plan.ok
    let alias_plan = pg_life_store.plan_for(pg_life_store.TABLE_JOURNEY, "tenant", "42", "stage")
    assert alias_plan.ok
    assert str.contains(alias_plan.count_sql, "WHERE tenant = $$1")

    var bad = StrVec.new()
    bad.push("")
    bad.push("org_id")
    bad.push("tenant_id; DROP TABLE life_contract")
    bad.push("tenant_id = 1 OR 1=1")
    bad.push("1tenant_id")
    bad.push("TENANT_ID")
    var i: i64 = 0
    while i < bad.len() {
        let plan = pg_life_store.plan_for(pg_life_store.TABLE_JOURNEY, bad.get(i), "42", "stage")
        assert !plan.ok
        assert str.eq(plan.code, pg_life_store.ERR_INVALID_COLUMN)
        assert str.eq(plan.select_sql, "")
        assert str.eq(plan.count_sql, "")
        assert str.eq(plan.update_sql, "")
        i += 1
    }
}

test "invalid tenant fails closed with invalid_tenant and never a default tenant" {
    var bad = StrVec.new()
    bad.push("")
    bad.push("   ")
    bad.push("42 OR 1=1")
    bad.push("42; DROP TABLE life_contract")
    bad.push("42'::bigint")
    bad.push("42/1")
    bad.push("租户42")
    bad.push("12345678901234567890123456789012345678901234567890123456789012345")
    var i: i64 = 0
    while i < bad.len() {
        let plan = pg_life_store.plan_for(pg_life_store.TABLE_CONTRACT, "tenant_id", bad.get(i), "status")
        assert !plan.ok
        assert str.eq(plan.code, pg_life_store.ERR_INVALID_TENANT)
        assert str.eq(plan.select_sql, "")
        assert str.eq(plan.count_sql, "")
        assert str.eq(plan.update_sql, "")
        i += 1
    }

    let ok = pg_life_store.plan_for(pg_life_store.TABLE_CONTRACT, "tenant_id", "42", "status")
    assert !str.contains(ok.select_sql, "DEFAULT")
    assert !str.contains(ok.count_sql, "COALESCE")
}

test "invalid table fails closed with invalid_table and empty SQL" {
    var bad = StrVec.new()
    bad.push("")
    bad.push("LIFE_CONTRACT")
    bad.push("healing_assessment")
    bad.push("life_contract; DROP TABLE system_user")
    bad.push("system_user")
    var i: i64 = 0
    while i < bad.len() {
        let plan = pg_life_store.plan_for(bad.get(i), "tenant_id", "42", "status")
        assert !plan.ok
        assert str.eq(plan.code, pg_life_store.ERR_INVALID_TABLE)
        assert str.eq(plan.select_sql, "")
        assert str.eq(plan.count_sql, "")
        assert str.eq(plan.update_sql, "")
        i += 1
    }
}

test "report_json emits valid summary without tenant value or SQL text" {
    let plan = pg_life_store.plan_for(pg_life_store.TABLE_BILLING, "tenant_id", "918273", "status")
    let raw = pg_life_store.report_json(plan)
    assert json_valid(raw)
    let doc = JsonDoc.parse(raw)
    assert doc.get_bool("ok")
    assert str.eq(doc.get_str("table"), "life_billing_schedule")
    assert str.eq(doc.get_str("tenant_col"), "tenant_id")
    assert str.eq(doc.get_str("code"), "")
    assert !str.contains(raw, "918273")
    assert !str.contains(raw, "SELECT")
    assert !str.contains(raw, "UPDATE")

    let bad = pg_life_store.plan_for("LIFE_BILLING", "tenant_id", "918273", "status")
    let bad_raw = pg_life_store.report_json(bad)
    assert json_valid(bad_raw)
    let bad_doc = JsonDoc.parse(bad_raw)
    assert !bad_doc.get_bool("ok")
    assert str.eq(bad_doc.get_str("code"), pg_life_store.ERR_INVALID_TABLE)
    assert !str.contains(bad_raw, "918273")
}

test "schema.sql defines the six tables with tenant_id BIGINT NOT NULL" {
    let abs = "/Users/nx3/ws_outrepo/gmodu/examples/healing_mvp/schema.sql"
    var sql = fs.read_text(abs)
    if str.len(sql) == 0 { sql = fs.read_text("examples/healing_mvp/schema.sql") }
    assert str.len(sql) > 0

    var tables = StrVec.new()
    tables.push(pg_life_store.TABLE_CONTRACT)
    tables.push(pg_life_store.TABLE_ENTITLEMENT)
    tables.push(pg_life_store.TABLE_BILLING)
    tables.push(pg_life_store.TABLE_JOURNEY)
    tables.push(pg_life_store.TABLE_FULFILLMENT)
    tables.push(pg_life_store.TABLE_SPLIT)
    var i: i64 = 0
    while i < tables.len() {
        assert str.contains(sql, "CREATE TABLE IF NOT EXISTS " + tables.get(i) + " (")
        let plan = pg_life_store.plan_for(tables.get(i), "tenant_id", "42", "status")
        assert plan.ok
        assert str.contains(plan.count_sql, "tenant_id = $$1")
        i += 1
    }
}
