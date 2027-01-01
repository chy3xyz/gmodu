// Offline tests for sqlx-style query, pagination and tenant-predicate rendering.
// No live PostgreSQL server is required.

use std.fs
use std.str
use std.json.{JsonDoc, validate as json_valid}
use data.sqlx
use data.check_sql

fn make_spec(take table: str, take columns: StrVec, take where_sql: str, take order_by: str, limit: i64, offset: i64) -> sqlx.QuerySpec {
    sqlx.QuerySpec {
        table: table,
        columns: columns,
        where_sql: where_sql,
        order_by: order_by,
        limit: limit,
        offset: offset,
    }
}

fn clone_spec(s: sqlx.QuerySpec) -> sqlx.QuerySpec {
    sqlx.QuerySpec {
        table: str.concat(s.table, ""),
        columns: s.columns.clone(),
        where_sql: str.concat(s.where_sql, ""),
        order_by: str.concat(s.order_by, ""),
        limit: s.limit,
        offset: s.offset,
    }
}

fn base_spec() -> sqlx.QuerySpec {
    var cols = StrVec.new()
    cols.push("id")
    cols.push("status")
    make_spec("life_contract", cols, "status = $$1", "id ASC", 20, 40)
}

fn schema_text() -> str with fs.Read {
    let abs = "/Users/nx3/ws_outrepo/gmodu/examples/healing_mvp/schema.sql"
    let raw = fs.read_text(abs)
    if str.len(raw) > 0 { return raw }
    fs.read_text("examples/healing_mvp/schema.sql")
}

test "build_select and build_page render parameterized SELECT and COUNT with LIMIT/OFFSET" {
    let spec = base_spec()
    let sql = sqlx.build_select(clone_spec(spec), "tenant_id")
    assert str.eq(sql, "SELECT id, status FROM life_contract WHERE tenant_id = $$1 AND status = $$2 ORDER BY id ASC LIMIT 20 OFFSET 40")
    assert str.eq(check_sql.check_placeholder_balance(sql), "")

    let page = sqlx.build_page(spec, "tenant_id", "42")
    assert str.eq(page.sql, sql)
    assert str.eq(page.count_query, "SELECT COUNT(*) FROM life_contract WHERE tenant_id = $$1 AND status = $$2")
    assert str.eq(check_sql.check_placeholder_balance(page.count_query), "")
    assert page.rows.len() == 0
    assert page.rows.is_empty()
}

test "where_sql placeholders are renumbered past the head tenant bind" {
    var cols = StrVec.new()
    let spec = make_spec(
        "healing_assessment",
        cols,
        "status = $$1 AND risk_score >= $$2 AND customer_id = $$3",
        "created_at desc",
        50,
        0,
    )
    let sql = sqlx.build_select(clone_spec(spec), "tenant_id")
    assert str.eq(sql, "SELECT * FROM healing_assessment WHERE tenant_id = $$1 AND status = $$2 AND risk_score >= $$3 AND customer_id = $$4 ORDER BY created_at DESC LIMIT 50 OFFSET 0")
    assert str.eq(check_sql.check_placeholder_balance(sql), "")

    let page = sqlx.build_page(spec, "tenant_id", "7")
    assert str.eq(page.count_query, "SELECT COUNT(*) FROM healing_assessment WHERE tenant_id = $$1 AND status = $$2 AND risk_score >= $$3 AND customer_id = $$4")
    assert str.contains(sql, "risk_score >= $$3")
    assert !str.contains(sql, "risk_score >= $$2")
}

test "render_tenant_predicate validates identifier and 1-based index" {
    assert str.eq(sqlx.render_tenant_predicate("tenant_id", 1), "tenant_id = $$1")
    assert str.eq(sqlx.render_tenant_predicate("org_tenant_id", 3), "org_tenant_id = $$3")
    assert str.eq(sqlx.render_tenant_predicate("tenant_id; DROP TABLE x", 1), "")
    assert str.eq(sqlx.render_tenant_predicate("1tenant", 1), "")
    assert str.eq(sqlx.render_tenant_predicate("", 1), "")
    assert str.eq(sqlx.render_tenant_predicate("tenant_id", 0), "")
    assert str.eq(sqlx.render_tenant_predicate("tenant_id", -1), "")
    assert str.eq(sqlx.render_tenant_predicate("tenant_id", 513), "")
}

test "invalid table and column identifiers are rejected fail-closed" {
    var bad_cols = StrVec.new()
    bad_cols.push("id, (SELECT password_hash FROM system_user)")
    let bad_col = make_spec("life_contract", bad_cols, "", "", 10, 0)
    assert str.eq(sqlx.validate_query_spec(bad_col), sqlx.ERR_INVALID_QUERY)
    assert str.eq(sqlx.build_select(clone_spec(bad_col), "tenant_id"), "")

    let bad_table = make_spec("life_contract; DROP TABLE system_user", StrVec.new(), "", "", 10, 0)
    assert str.eq(sqlx.validate_query_spec(bad_table), sqlx.ERR_INVALID_QUERY)
    assert str.eq(sqlx.build_select(bad_table, "tenant_id"), "")

    let keyword_table = make_spec("select", StrVec.new(), "", "", 10, 0)
    assert str.eq(sqlx.validate_query_spec(keyword_table), sqlx.ERR_INVALID_QUERY)

    let bad_tenant_col = make_spec("life_contract", StrVec.new(), "", "", 10, 0)
    assert str.eq(sqlx.build_select(bad_tenant_col, "tenant_id = 1 OR 1=1"), "")
}

test "where_sql injection forms and bad placeholders are rejected" {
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
    attacks.push("1 = $$1")
    attacks.push("status = $$1 AND")
    attacks.push("SELECT = $$1")

    var i: i64 = 0
    while i < attacks.len() {
        let s = make_spec("life_contract", StrVec.new(), attacks.get(i), "", 10, 0)
        assert str.eq(sqlx.validate_query_spec(s), sqlx.ERR_INVALID_QUERY)
        assert str.eq(sqlx.build_select(s, "tenant_id"), "")
        i += 1
    }

    let safe = make_spec("life_contract", StrVec.new(), "status = $$1 AND amount_cents >= $$2", "", 10, 0)
    assert str.eq(sqlx.validate_query_spec(safe), "")
}

test "missing tenant or invalid tenant_col fails closed without default fallback" {
    let empty_tenant = sqlx.build_page(base_spec(), "tenant_id", "")
    assert empty_tenant.rows.len() == 0
    assert str.eq(empty_tenant.sql, "")
    assert str.eq(empty_tenant.count_query, "")
    assert !str.contains(sqlx.report_json(empty_tenant), "\"ok\":true")

    let blank_tenant = sqlx.build_page(base_spec(), "tenant_id", "   ")
    assert blank_tenant.rows.len() == 0
    assert str.eq(blank_tenant.sql, "")

    let bad_col = sqlx.build_page(base_spec(), "tenant_id;DROP", "42")
    assert bad_col.rows.len() == 0
    assert str.eq(bad_col.sql, "")
    assert str.eq(bad_col.count_query, "")

    let ok = sqlx.build_page(base_spec(), "tenant_id", "42")
    assert str.len(ok.sql) > 0
    assert str.contains(ok.sql, "tenant_id = $$1")
    assert !str.contains(ok.sql, "DEFAULT")
    assert !str.contains(ok.sql, "COALESCE")
}

test "limit and offset bounds return ERR_ROW_LIMIT" {
    let zero_limit = make_spec("life_contract", StrVec.new(), "", "", 0, 0)
    assert str.eq(sqlx.validate_query_spec(zero_limit), sqlx.ERR_ROW_LIMIT)
    assert str.eq(sqlx.build_select(zero_limit, "tenant_id"), "")

    let over_limit = make_spec("life_contract", StrVec.new(), "", "", 201, 0)
    assert str.eq(sqlx.validate_query_spec(over_limit), sqlx.ERR_ROW_LIMIT)
    assert str.eq(sqlx.build_page(over_limit, "tenant_id", "1").sql, "")

    let neg_offset = make_spec("life_contract", StrVec.new(), "", "", 10, -1)
    assert str.eq(sqlx.validate_query_spec(neg_offset), sqlx.ERR_ROW_LIMIT)
    assert str.eq(sqlx.build_page(neg_offset, "tenant_id", "1").sql, "")

    let over_offset = make_spec("life_contract", StrVec.new(), "", "", 10, 1000000001)
    assert str.eq(sqlx.validate_query_spec(over_offset), sqlx.ERR_ROW_LIMIT)

    let edge = make_spec("life_contract", StrVec.new(), "", "", 200, 0)
    assert str.eq(sqlx.validate_query_spec(edge), "")
    assert str.contains(sqlx.build_select(edge, "tenant_id"), "LIMIT 200 OFFSET 0")
}

test "order_by allows ident with ASC/DESC and rejects injection" {
    let spec1 = make_spec("life_contract", StrVec.new(), "", "created_at DESC", 10, 0)
    assert str.eq(sqlx.validate_query_spec(spec1), "")
    assert str.contains(sqlx.build_select(spec1, "tenant_id"), "ORDER BY created_at DESC LIMIT 10")

    let spec2 = make_spec("life_contract", StrVec.new(), "", "id", 10, 0)
    assert str.eq(sqlx.validate_query_spec(spec2), "")
    assert str.contains(sqlx.build_select(spec2, "tenant_id"), "ORDER BY id LIMIT 10")

    var bad = StrVec.new()
    bad.push("id ASC, name DESC")
    bad.push("id; DROP TABLE life_contract")
    bad.push("id DESC -- comment")
    bad.push("1 = 1")
    bad.push("id LIMIT 10")
    bad.push("id SIDEWAYS")
    var i: i64 = 0
    while i < bad.len() {
        let s = make_spec("life_contract", StrVec.new(), "", bad.get(i), 10, 0)
        assert str.eq(sqlx.validate_query_spec(s), sqlx.ERR_INVALID_QUERY)
        assert str.eq(sqlx.build_select(s, "tenant_id"), "")
        i += 1
    }
}

test "report_json emits valid JSON for both ok and fail-closed page results" {
    let raw = sqlx.report_json(sqlx.build_page(base_spec(), "tenant_id", "1001"))
    assert json_valid(raw)
    let doc = JsonDoc.parse(raw)
    assert doc.get_bool("ok")
    assert doc.get_i64("rows") == 0
    assert str.contains(raw, "WHERE tenant_id = $$1")
    assert str.contains(raw, "COUNT(*)")

    let bad_raw = sqlx.report_json(sqlx.build_page(base_spec(), "tenant_id", ""))
    assert json_valid(bad_raw)
    assert str.contains(bad_raw, "\"ok\":false")
    assert str.contains(bad_raw, sqlx.ERR_TENANT_MISSING)
}

test "contract constants and validate_query_spec error codes match MVP_HEALING 5.1" {
    assert str.eq(sqlx.ERR_INVALID_QUERY, "invalid_query")
    assert str.eq(sqlx.ERR_TENANT_MISSING, "tenant_missing")
    assert str.eq(sqlx.ERR_ROW_LIMIT, "row_limit_exceeded")

    assert str.eq(sqlx.validate_query_spec(base_spec()), "")
    let bad = make_spec("", StrVec.new(), "", "", 10, 0)
    assert str.eq(sqlx.validate_query_spec(bad), sqlx.ERR_INVALID_QUERY)
    let too_many = make_spec("life_contract", StrVec.new(), "", "", 5000, 0)
    assert str.eq(sqlx.validate_query_spec(too_many), sqlx.ERR_ROW_LIMIT)
}

test "schema.sql contains all 18 groups with tenant_id NOT NULL and composite indexes" {
    let sql = schema_text()
    assert str.len(sql) > 0

    var required = StrVec.new()
    required.push("system_tenant")
    required.push("system_user")
    required.push("system_role")
    required.push("system_permission")
    required.push("life_industry_pack")
    required.push("crm_customer")
    required.push("marketing_lead")
    required.push("marketing_landing_page")
    required.push("life_contract")
    required.push("life_entitlement")
    required.push("life_billing_schedule")
    required.push("life_journey_instance")
    required.push("life_fulfillment_event")
    required.push("life_attribution_split")
    required.push("healing_assessment")
    required.push("healing_crisis_guard")
    required.push("ai_prompt_contract")
    required.push("ai_conversation")
    required.push("gmodu_dead_letter")
    required.push("gmodu_outbox")

    var tables: i64 = 0
    var tenant_not_null: i64 = 0
    var composite_idx: i64 = 0
    var i: i64 = 0
    while i < required.len() {
        let name = required.get(i)
        assert str.contains(sql, "CREATE TABLE IF NOT EXISTS " + name + " (")
        i += 1
    }

    let lines = str.lines(sql)
    i = 0
    while i < lines.len() {
        let line = lines.get(i)
        if str.starts_with(str.trim(line), "CREATE TABLE") { tables += 1 }
        if str.starts_with(str.trim(line), "tenant_id BIGINT NOT NULL") { tenant_not_null += 1 }
        if str.starts_with(str.trim(line), "CREATE INDEX") && str.contains(line, "(tenant_id,") { composite_idx += 1 }
        i += 1
    }
    assert tables == 20
    assert tenant_not_null == 20
    assert composite_idx >= 20
    assert !str.contains(str.to_upper(sql), "TENANT_ID BIGINT NOT NULL DEFAULT")
    assert !str.contains(str.to_upper(sql), "COALESCE(TENANT_ID")
    assert str.contains(sql, "perm_code VARCHAR(128) NOT NULL")
    assert str.contains(sql, "slug VARCHAR(128) NOT NULL UNIQUE")
    assert str.contains(sql, "password_hash TEXT NOT NULL")
    assert str.contains(sql, "deny_topics_json JSONB NOT NULL")
    assert str.contains(sql, "risk_score INT NOT NULL")
    assert str.contains(sql, "severity VARCHAR(32) NOT NULL")
}
