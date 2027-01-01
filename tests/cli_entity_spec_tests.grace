// EntitySpec sensitive-column exclusion, fail-closed agent binding and DDL parsing.

use std.str
use std.json.{JsonDoc, validate as json_valid}
use cli.entity_spec

fn sample_cols() -> StrVec {
    var cols = StrVec.new()
    cols.push("id")
    cols.push("tenant_id")
    cols.push("email")
    cols.push("password_hash")
    cols.push("api_token")
    cols.push("created_at")
    cols
}

test "is_sensitive_col matches sensitive substrings case-insensitively" {
    assert entity_spec.is_sensitive_col("password")
    assert entity_spec.is_sensitive_col("PASSWORD_HASH")
    assert entity_spec.is_sensitive_col("client_secret")
    assert entity_spec.is_sensitive_col("accessToken")
    assert entity_spec.is_sensitive_col("api_key")
    assert entity_spec.is_sensitive_col("PRIVATE_KEY")
    assert entity_spec.is_sensitive_col("ssn")
    assert entity_spec.is_sensitive_col("credential_json")
    assert entity_spec.is_sensitive_col("token_salt")
    assert !entity_spec.is_sensitive_col("tenant_id")
    assert !entity_spec.is_sensitive_col("email")
    assert !entity_spec.is_sensitive_col("display_name")
}

test "is_tenant_col recognizes tenant discriminator columns" {
    assert entity_spec.is_tenant_col("tenant_id")
    assert entity_spec.is_tenant_col("tenant")
    assert entity_spec.is_tenant_col("org_id")
    assert entity_spec.is_tenant_col("workspace_id")
    assert entity_spec.is_tenant_col("TENANT_ID")
    assert !entity_spec.is_tenant_col("user_id")
    assert !entity_spec.is_tenant_col("id")
}

test "build_entity_spec excludes sensitive columns and binds read-only shadow mode" {
    let spec = entity_spec.build_entity_spec("users", sample_cols())
    assert str.eq(spec.table, "users")
    assert spec.columns.len() == 6
    assert spec.readable.len() == 4
    assert spec.sensitive.len() == 2
    assert str.eq(spec.readable.get(0), "id")
    assert str.eq(spec.readable.get(1), "tenant_id")
    assert str.eq(spec.readable.get(2), "email")
    assert str.eq(spec.readable.get(3), "created_at")
    assert str.eq(spec.sensitive.get(0), "password_hash")
    assert str.eq(spec.sensitive.get(1), "api_token")
    assert str.eq(spec.tenant_col, "tenant_id")
    assert str.eq(spec.agent_mode, "shadow")
    assert str.eq(spec.allow_tools, "read:users")
}

test "spec_json emits stable allowlist JSON with sensitive columns only in sensitive_excluded" {
    let j = entity_spec.spec_json(entity_spec.build_entity_spec("users", sample_cols()))
    assert json_valid(j)
    let doc = JsonDoc.parse(j)
    assert str.eq(doc.get_str("table"), "users")
    assert str.eq(doc.get_str("tenant_col"), "tenant_id")
    assert str.eq(doc.get_str("agent_mode"), "shadow")
    assert str.eq(doc.get_str("allow_tools"), "read:users")
    assert str.contains(j, "\"readable_columns\":[\"id\",\"tenant_id\",\"email\",\"created_at\"]")
    assert str.contains(j, "\"sensitive_excluded\":[\"password_hash\",\"api_token\"]")
    assert !str.contains(j, "\"readable_columns\":[\"id\",\"tenant_id\",\"email\",\"password_hash\"")
}

test "agent_binding_json is fail-closed shadow with read-only max_risk" {
    let j = entity_spec.agent_binding_json(entity_spec.build_entity_spec("users", sample_cols()))
    assert json_valid(j)
    assert str.eq(j, r#"{"mode":"shadow","allow_tools":"read:users","tenant_scope":"tenant_id","max_risk":"read"}"#)
    let doc = JsonDoc.parse(j)
    assert str.eq(doc.get_str("mode"), "shadow")
    assert str.eq(doc.get_str("max_risk"), "read")
    assert str.eq(doc.get_str("tenant_scope"), "tenant_id")
}

test "build_entity_spec handles missing tenant column" {
    var cols = StrVec.new()
    cols.push("id")
    cols.push("label")
    let spec = entity_spec.build_entity_spec("tags", cols)
    assert str.eq(spec.tenant_col, "")
    assert str.eq(spec.allow_tools, "read:tags")
    let binding = entity_spec.agent_binding_json(spec)
    assert json_valid(binding)
    assert str.contains(binding, r#""tenant_scope":"""#)
}

test "parse_schema_tables extracts sanitized unique table names from DDL" {
    let sql = r#"CREATE TABLE IF NOT EXISTS users (id INTEGER, tenant_id TEXT, password_hash TEXT);
CREATE TABLE orders (id INTEGER, org_id TEXT);
CREATE TABLE users (id INTEGER);"#
    let tables = entity_spec.parse_schema_tables(sql)
    assert tables.len() == 2
    assert str.eq(tables.get(0), "users")
    assert str.eq(tables.get(1), "orders")
    let spec = entity_spec.build_entity_spec(tables.get(0), sample_cols())
    assert str.eq(spec.allow_tools, "read:users")

    assert entity_spec.parse_schema_tables("no tables here").len() == 0
    let hostile = entity_spec.parse_schema_tables(r#"CREATE TABLE users; DROP TABLE secrets (id INTEGER);"#)
    assert hostile.len() == 1
    assert str.eq(hostile.get(0), "users")
}
