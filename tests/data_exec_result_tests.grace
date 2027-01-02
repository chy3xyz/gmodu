// Offline tests for data.exec_result (Unified Data P2-1).
// Verifies the ok/fail envelopes, fatal finding format, error-code registry
// delegation and redacted JSON reports with no detail/ids/tenant/SQL leakage.

use std.str
use std.json.{JsonDoc, validate as json_valid}
use data.exec_result
use core.error_codes

fn expected_keys() -> StrVec {
    var k = StrVec.new()
    k.push("ok")
    k.push("dialect")
    k.push("rows")
    k.push("affected")
    k.push("count")
    k.push("code")
    k.push("http_status")
    k.push("redacted")
    k.push("findings")
    k.push("id_count")
    k
}

test "ok_result preserves counters and ids with empty code and findings" {
    var ids = StrVec.new()
    ids.push("101")
    ids.push("202")
    let res = exec_result.ok_result("postgres", 3, 0, 3, ids)
    assert res.ok
    assert str.eq(res.dialect, "postgres")
    assert res.rows == 3
    assert res.affected == 0
    assert res.count == 3
    assert res.ids.len() == 2
    assert str.eq(res.ids.get(0), "101")
    assert str.eq(res.ids.get(1), "202")
    assert str.eq(res.code, "")
    assert res.findings.len() == 0
    assert str.eq(exec_result.finding_code(res), "")
}

test "ok_result supports sqlite zero-row and update affected envelopes" {
    let empty = exec_result.ok_result("sqlite", 0, 0, 0, StrVec.new())
    assert empty.ok
    assert str.eq(empty.dialect, "sqlite")
    assert empty.rows == 0
    assert empty.affected == 0
    assert empty.count == 0
    assert empty.ids.len() == 0
    assert empty.findings.len() == 0

    let upd = exec_result.ok_result("sqlite", 0, 1, 0, StrVec.new())
    assert upd.ok
    assert upd.affected == 1
    assert upd.rows == 0
}

test "fail_result emits exactly one fatal code detail finding and zero counters" {
    let res = exec_result.fail_result("postgres", exec_result.ERR_BIND_MISMATCH,
        "bind_count=3 supplied=2")
    assert !res.ok
    assert str.eq(res.dialect, "postgres")
    assert res.rows == 0
    assert res.affected == 0
    assert res.count == 0
    assert res.ids.len() == 0
    assert str.eq(res.code, "exec_bind_mismatch")
    assert res.findings.len() == 1
    assert str.eq(res.findings.get(0),
        "fatal|exec_bind_mismatch|bind_count=3 supplied=2")
    assert str.eq(exec_result.finding_code(res), "exec_bind_mismatch")
}

test "fail_result finding format tolerates pipes and empty detail" {
    let piped = exec_result.fail_result("sqlite", exec_result.ERR_INVALID_PLAN,
        "tenant=TENANT_SECRET_42|reason=plan_check")
    assert piped.findings.len() == 1
    assert str.eq(piped.findings.get(0),
        "fatal|exec_invalid_plan|tenant=TENANT_SECRET_42|reason=plan_check")
    assert str.eq(exec_result.finding_code(piped), "exec_invalid_plan")

    let bare = exec_result.fail_result("sqlite", exec_result.ERR_SQL_CHECK, "")
    assert bare.findings.len() == 1
    assert str.eq(bare.findings.get(0), "fatal|sql_check_failed|")
    assert str.eq(exec_result.finding_code(bare), "sql_check_failed")
}

test "finding_code selects first fatal rule and ignores non-fatal entries" {
    let empty = exec_result.ok_result("postgres", 1, 0, 1, StrVec.new())
    assert str.eq(exec_result.finding_code(empty), "")

    var mut_res = exec_result.fail_result("postgres", exec_result.ERR_EXEC_ERROR, "q1")
    mut_res.findings.push("warn|ignored_code|not_fatal")
    mut_res.findings.push("fatal|exec_dialect_mismatch|second")
    mut_res.findings.push("fatal|exec_invalid_plan|third")
    assert mut_res.findings.len() == 4
    assert str.eq(exec_result.finding_code(mut_res), "sql_error")

    var synthetic = StrVec.new()
    synthetic.push("warn|first|detail")
    synthetic.push("fatal|")
    synthetic.push("fatal|exec_bind_mismatch|detail")
    let res0 = exec_result.ok_result("sqlite", 0, 0, 0, StrVec.new())
    var res = res0
    res.findings = synthetic
    assert str.eq(exec_result.finding_code(res), "exec_bind_mismatch")
}

test "http_status delegates to core.error_codes and fails closed on unknown codes" {
    assert exec_result.http_status(exec_result.ERR_INVALID_PLAN) == 400
    assert exec_result.http_status(exec_result.ERR_DIALECT_MISMATCH) == 400
    assert exec_result.http_status(exec_result.ERR_BIND_MISMATCH) == 400
    assert exec_result.http_status(exec_result.ERR_INVALID_TENANT) == 400
    assert exec_result.http_status(exec_result.ERR_INVALID_IDENT) == 400
    assert exec_result.http_status(exec_result.ERR_ROW_LIMIT) == 400
    assert exec_result.http_status(exec_result.ERR_SQL_CHECK) == 500
    assert exec_result.http_status(exec_result.ERR_EXEC_ERROR) == 500
    assert exec_result.http_status("not_registered_code") == 500
    assert exec_result.http_status("") == 500
    assert exec_result.http_status(exec_result.ERR_INVALID_PLAN)
        == error_codes.http_status(exec_result.ERR_INVALID_PLAN)
}

test "is_redacted delegates to core.error_codes and fails closed on unknown codes" {
    assert exec_result.is_redacted(exec_result.ERR_INVALID_PLAN)
    assert exec_result.is_redacted(exec_result.ERR_DIALECT_MISMATCH)
    assert exec_result.is_redacted(exec_result.ERR_BIND_MISMATCH)
    assert exec_result.is_redacted(exec_result.ERR_SQL_CHECK)
    assert exec_result.is_redacted(exec_result.ERR_EXEC_ERROR)
    assert !exec_result.is_redacted(exec_result.ERR_INVALID_TENANT)
    assert !exec_result.is_redacted(exec_result.ERR_INVALID_IDENT)
    assert !exec_result.is_redacted(exec_result.ERR_ROW_LIMIT)
    assert exec_result.is_redacted("not_registered_code")
    assert exec_result.is_redacted("")
    assert exec_result.is_redacted(exec_result.ERR_EXEC_ERROR)
        == error_codes.is_redacted(exec_result.ERR_EXEC_ERROR)
}

test "report_json emits exactly the ten curated keys for ok_result" {
    var ids = StrVec.new()
    ids.push("ID_SECRET_7")
    ids.push("ID_SECRET_8")
    let raw = exec_result.report_json(
        exec_result.ok_result("postgres", 7, 0, 7, ids))
    assert json_valid(raw)
    let doc = JsonDoc.parse(raw)
    let keys: StrVec = doc.keys()
    let want = expected_keys()
    assert keys.len() == want.len()
    var i: i64 = 0
    while i < want.len() {
        assert doc.has_key(want.get(i))
        i += 1
    }
    assert doc.get_bool("ok")
    assert str.eq(doc.get_str("dialect"), "postgres")
    assert doc.get_i64("rows") == 7
    assert doc.get_i64("affected") == 0
    assert doc.get_i64("count") == 7
    assert str.eq(doc.get_str("code"), "")
    assert doc.get_i64("http_status") == 500
    assert doc.get_bool("redacted")
    assert doc.get_i64("findings") == 0
    assert doc.get_i64("id_count") == 2
}

test "report_json on fail_result reflects registry status and redaction" {
    let res = exec_result.fail_result("sqlite", exec_result.ERR_BIND_MISMATCH,
        "tenant=TENANT_SECRET_42|bind_count=3 supplied=2|query=QUERY_SECRET_99")
    let raw = exec_result.report_json(res)
    assert json_valid(raw)
    let doc = JsonDoc.parse(raw)
    let keys: StrVec = doc.keys()
    assert keys.len() == 10
    assert !doc.get_bool("ok")
    assert str.eq(doc.get_str("dialect"), "sqlite")
    assert doc.get_i64("rows") == 0
    assert doc.get_i64("affected") == 0
    assert doc.get_i64("count") == 0
    assert str.eq(doc.get_str("code"), "exec_bind_mismatch")
    assert doc.get_i64("http_status") == 400
    assert doc.get_bool("redacted")
    assert doc.get_i64("findings") == 1
    assert doc.get_i64("id_count") == 0
}

test "report_json never leaks detail ids tenant values or SQL text" {
    var ids = StrVec.new()
    ids.push("TENANT_SECRET_42")
    ids.push("BIND_SECRET_99")
    ids.push("SELECT id FROM secret_table")
    let ok_raw = exec_result.report_json(
        exec_result.ok_result("postgres", 3, 0, 3, ids))
    assert json_valid(ok_raw)
    assert !str.contains(ok_raw, "TENANT_SECRET_42")
    assert !str.contains(ok_raw, "BIND_SECRET_99")
    assert !str.contains(ok_raw, "SELECT id FROM secret_table")
    assert !str.contains(ok_raw, "secret_table")
    assert !str.contains(ok_raw, "ids")

    let fail_raw = exec_result.report_json(exec_result.fail_result("postgres",
        exec_result.ERR_EXEC_ERROR,
        "tenant=TENANT_SECRET_42 value=BIND_SECRET_99 sql=SELECT id FROM secret_table"))
    assert json_valid(fail_raw)
    assert !str.contains(fail_raw, "TENANT_SECRET_42")
    assert !str.contains(fail_raw, "BIND_SECRET_99")
    assert !str.contains(fail_raw, "SELECT id FROM secret_table")
    assert !str.contains(fail_raw, "secret_table")
    assert str.contains(fail_raw, "\"findings\":1")
}

test "report_json fails closed for unregistered error codes" {
    let res = exec_result.fail_result("postgres", "unknown_exec_code",
        "tenant=TENANT_SECRET_42")
    let raw = exec_result.report_json(res)
    assert json_valid(raw)
    let doc = JsonDoc.parse(raw)
    assert doc.get_i64("http_status") == 500
    assert doc.get_bool("redacted")
    assert str.eq(doc.get_str("code"), "unknown_exec_code")
    assert !str.contains(raw, "TENANT_SECRET_42")
}

test "error constants match the shared registry codes" {
    assert str.eq(exec_result.ERR_INVALID_PLAN, "exec_invalid_plan")
    assert str.eq(exec_result.ERR_DIALECT_MISMATCH, "exec_dialect_mismatch")
    assert str.eq(exec_result.ERR_BIND_MISMATCH, "exec_bind_mismatch")
    assert str.eq(exec_result.ERR_INVALID_TENANT, "invalid_tenant")
    assert str.eq(exec_result.ERR_INVALID_IDENT, "invalid_identifier")
    assert str.eq(exec_result.ERR_ROW_LIMIT, "row_limit_exceeded")
    assert str.eq(exec_result.ERR_SQL_CHECK, "sql_check_failed")
    assert str.eq(exec_result.ERR_EXEC_ERROR, "sql_error")

    assert error_codes.valid_code(exec_result.ERR_INVALID_PLAN)
    assert error_codes.valid_code(exec_result.ERR_DIALECT_MISMATCH)
    assert error_codes.valid_code(exec_result.ERR_BIND_MISMATCH)
    assert str.eq(error_codes.lookup(exec_result.ERR_INVALID_PLAN).layer, "data")
    assert str.eq(error_codes.lookup(exec_result.ERR_DIALECT_MISMATCH).layer, "data")
    assert str.eq(error_codes.lookup(exec_result.ERR_BIND_MISMATCH).layer, "data")
}
