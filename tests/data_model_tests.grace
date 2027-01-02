// Compile-time model metadata and tenant-bound CRUD SQL generation tests.

use std.str
use std.json.{JsonDoc, validate as json_valid}
use data.model
use data.dialect
use data.check_sql
use data.model_types.{OrderRow, InvoiceRow}

fn sample_order() -> OrderRow {
    OrderRow { tenant_id: "tenant-secret-42", id: 7, status: "secret-open" }
}

fn sample_invoice() -> InvoiceRow {
    InvoiceRow { org_id: "org-secret-9", invoice_id: 11, amount: 500, memo: "secret-paid" }
}

fn order_meta() -> model.ModelMeta {
    model.meta_for(sample_order(), "orders", "tenant_id", "id")
}

fn invoice_meta() -> model.ModelMeta {
    model.meta_for(sample_invoice(), "invoices", "org_id", "invoice_id")
}

fn bad_order_meta() -> model.ModelMeta {
    model.meta_for(sample_order(), "orders", "ghost_tenant", "id")
}

test "columns_of unrolls fields in declaration order for distinct structs" {
    let cols = model.columns_of(sample_order())
    assert cols.len() == 3
    assert str.eq(cols.get(0), "tenant_id")
    assert str.eq(cols.get(1), "id")
    assert str.eq(cols.get(2), "status")

    let icols = model.columns_of(sample_invoice())
    assert icols.len() == 4
    assert str.eq(icols.get(0), "org_id")
    assert str.eq(icols.get(1), "invoice_id")
    assert str.eq(icols.get(2), "amount")
    assert str.eq(icols.get(3), "memo")
}

test "meta_for accepts validated identifiers and declared columns" {
    let m = order_meta()
    assert m.ok
    assert str.eq(m.code, "")
    assert str.eq(m.table, "orders")
    assert str.eq(m.tenant_col, "tenant_id")
    assert str.eq(m.pk_col, "id")
    assert m.columns.len() == 3

    let m2 = invoice_meta()
    assert m2.ok
    assert str.eq(m2.table, "invoices")
    assert str.eq(m2.tenant_col, "org_id")
    assert str.eq(m2.pk_col, "invoice_id")
    assert m2.columns.len() == 4
}

test "meta_for fails closed on missing tenant, missing pk, keyword and invalid ident" {
    let missing_tenant = model.meta_for(sample_order(), "orders", "ghost_tenant", "id")
    assert !missing_tenant.ok
    assert str.eq(missing_tenant.code, model.ERR_NO_TENANT_COL)
    assert str.eq(missing_tenant.table, "")
    assert missing_tenant.columns.len() == 0

    let keyword_tenant = model.meta_for(sample_order(), "orders", "SELECT", "id")
    assert !keyword_tenant.ok
    assert str.eq(keyword_tenant.code, model.ERR_NO_TENANT_COL)

    let missing_pk = model.meta_for(sample_order(), "orders", "tenant_id", "ghost_pk")
    assert !missing_pk.ok
    assert str.eq(missing_pk.code, model.ERR_INVALID_MODEL)

    let keyword_table = model.meta_for(sample_order(), "DROP", "tenant_id", "id")
    assert !keyword_table.ok
    assert str.eq(keyword_table.code, model.ERR_INVALID_MODEL)

    let bad_pk = model.meta_for(sample_order(), "orders", "tenant_id", "1bad")
    assert !bad_pk.ok
    assert str.eq(bad_pk.code, model.ERR_INVALID_MODEL)

    let same_col = model.meta_for(sample_order(), "orders", "id", "id")
    assert !same_col.ok
    assert str.eq(same_col.code, model.ERR_INVALID_MODEL)
}

test "postgres SQL generation: tenant is bind #1 and placeholders balance" {
    let o = sample_order()

    let ins = model.insert_sql(o, take order_meta(), dialect.DIALECT_POSTGRES)
    assert str.eq(ins, "INSERT INTO orders(tenant_id,id,status) VALUES($$1,$$2,$$3)")
    assert !str.contains(ins, "secret")
    assert str.eq(check_sql.check_placeholder_balance(ins), "")

    let sel = model.select_by_tenant_sql[OrderRow](take order_meta(), dialect.DIALECT_POSTGRES, 10)
    assert str.eq(sel, "SELECT tenant_id,id,status FROM orders WHERE tenant_id = $$1 LIMIT 10")
    assert str.contains(sel, "tenant_id = $$1")
    assert str.eq(check_sql.check_placeholder_balance(sel), "")

    let upd = model.update_by_tenant_sql(o, take order_meta(), dialect.DIALECT_POSTGRES)
    assert str.eq(upd, "UPDATE orders SET status = $$2 WHERE id = $$3 AND tenant_id = $$1")
    assert str.contains(upd, "tenant_id = $$1")
    assert !str.contains(upd, "secret")
    assert str.eq(check_sql.check_placeholder_balance(upd), "")

    let cnt = model.count_by_tenant_sql(take order_meta(), dialect.DIALECT_POSTGRES)
    assert str.eq(cnt, "SELECT count(*) FROM orders WHERE tenant_id = $$1")
    assert str.contains(cnt, "tenant_id = $$1")
    assert str.eq(check_sql.check_placeholder_balance(cnt), "")
}

test "sqlite SQL generation: tenant predicate uses dialect placeholder" {
    let o = sample_order()

    let ins = model.insert_sql(o, take order_meta(), dialect.DIALECT_SQLITE)
    assert str.eq(ins, "INSERT INTO orders(tenant_id,id,status) VALUES(?,?,?)")
    assert !str.contains(ins, "secret")

    let sel = model.select_by_tenant_sql[OrderRow](take order_meta(), dialect.DIALECT_SQLITE, 10)
    assert str.eq(sel, "SELECT tenant_id,id,status FROM orders WHERE tenant_id = ? LIMIT 10")
    assert str.contains(sel, "tenant_id = ?")

    let upd = model.update_by_tenant_sql(o, take order_meta(), dialect.DIALECT_SQLITE)
    assert str.eq(upd, "UPDATE orders SET status = ? WHERE id = ? AND tenant_id = ?")
    assert str.contains(upd, "tenant_id = ?")
    assert !str.contains(upd, "secret")

    let cnt = model.count_by_tenant_sql(take order_meta(), dialect.DIALECT_SQLITE)
    assert str.eq(cnt, "SELECT count(*) FROM orders WHERE tenant_id = ?")
    assert str.contains(cnt, "tenant_id = ?")
}

test "second struct generates multi-column tenant-bound SQL with contiguous binds" {
    let v = sample_invoice()
    let ins = model.insert_sql(v, take invoice_meta(), dialect.DIALECT_POSTGRES)
    assert str.eq(ins, "INSERT INTO invoices(org_id,invoice_id,amount,memo) VALUES($$1,$$2,$$3,$$4)")
    assert str.eq(check_sql.check_placeholder_balance(ins), "")

    let sel = model.select_by_tenant_sql[InvoiceRow](take invoice_meta(), dialect.DIALECT_POSTGRES, 25)
    assert str.eq(sel, "SELECT org_id,invoice_id,amount,memo FROM invoices WHERE org_id = $$1 LIMIT 25")
    assert str.eq(check_sql.check_placeholder_balance(sel), "")

    let upd = model.update_by_tenant_sql(v, take invoice_meta(), dialect.DIALECT_POSTGRES)
    assert str.eq(upd, "UPDATE invoices SET amount = $$2,memo = $$3 WHERE invoice_id = $$4 AND org_id = $$1")
    assert str.contains(upd, "org_id = $$1")
    assert !str.contains(upd, "secret")
    assert str.eq(check_sql.check_placeholder_balance(upd), "")

    let cnt = model.count_by_tenant_sql(take invoice_meta(), dialect.DIALECT_POSTGRES)
    assert str.eq(cnt, "SELECT count(*) FROM invoices WHERE org_id = $$1")
    assert str.eq(check_sql.check_placeholder_balance(cnt), "")

    let ins_s = model.insert_sql(v, take invoice_meta(), dialect.DIALECT_SQLITE)
    assert str.eq(ins_s, "INSERT INTO invoices(org_id,invoice_id,amount,memo) VALUES(?,?,?,?)")
    let sel_s = model.select_by_tenant_sql[InvoiceRow](take invoice_meta(), dialect.DIALECT_SQLITE, 25)
    assert str.eq(sel_s, "SELECT org_id,invoice_id,amount,memo FROM invoices WHERE org_id = ? LIMIT 25")
    let upd_s = model.update_by_tenant_sql(v, take invoice_meta(), dialect.DIALECT_SQLITE)
    assert str.eq(upd_s, "UPDATE invoices SET amount = ?,memo = ? WHERE invoice_id = ? AND org_id = ?")
    let cnt_s = model.count_by_tenant_sql(take invoice_meta(), dialect.DIALECT_SQLITE)
    assert str.eq(cnt_s, "SELECT count(*) FROM invoices WHERE org_id = ?")
}

test "invalid dialect, meta or limit fails closed to empty SQL" {
    let o = sample_order()
    assert str.eq(model.insert_sql(o, take order_meta(), "mysql"), "")
    assert str.eq(model.select_by_tenant_sql[OrderRow](take order_meta(), "", 10), "")
    assert str.eq(model.select_by_tenant_sql[OrderRow](take order_meta(), dialect.DIALECT_POSTGRES, 0), "")
    assert str.eq(model.select_by_tenant_sql[OrderRow](take order_meta(), dialect.DIALECT_POSTGRES, 9999), "")
    assert str.eq(model.count_by_tenant_sql(take order_meta(), "mysql"), "")
    assert str.eq(model.update_by_tenant_sql(o, take order_meta(), "mysql"), "")

    assert str.eq(model.insert_sql(o, take bad_order_meta(), dialect.DIALECT_POSTGRES), "")
    assert str.eq(model.select_by_tenant_sql[OrderRow](take bad_order_meta(), dialect.DIALECT_POSTGRES, 10), "")
    assert str.eq(model.update_by_tenant_sql(o, take bad_order_meta(), dialect.DIALECT_POSTGRES), "")
    assert str.eq(model.count_by_tenant_sql(take bad_order_meta(), dialect.DIALECT_POSTGRES), "")
}

test "report_json is valid and contains no field values or SQL text" {
    let j = model.report_json(take order_meta())
    assert json_valid(j)
    assert str.contains(j, "\"ok\":true")
    assert str.contains(j, "\"table\":\"orders\"")
    assert str.contains(j, "\"tenant_col\":\"tenant_id\"")
    assert str.contains(j, "\"pk_col\":\"id\"")
    assert str.contains(j, "\"columns\":3")
    assert str.contains(j, "\"code\":\"\"")
    assert !str.contains(j, "secret")
    assert !str.contains(j, "SELECT")
    assert !str.contains(j, "INSERT")
    assert !str.contains(j, "UPDATE")

    let ji = model.report_json(take invoice_meta())
    assert json_valid(ji)
    assert str.contains(ji, "\"columns\":4")
    assert !str.contains(ji, "secret")

    let jb = model.report_json(take bad_order_meta())
    assert json_valid(jb)
    assert str.contains(jb, model.ERR_NO_TENANT_COL)
    assert !str.contains(jb, "secret")
}
