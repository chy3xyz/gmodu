//! Compile-time model metadata and tenant-bound CRUD SQL generation.
//!
//! Column names are unrolled from `Type.fields(T)` with post-monomorphization
//! reflection. All field values are bound by the caller through placeholders:
//! no entity value is ever interpolated into SQL text. The compile-time tenant
//! guard is enforced by API shape -- every query generator requires a validated
//! `ModelMeta` with a declared tenant column, and no tenant-free API exists.

use std.str
use std.json.{JsonBuilder}
use data.dialect
use data.check_sql
// Post-monomorphization `Type.fields(T)` resolves struct symbols in this
// module's symbol table; model declarations live in the same `data` layer.
use data.model_types.{OrderRow, InvoiceRow}

pub const ERR_NO_TENANT_COL: str = "orm_no_tenant_column"
pub const ERR_INVALID_MODEL: str = "orm_invalid_model"

const MAX_LIMIT: i64 = 200

pub struct ModelMeta {
    pub ok: bool,
    pub table: str,
    pub tenant_col: str,
    pub pk_col: str,
    pub columns: StrVec,
    pub code: str,
}

fn invalid_meta(take code: str) -> ModelMeta {
    ModelMeta {
        ok: false,
        table: "",
        tenant_col: "",
        pk_col: "",
        columns: StrVec.new(),
        code: code,
    }
}

fn contains_col(cols: StrVec, target: str) -> bool {
    var i: i64 = 0
    while i < cols.len() {
        if str.eq(cols.get(i), target) { return true }
        i += 1
    }
    false
}

fn cols_eq(a: StrVec, b: StrVec) -> bool {
    if a.len() != b.len() { return false }
    var i: i64 = 0
    while i < a.len() {
        if !str.eq(a.get(i), b.get(i)) { return false }
        i += 1
    }
    true
}

fn valid_sql(take sql: str) -> str {
    if str.len(check_sql.check_placeholder_balance(sql)) > 0 { return "" }
    sql
}

/// Unrolls the declared fields of `T` in declaration order.
/// Invalid identifiers fail closed with an empty vector.
pub fn columns_of[T](val: T) -> StrVec {
    var out = StrVec.new()
    let d = dialect.for_name(dialect.DIALECT_POSTGRES)
    var bad = false
    comptime for f in Type.fields(T) {
        comptime if f.type_name == "str" || f.type_name == "i64"
            || f.type_name == "f64" || f.type_name == "bool" {
            let _ = val.(f)
        }
        let name = comptime "${f.name}"
        if str.eq(dialect.render_ident(d, str.concat(name, "")), "") {
            bad = true
        } else {
            out.push(name)
        }
    }
    if bad { return StrVec.new() }
    out
}

/// Validates table/tenant/pk identifiers and their presence in `columns_of[T]`.
pub fn meta_for[T](val: T, take table: str, take tenant_col: str, take pk_col: str) -> ModelMeta {
    let d = dialect.for_name(dialect.DIALECT_POSTGRES)
    let table_r = dialect.render_ident(d, table)
    let tenant_r = dialect.render_ident(d, tenant_col)
    let pk_r = dialect.render_ident(d, pk_col)
    if str.eq(tenant_r, "") { return invalid_meta(ERR_NO_TENANT_COL) }
    if str.eq(table_r, "") || str.eq(pk_r, "") { return invalid_meta(ERR_INVALID_MODEL) }
    let cols = columns_of(val)
    if cols.len() <= 0 { return invalid_meta(ERR_INVALID_MODEL) }
    if !contains_col(cols, tenant_r) { return invalid_meta(ERR_NO_TENANT_COL) }
    if !contains_col(cols, pk_r) { return invalid_meta(ERR_INVALID_MODEL) }
    if str.eq(tenant_r, pk_r) { return invalid_meta(ERR_INVALID_MODEL) }
    ModelMeta {
        ok: true,
        table: table_r,
        tenant_col: tenant_r,
        pk_col: pk_r,
        columns: cols,
        code: "",
    }
}

/// Inserts every column in declaration order; bind #i corresponds to column #i.
/// The caller binds the tenant value at the tenant column's own index.
pub fn insert_sql[T](val: T, take meta: ModelMeta, dialect_name: str) -> str {
    if !meta.ok || !str.eq(meta.code, "") { return "" }
    let d = dialect.for_name(dialect_name)
    if !dialect.valid_dialect(d.name) { return "" }
    let table = dialect.render_ident(d, meta.table)
    if str.eq(table, "") { return "" }
    let n = meta.columns.len()
    if n <= 0 { return "" }

    // Compile-time field/type existence check only; never reads values into SQL.
    let declared = columns_of(val)
    if !cols_eq(declared, meta.columns) { return "" }

    var sb = StringBuilder.new()
    sb.push_str("INSERT INTO ")
    sb.push_str(table)
    sb.push_str("(")
    var i: i64 = 0
    while i < n {
        let col = dialect.render_ident(d, meta.columns.get(i))
        if str.eq(col, "") { return "" }
        if i > 0 { sb.push_str(",") }
        sb.push_str(col)
        i += 1
    }
    sb.push_str(") VALUES(")
    i = 0
    while i < n {
        if i > 0 { sb.push_str(",") }
        sb.push_str(dialect.placeholder_at(d, i + 1))
        i += 1
    }
    sb.push_str(")")
    valid_sql(sb.finish())
}

/// Tenant-scoped SELECT; tenant is always bind #1.
pub fn select_by_tenant_sql[T](take meta: ModelMeta, dialect_name: str, limit: i64) -> str {
    if !meta.ok || !str.eq(meta.code, "") { return "" }
    let d = dialect.for_name(dialect_name)
    if !dialect.valid_dialect(d.name) { return "" }
    let table = dialect.render_ident(d, meta.table)
    let tenant = dialect.render_ident(d, meta.tenant_col)
    let pk = dialect.render_ident(d, meta.pk_col)
    if str.eq(table, "") || str.eq(tenant, "") || str.eq(pk, "") || str.eq(tenant, pk) {
        return ""
    }
    let lim = dialect.quote_int(limit)
    if str.eq(lim, "") || limit < 1 || limit > MAX_LIMIT { return "" }
    let n = meta.columns.len()
    if n <= 0 { return "" }
    var declared = StrVec.new()
    comptime for f in Type.fields(T) {
        declared.push(comptime "${f.name}")
    }
    if !cols_eq(declared, meta.columns) { return "" }

    var sb = StringBuilder.new()
    sb.push_str("SELECT ")
    var i: i64 = 0
    while i < n {
        let col = dialect.render_ident(d, meta.columns.get(i))
        if str.eq(col, "") { return "" }
        if i > 0 { sb.push_str(",") }
        sb.push_str(col)
        i += 1
    }
    sb.push_str(" FROM ")
    sb.push_str(table)
    sb.push_str(" WHERE ")
    sb.push_str(tenant)
    sb.push_str(" = ")
    sb.push_str(dialect.placeholder_at(d, 1))
    sb.push_str(" LIMIT ")
    sb.push_str(lim)
    valid_sql(sb.finish())
}

/// Tenant-scoped UPDATE; tenant is always bind #1, pk is the final bind.
pub fn update_by_tenant_sql[T](val: T, take meta: ModelMeta, dialect_name: str) -> str {
    if !meta.ok || !str.eq(meta.code, "") { return "" }
    let d = dialect.for_name(dialect_name)
    if !dialect.valid_dialect(d.name) { return "" }
    let table = dialect.render_ident(d, meta.table)
    let tenant = dialect.render_ident(d, meta.tenant_col)
    let pk = dialect.render_ident(d, meta.pk_col)
    if str.eq(table, "") || str.eq(tenant, "") || str.eq(pk, "") || str.eq(tenant, pk) {
        return ""
    }
    let n = meta.columns.len()
    if n <= 0 { return "" }

    // Compile-time field/type existence check only; never reads values into SQL.
    let declared = columns_of(val)
    if !cols_eq(declared, meta.columns) { return "" }

    var sb = StringBuilder.new()
    sb.push_str("UPDATE ")
    sb.push_str(table)
    sb.push_str(" SET ")
    var bind: i64 = 2
    var set_count: i64 = 0
    var i: i64 = 0
    while i < n {
        let col = dialect.render_ident(d, meta.columns.get(i))
        if str.eq(col, "") { return "" }
        if !str.eq(col, tenant) && !str.eq(col, pk) {
            if set_count > 0 { sb.push_str(",") }
            sb.push_str(col)
            sb.push_str(" = ")
            sb.push_str(dialect.placeholder_at(d, bind))
            bind += 1
            set_count += 1
        }
        i += 1
    }
    if set_count <= 0 { return "" }
    sb.push_str(" WHERE ")
    sb.push_str(pk)
    sb.push_str(" = ")
    sb.push_str(dialect.placeholder_at(d, bind))
    sb.push_str(" AND ")
    sb.push_str(tenant)
    sb.push_str(" = ")
    sb.push_str(dialect.placeholder_at(d, 1))
    valid_sql(sb.finish())
}

/// Tenant-scoped COUNT; tenant is always bind #1.
pub fn count_by_tenant_sql(take meta: ModelMeta, dialect_name: str) -> str {
    if !meta.ok || !str.eq(meta.code, "") { return "" }
    let d = dialect.for_name(dialect_name)
    if !dialect.valid_dialect(d.name) { return "" }
    let table = dialect.render_ident(d, meta.table)
    let tenant = dialect.render_ident(d, meta.tenant_col)
    if str.eq(table, "") || str.eq(tenant, "") { return "" }
    var sb = StringBuilder.new()
    sb.push_str("SELECT count(*) FROM ")
    sb.push_str(table)
    sb.push_str(" WHERE ")
    sb.push_str(tenant)
    sb.push_str(" = ")
    sb.push_str(dialect.placeholder_at(d, 1))
    valid_sql(sb.finish())
}

/// Redacted metadata report: no field values and no SQL text.
pub fn report_json(take meta: ModelMeta) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", meta.ok)
    jb.kv_str("table", meta.table)
    jb.kv_str("tenant_col", meta.tenant_col)
    jb.kv_str("pk_col", meta.pk_col)
    jb.kv_i64("columns", meta.columns.len())
    jb.kv_str("code", meta.code)
    jb.end_obj()
    jb.finish()
}
