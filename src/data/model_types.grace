//! Compile-time reflection-visible model declarations.
//!
//! Grace currently resolves `Type.fields(T)` inside the **defining module** of
//! a generic function (`compiler/derive.grace:cf_resolve_type_expr`). Therefore
//! a struct passed to `data.model.columns_of[T]` / `meta_for[T]` must be
//! declared in a module visible to `data.model`. Production models that need
//! ORM column unrolling are declared here (same `data` layer, no reverse
//! dependency on `tests/`), while the caller supplies all values as bound
//! parameters. Once Grace resolves post-monomorphization reflection from the
//! instantiation module, models may live in their owning domain modules.

use std.str

/// Reference model: tenant column `tenant_id`, primary key `id`.
/// Used both as the declaration template and as the reflection fixture.
pub struct OrderRow {
    pub tenant_id: str,
    pub id: i64,
    pub status: str,
}

/// Reference model with a non-default tenant column `org_id` and pk `invoice_id`.
pub struct InvoiceRow {
    pub org_id: str,
    pub invoice_id: i64,
    pub amount: i64,
    pub memo: str,
}
