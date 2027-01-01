//! Declarative request/DTO extraction with a single fail-closed error code.
//!
//! Ports zmodu's `Extract` helpers to Grace v0.5.3. All extraction failures
//! uniformly report `invalid_parameter` (`ERR_INVALID`), matching zmodu's
//! Extract contract; unlike `core.problem.ERR_ROUTE_INVALID`, which describes
//! invalid route-table definitions, this code describes client input defects.
//! `ExtractResult.value` is always `""` on failure so callers cannot forget to
//! check `ok` and accidentally consume a partial value.

use std.str
use std.http.{Request}
use std.json.{JsonDoc}

/// Uniform error code for every missing, malformed or out-of-range field.
pub const ERR_INVALID: str = "invalid_parameter"

pub struct ExtractResult {
    pub ok: bool,
    pub value: str,
    pub code: str,
}

fn ok_result(take v: str) -> ExtractResult {
    ExtractResult { ok: true, value: v, code: "" }
}

fn err_result() -> ExtractResult {
    ExtractResult { ok: false, value: "", code: ERR_INVALID }
}

/// Strict base-10 i64 check: rejects empty strings, non-digits, leading `+`,
/// leading zeros and overflow (by round-tripping through `str.from_i64`).
fn is_canonical_i64(s: str) -> bool {
    if str.len(s) == 0 { return false }
    str.eq(str.from_i64(str.parse_i64_or(s, 0)), s)
}

/// Extracts a named route parameter (`:name` or `*name`).
pub fn param_str(req: Request, name: str) -> ExtractResult {
    let v = req.param(name)
    if str.len(v) == 0 { return err_result() }
    ok_result(v)
}

/// Extracts a named route parameter as an inclusive `[min_v, max_v]` integer.
pub fn param_i64(req: Request, name: str, min_v: i64, max_v: i64) -> ExtractResult {
    let raw = req.param(name)
    if !is_canonical_i64(raw) { return err_result() }
    let v = str.parse_i64_or(raw, 0)
    if v < min_v || v > max_v { return err_result() }
    ok_result(str.from_i64(v))
}

/// Extracts an optional integer query parameter, applying `default_v` when the
/// key is absent; an explicit empty value or a value outside range fails.
pub fn query_i64(req: Request, name: str, default_v: i64, min_v: i64, max_v: i64) -> ExtractResult {
    let raw = req.query(name)
    if str.len(raw) == 0 {
        if default_v < min_v || default_v > max_v { return err_result() }
        return ok_result(str.from_i64(default_v))
    }
    if !is_canonical_i64(raw) { return err_result() }
    let v = str.parse_i64_or(raw, 0)
    if v < min_v || v > max_v { return err_result() }
    ok_result(str.from_i64(v))
}

/// Extracts a query parameter; `required = false` yields `""` when absent.
pub fn query_str(req: Request, name: str, required: bool) -> ExtractResult {
    let v = req.query(name)
    if str.len(v) == 0 && required { return err_result() }
    ok_result(v)
}

/// Extracts a case-insensitive request header; `required = false` yields `""` when absent.
pub fn header_str(req: Request, name: str, required: bool) -> ExtractResult {
    let v = req.header(name)
    if str.len(v) == 0 && required { return err_result() }
    ok_result(v)
}

/// Extracts a top-level string field from a parsed JSON object. Presence and
/// JSON string kind (`4`) are checked; empty strings are treated as present.
pub fn json_str(doc: JsonDoc, key: str, required: bool) -> ExtractResult {
    if !doc.is_valid() || doc.root_kind() != 6 { return err_result() }
    let idx = doc.obj_find(0, key)
    if idx < 0 {
        if required { return err_result() }
        return ok_result("")
    }
    if doc.node_kind(idx) != 4 { return err_result() }
    ok_result(doc.get_str(key))
}

/// Extracts a top-level integer field in `[min_v, max_v]` from a JSON object.
/// JSON floats (kind `3`) are rejected because they are not exact integers.
pub fn json_i64(doc: JsonDoc, key: str, min_v: i64, max_v: i64) -> ExtractResult {
    if !doc.is_valid() || doc.root_kind() != 6 { return err_result() }
    let idx = doc.obj_find(0, key)
    if idx < 0 { return err_result() }
    if doc.node_kind(idx) != 2 { return err_result() }
    let v = doc.node_i64(idx)
    if v < min_v || v > max_v { return err_result() }
    ok_result(str.from_i64(v))
}
