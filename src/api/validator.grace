//! Declarative DTO field rules and structured validation reports.
//!
//! Mirrors zmodu's schema-driven DTO validation. Rules are applied to the
//! top-level object of a `std.json.JsonDoc` flat tape; kind tags are
//! `1=boolean`, `2=integer`, `3=float`, `4=string` (see `JsonDoc.node_kind`).
//! Type-checking boundary: only top-level object fields are inspected (no
//! nested paths, array element schemas, or object sub-schemas); `integer`
//! rejects floats, `boolean` requires a JSON boolean, and `string` requires a
//! JSON string, so a field with the wrong JSON kind can never masquerade as a
//! default value. `min_len`/`max_len` and `min_val`/`max_val` are inclusive;
//! `max_len < 0` disables the upper length bound.

use std.str
use std.json.{JsonDoc, JsonBuilder}

pub const KIND_STRING: str = "string"
pub const KIND_INTEGER: str = "integer"
pub const KIND_BOOLEAN: str = "boolean"

const JSON_NULL: i64 = 0
const JSON_BOOL: i64 = 1
const JSON_INT: i64 = 2
const JSON_STRING: i64 = 4
const JSON_OBJECT: i64 = 6

pub struct FieldRule {
    pub name: str,
    pub kind: str,
    pub required: bool,
    pub min_len: i64,
    pub max_len: i64,
    pub min_val: i64,
    pub max_val: i64,
}

pub struct ValidationReport {
    pub ok: bool,
    pub errors: StrVec,
}

pub fn rule_string(take name: str, required: bool, min_len: i64, max_len: i64) -> FieldRule {
    FieldRule {
        name: name,
        kind: KIND_STRING,
        required: required,
        min_len: min_len,
        max_len: max_len,
        min_val: 0,
        max_val: 0,
    }
}

pub fn rule_integer(take name: str, required: bool, min_val: i64, max_val: i64) -> FieldRule {
    FieldRule {
        name: name,
        kind: KIND_INTEGER,
        required: required,
        min_len: 0,
        max_len: 0,
        min_val: min_val,
        max_val: max_val,
    }
}

pub fn rule_boolean(take name: str, required: bool) -> FieldRule {
    FieldRule {
        name: name,
        kind: KIND_BOOLEAN,
        required: required,
        min_len: 0,
        max_len: 0,
        min_val: 0,
        max_val: 0,
    }
}

fn append_error(mut errors: StrVec, take field: str, take reason: str) {
    errors.push(field + ":" + reason)
}

/// Validates `doc` against `rules`, producing `"<field>:<reason>"` entries in
/// rule order. Invalid or non-object JSON yields `"$:invalid_json_object"`.
pub fn validate(doc: JsonDoc, rules: Vec[FieldRule]) -> ValidationReport {
    var errors = StrVec.new()
    if !doc.is_valid() || doc.root_kind() != JSON_OBJECT {
        append_error(errors, "$", "invalid_json_object")
        return ValidationReport { ok: false, errors: errors }
    }
    var i: i64 = 0
    while i < rules.len() {
        let r = rules[i]
        let idx = doc.obj_find(0, r.name)
        if idx < 0 {
            if r.required { append_error(errors, r.name, "required") }
        } else {
            let kind = doc.node_kind(idx)
            if str.eq(r.kind, KIND_STRING) {
                if kind != JSON_STRING {
                    append_error(errors, r.name, "expected_string")
                } else {
                    let n = doc.node_str_len(idx)
                    if n < r.min_len || (r.max_len >= 0 && n > r.max_len) {
                        append_error(errors, r.name, "length_out_of_range")
                    }
                }
            } else if str.eq(r.kind, KIND_INTEGER) {
                if kind != JSON_INT {
                    append_error(errors, r.name, "expected_integer")
                } else {
                    let v = doc.node_i64(idx)
                    if v < r.min_val || v > r.max_val {
                        append_error(errors, r.name, "out_of_range")
                    }
                }
            } else if str.eq(r.kind, KIND_BOOLEAN) {
                if kind != JSON_BOOL { append_error(errors, r.name, "expected_boolean") }
            } else {
                append_error(errors, r.name, "unknown_rule_kind")
            }
        }
        i += 1
    }
    ValidationReport { ok: errors.len() == 0, errors: errors }
}

/// Serializes the report as `{"ok":...,"errors":[...]}`.
pub fn report_json(take report: ValidationReport) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", report.ok)
    jb.key("errors")
    jb.begin_arr()
    var i: i64 = 0
    while i < report.errors.len() {
        jb.push_str(report.errors.get(i))
        i += 1
    }
    jb.end_arr()
    jb.end_obj()
    jb.finish()
}
