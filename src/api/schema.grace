//! Bounded OpenAPI JSON Schema builder for `RouteMeta.with_request_body`.
//!
//! Grace v0.5.3 has post-monomorphization `comptime for Type.fields(T)` but
//! no runtime schema reflection; `SchemaBuilder` produces stable, escaped
//! JSON Schema objects declaratively with an explicit field budget so route
//! catalogs stay bounded and fail-closed.

use std.str
use std.json.{JsonBuilder}

fn json_escape(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s) + 2)
    let hex = "0123456789abcdef"
    var i: i64 = 0
    while i < str.len(s) {
        let c = str.byte_at(s, i)
        if c == 34 {
            sb.push_str("\\\"")
        } else if c == 92 {
            sb.push_str("\\\\")
        } else if c == 10 {
            sb.push_str("\\n")
        } else if c == 13 {
            sb.push_str("\\r")
        } else if c == 9 {
            sb.push_str("\\t")
        } else if c < 32 {
            sb.push_str("\\u00")
            let hi = (c >> 4) & 15
            let lo = c & 15
            sb.push_slice(hex, hi, hi + 1)
            sb.push_slice(hex, lo, lo + 1)
        } else {
            sb.push_slice(s, i, i + 1)
        }
        i += 1
    }
    sb.finish()
}

pub struct SchemaBuilder {
    pub fields: StrVec,
    pub required: StrVec,
    pub capacity: i64,
    pub rejected: i64,
}

impl SchemaBuilder {
    pub fn new(capacity: i64) -> SchemaBuilder {
        SchemaBuilder {
            fields: StrVec.new(),
            required: StrVec.new(),
            capacity: capacity,
            rejected: 0,
        }
    }

    fn add_field(mut self, take name: str, take typ: str, desc: str, is_required: bool) -> bool {
        if self.capacity >= 0 && self.fields.len() >= self.capacity {
            self.rejected += 1
            return false
        }
        var nb = StringBuilder.with_capacity(str.len(name))
        nb.push_str(name)
        let name_copy = nb.finish()

        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_str("type", typ)
        if str.len(desc) > 0 { jb.kv_str("description", desc) }
        jb.end_obj()

        self.fields.push("\"" + json_escape(name) + "\":" + jb.finish())
        if is_required { self.required.push(name_copy) }
        true
    }

    pub fn string(mut self, take name: str, desc: str, is_required: bool) -> bool {
        self.add_field(name, "string", desc, is_required)
    }

    pub fn integer(mut self, take name: str, desc: str, is_required: bool) -> bool {
        self.add_field(name, "integer", desc, is_required)
    }

    pub fn boolean(mut self, take name: str, desc: str, is_required: bool) -> bool {
        self.add_field(name, "boolean", desc, is_required)
    }

    /// Renders a deterministic `{"type":"object","properties":{...},"required":[...]}`.
    pub fn finish(self) -> str {
        var sb = StringBuilder.new()
        sb.push_str("{\"type\":\"object\",\"properties\":{")
        sb.push_str(self.fields.join(","))
        sb.push_str("},\"required\":[")
        var quoted = StrVec.new()
        var i: i64 = 0
        while i < self.required.len() {
            quoted.push("\"" + json_escape(self.required.get(i)) + "\"")
            i += 1
        }
        sb.push_str(quoted.join(","))
        sb.push_str("]}")
        sb.finish()
    }

    pub fn stats_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_i64("fields", self.fields.len())
        jb.kv_i64("required", self.required.len())
        jb.kv_i64("capacity", self.capacity)
        jb.kv_i64("rejected", self.rejected)
        jb.end_obj()
        jb.finish()
    }
}
