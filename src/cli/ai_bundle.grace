//! Complete AI-facing public contract bundle (P0-1).
//!
//! `scan_all(root)` walks the six architecture layers, reuses `cli.context` for
//! public function signatures and module contracts, collects declared `pub struct`
//! fields, deduplicates application routes (`RouteSpec` + scope `add(...)`), and
//! computes a deterministic content digest. `context_md` renders a self-contained
//! system context with no function bodies or private implementation details.
//! All reports are pure values, bounded loops and desensitized.

use std.fs
use std.json
use std.json.{JsonBuilder, JsonDoc}
use std.str
use cli.context

const KIND_STR: i64 = 4
const KIND_ARR: i64 = 5
const MAX_FIELD_LINES: i64 = 200

/// Declared field of a public struct.
pub struct FieldDoc {
    pub name: str,
    pub typ: str,
    pub public: bool,
}

/// Public struct definition and its field contract.
pub struct TypeDoc {
    pub file: str,
    pub name: str,
    pub fields: Vec[FieldDoc],
}

/// Deterministic, desensitized public contract bundle for AI consumption.
pub struct ContractBundle {
    pub modules: StrVec,
    pub contracts: StrVec,
    pub types: Vec[TypeDoc],
    pub app_routes: StrVec,
    pub layer_matrix: StrVec,
    pub forbidden: StrVec,
    pub digest: str,
}

fn is_comment(line: str) -> bool {
    let t = str.trim(line)
    str.starts_with(t, "//") || str.starts_with(t, "/*") || str.starts_with(t, "*")
}

fn is_ident_start(c: i64) -> bool {
    (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 95
}

fn is_ident_byte(c: i64) -> bool {
    is_ident_start(c) || (c >= 48 && c <= 57)
}

fn valid_ident(s: str) -> bool {
    if str.len(s) == 0 || !is_ident_start(str.byte_at(s, 0)) { return false }
    var i = 1
    while i < str.len(s) {
        if !is_ident_byte(str.byte_at(s, i)) { return false }
        i += 1
    }
    true
}

fn struct_name(line: str) -> str {
    let t = str.trim(line)
    if !str.starts_with(t, "pub struct ") { return "" }
    let rest = str.trim(str.slice(t, 11, str.len(t)))
    var end = 0
    while end < str.len(rest) && is_ident_byte(str.byte_at(rest, end)) {
        end += 1
    }
    str.slice(rest, 0, end)
}

fn parse_field(line: str) -> FieldDoc {
    let t = str.trim(line)
    var body = t
    var public = false
    if str.starts_with(t, "pub ") {
        public = true
        body = str.trim(str.slice(t, 4, str.len(t)))
    }
    if str.ends_with(body, ",") {
        body = str.trim(str.slice(body, 0, str.len(body) - 1))
    }
    if str.contains(body, "(") || str.contains(body, "{") || str.starts_with(body, "fn ") {
        return FieldDoc { name: "", typ: "", public: false }
    }
    let colon = str.find(body, ":")
    if colon <= 0 {
        return FieldDoc { name: "", typ: "", public: false }
    }
    let name = str.trim(str.slice(body, 0, colon))
    let typ = str.trim(str.slice(body, colon + 1, str.len(body)))
    if !valid_ident(name) || str.len(typ) == 0 {
        return FieldDoc { name: "", typ: "", public: false }
    }
    FieldDoc { name: name, typ: typ, public: public }
}

fn has_type(types: Vec[TypeDoc], file: str, name: str) -> bool {
    var i = 0
    while i < types.len() {
        if str.eq(types[i].file, file) && str.eq(types[i].name, name) { return true }
        i += 1
    }
    false
}

fn push_unique(mut vec: StrVec, value: str) {
    if str.len(value) == 0 { return }
    var i = 0
    while i < vec.len() {
        if str.eq(vec.get(i), value) { return }
        i += 1
    }
    vec.push(value)
}

fn scan_module_types(root: str, module: str, mut out: Vec[TypeDoc]) with fs.Read {
    let dir = fs.path_join(fs.path_join(root, "src"), module)
    let entries = fs.list_dir(dir)
    var ei = 0
    while ei < entries.len() {
        let fname = entries.get(ei)
        if str.ends_with(fname, ".grace") {
            let lines = fs.read_lines(fs.path_join(dir, fname))
            var li = 0
            while li < lines.len() {
                let sname = struct_name(lines.get(li))
                if str.len(sname) > 0 {
                    var fields = Vec[FieldDoc].new()
                    var count = 0
                    var closed = false
                    var j = li + 1
                    while j < lines.len() && count < MAX_FIELD_LINES {
                        let ft = str.trim(lines.get(j))
                        if str.starts_with(ft, "}") { closed = true; break }
                        if !is_comment(ft) {
                            let fd = parse_field(ft)
                            if str.len(fd.name) > 0 { fields.push(fd) }
                        }
                        count += 1
                        j += 1
                    }
                    if !has_type(out, fname, sname) {
                        out.push(TypeDoc { file: fname, name: sname, fields: fields })
                    }
                    if closed { li = j }
                }
                li += 1
            }
        }
        ei += 1
    }
}

fn allowed_edges() -> StrVec {
    var edges = StrVec.new()
    edges.push("core <- std")
    edges.push("api <- core,std")
    edges.push("data <- core,std")
    edges.push("runtime <- core,std")
    edges.push("ai <- core,api,data,runtime,std")
    edges.push("cli <- core,api,data,runtime,ai,std")
    edges.push("core <- {api,data,runtime} <- ai <- cli")
    edges
}

fn forbidden_rules() -> StrVec {
    var rules = StrVec.new()
    rules.push("禁止新增 static mut（全局可变状态）")
    rules.push("禁止 take 回调绑定 fn(T)（所有权语义）")
    rules.push("禁止动态 SQL 拼接（必须参数化）")
    rules.push("禁止默认租户回退（必须显式 tenant）")
    rules.push("禁止硬编码密钥（必须走 KMS/配置注入）")
    rules.push("禁止无界缓存/超时（必须设置容量上限与超时）")
    rules
}

fn concat_content(b: ContractBundle) -> str {
    var sb = StringBuilder.new()
    var i = 0
    while i < b.modules.len() {
        sb.push_str(b.modules.get(i))
        i += 1
    }
    i = 0
    while i < b.contracts.len() {
        sb.push_str(b.contracts.get(i))
        i += 1
    }
    i = 0
    while i < b.types.len() {
        let td = b.types[i]
        sb.push_str(td.file)
        sb.push_str(td.name)
        var j = 0
        while j < td.fields.len() {
            let fd = td.fields[j]
            sb.push_str(fd.name)
            sb.push_str(fd.typ)
            if fd.public { sb.push_str("1") } else { sb.push_str("0") }
            j += 1
        }
        i += 1
    }
    i = 0
    while i < b.app_routes.len() {
        sb.push_str(b.app_routes.get(i))
        i += 1
    }
    i = 0
    while i < b.layer_matrix.len() {
        sb.push_str(b.layer_matrix.get(i))
        i += 1
    }
    i = 0
    while i < b.forbidden.len() {
        sb.push_str(b.forbidden.get(i))
        i += 1
    }
    sb.finish()
}

/// Deterministic digest derived only from content counts and a bounded byte fold.
fn compute_digest(b: ContractBundle) -> str {
    let content = concat_content(b)
    var acc: i64 = 2166136261
    var i = 0
    while i < str.len(content) {
        acc = (acc + str.byte_at(content, i)) * 31
        acc = acc % 1000000007
        i += 1
    }
    var fields: i64 = 0
    i = 0
    while i < b.types.len() {
        fields += b.types[i].fields.len()
        i += 1
    }
    var ds = StringBuilder.new()
    ds.push_str("v1:")
    ds.push_i64(b.modules.len())
    ds.push_str(":")
    ds.push_i64(b.contracts.len())
    ds.push_str(":")
    ds.push_i64(b.types.len())
    ds.push_str(":")
    ds.push_i64(fields)
    ds.push_str(":")
    ds.push_i64(b.app_routes.len())
    ds.push_str(":")
    ds.push_i64(str.len(content))
    ds.push_str(":")
    ds.push_i64(acc)
    ds.finish()
}

/// Scans the six layers and builds the complete public contract bundle.
pub fn scan_all(root: str) -> ContractBundle with fs.Read {
    var modules = StrVec.new()
    modules.push("core")
    modules.push("api")
    modules.push("data")
    modules.push("runtime")
    modules.push("ai")
    modules.push("cli")

    var contracts = StrVec.new()
    var app_routes = StrVec.new()
    var types = Vec[TypeDoc].new()
    var mi = 0
    while mi < modules.len() {
        let c = context.scan_module(root, modules.get(mi))
        contracts.push(context.contract_json(c))
        var ri = 0
        while ri < c.app_routes.len() {
            push_unique(app_routes, c.app_routes.get(ri))
            ri += 1
        }
        scan_module_types(root, modules.get(mi), types)
        mi += 1
    }

    var bundle = ContractBundle {
        modules: modules,
        contracts: contracts,
        types: types,
        app_routes: app_routes,
        layer_matrix: allowed_edges(),
        forbidden: forbidden_rules(),
        digest: "",
    }
    bundle.digest = compute_digest(bundle)
    bundle
}

fn push_str_arr(mut jb: JsonBuilder, key: str, items: StrVec) {
    jb.key(key)
    jb.begin_arr()
    var i = 0
    while i < items.len() {
        jb.push_str(items.get(i))
        i += 1
    }
    jb.end_arr()
}

fn append_types_json(mut jb: JsonBuilder, types: Vec[TypeDoc]) {
    jb.begin_arr()
    var i = 0
    while i < types.len() {
        let td = types[i]
        jb.begin_obj()
        jb.kv_str("file", td.file)
        jb.kv_str("name", td.name)
        jb.key("fields")
        jb.begin_arr()
        var j = 0
        while j < td.fields.len() {
            let fd = td.fields[j]
            jb.begin_obj()
            jb.kv_str("name", fd.name)
            jb.kv_str("typ", fd.typ)
            jb.kv_bool("public", fd.public)
            jb.end_obj()
            j += 1
        }
        jb.end_arr()
        jb.end_obj()
        i += 1
    }
    jb.end_arr()
}

/// Renders the full bundle as stable machine-readable JSON (contracts are raw JSON objects).
pub fn contracts_json(b: ContractBundle) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    push_str_arr(jb, "modules", b.modules)
    jb.key("contracts")
    jb.begin_arr()
    var i = 0
    while i < b.contracts.len() {
        let c = b.contracts.get(i)
        if json.validate(c) { jb.push_raw(c) } else { jb.push_str(c) }
        i += 1
    }
    jb.end_arr()
    jb.key("types")
    append_types_json(jb, b.types)
    push_str_arr(jb, "app_routes", b.app_routes)
    push_str_arr(jb, "layer_matrix", b.layer_matrix)
    push_str_arr(jb, "forbidden", b.forbidden)
    jb.kv_str("digest", b.digest)
    jb.end_obj()
    jb.finish()
}

fn doc_str_arr(doc: JsonDoc, path: str) -> StrVec {
    var out = StrVec.new()
    if doc.path_kind(path) != KIND_ARR { return out }
    let n = doc.path_len(path)
    var i = 0
    while i < n {
        let p = path + "." + str.from_i64(i)
        if doc.path_kind(p) == KIND_STR { out.push(doc.get_path(p)) }
        i += 1
    }
    out
}

fn append_module_md(mut sb: StringBuilder, raw: str) {
    let doc = json.parse(raw)
    sb.push_str("### module: " + doc.get_path("module") + "\n")
    sb.push_str("files: " + doc_str_arr(doc, "public_files").join(", ") + "\n")
    sb.push_str("public_functions:\n")
    let fns = doc_str_arr(doc, "public_functions")
    var i = 0
    while i < fns.len() {
        sb.push_str("- " + fns.get(i) + "\n")
        i += 1
    }
    sb.push_str("public_types:\n")
    let types = doc_str_arr(doc, "public_types")
    i = 0
    while i < types.len() {
        sb.push_str("- " + types.get(i) + "\n")
        i += 1
    }
    sb.push_str("routes:\n")
    let routes = doc_str_arr(doc, "routes")
    i = 0
    while i < routes.len() {
        sb.push_str("- " + routes.get(i) + "\n")
        i += 1
    }
    sb.push_str("\n")
}

fn append_lines_md(mut sb: StringBuilder, heading: str, items: StrVec) {
    sb.push_str("## " + heading + "\n")
    var i = 0
    while i < items.len() {
        sb.push_str("- " + items.get(i) + "\n")
        i += 1
    }
    sb.push_str("\n")
}

/// Self-contained AI system context: layers, forbidden rules, routes and public API only.
pub fn context_md(b: ContractBundle) -> str {
    var sb = StringBuilder.new()
    sb.push_str("# AI Contract Context\n\n")
    sb.push_str("digest: " + b.digest + "\n\n")
    append_lines_md(sb, "Layer Matrix", b.layer_matrix)
    append_lines_md(sb, "Forbidden", b.forbidden)
    append_lines_md(sb, "Application Routes", b.app_routes)
    sb.push_str("## Public Struct Fields\n")
    var i = 0
    while i < b.types.len() {
        let td = b.types[i]
        sb.push_str("### " + td.file + ":" + td.name + "\n")
        var j = 0
        while j < td.fields.len() {
            let fd = td.fields[j]
            if fd.public {
                sb.push_str("- pub " + fd.name + ": " + fd.typ + "\n")
            } else {
                sb.push_str("- " + fd.name + ": " + fd.typ + "\n")
            }
            j += 1
        }
        i += 1
    }
    sb.push_str("\n## Module Public Contracts\n")
    i = 0
    while i < b.contracts.len() {
        if json.validate(b.contracts.get(i)) {
            append_module_md(sb, b.contracts.get(i))
        }
        i += 1
    }
    sb.finish()
}

/// Stable desensitized JSON report: counts, digest and policy lists only.
pub fn report_json(b: ContractBundle) -> str {
    var fields: i64 = 0
    var i = 0
    while i < b.types.len() {
        fields += b.types[i].fields.len()
        i += 1
    }
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("digest", b.digest)
    jb.kv_i64("modules", b.modules.len())
    jb.kv_i64("contracts", b.contracts.len())
    jb.kv_i64("types", b.types.len())
    jb.kv_i64("fields", fields)
    jb.kv_i64("app_routes", b.app_routes.len())
    jb.kv_bool("redacted", true)
    jb.kv_str("status", "ok")
    push_str_arr(jb, "layer_matrix", b.layer_matrix)
    push_str_arr(jb, "forbidden", b.forbidden)
    push_str_arr(jb, "routes", b.app_routes)
    jb.end_obj()
    jb.finish()
}
