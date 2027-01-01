//! Minimal OpenAI-compatible LLM HTTP/SSE client with fail-closed prompt guard.
//!
//! `guard_prompt` is the admission gate: invalid model, out-of-range sampling
//! parameters, oversized/empty text, or any non-empty deny topic match causes
//! `ERR_GUARD_DENY` before any socket I/O is attempted. `send_http` reuses the
//! same validation, emits a minimal HTTP/1.1 POST with Bearer auth, decodes
//! fixed-length/chunked JSON or SSE `data:` frames, and always returns a
//! non-panicking `LlmResponse`. `report_json` emits metadata only and never
//! includes the API key, prompt, or response text.

use std.str
use std.net
use std.json.{JsonBuilder, JsonDoc}

pub const ERR_HTTP: str = "llm_http_error"
pub const ERR_GUARD_DENY: str = "llm_guard_deny"
pub const ERR_EMPTY: str = "llm_empty_response"

/// Default OpenAI-compatible endpoint used when the peer address is not usable
/// as an HTTP `Host` header.
pub const DEFAULT_HOST: str = "api.openai.com"
pub const DEFAULT_PATH: str = "/v1/chat/completions"

const MAX_MODEL_LEN: i64 = 64
const MAX_PROMPT_BYTES: i64 = 16384
const MAX_SYSTEM_BYTES: i64 = 8192
const MAX_TOKENS: i64 = 4096
const MAX_TEMP_X100: i64 = 200
const MAX_HEADER_BYTES: i64 = 512
const MAX_RESPONSE_BYTES: i64 = 1048576
const DEFAULT_TIMEOUT_MS: i64 = 15000
const READ_CHUNK: i64 = 8192
const JSON_KIND_STR: i64 = 4

pub struct LlmRequest {
    pub model: str,
    pub system: str,
    pub prompt: str,
    pub max_tokens: i64,
    pub temperature_x100: i64,
}

pub struct LlmResponse {
    pub ok: bool,
    pub text: str,
    pub code: str,
    pub status: i64,
}

fn ok_resp(take text: str, status: i64) -> LlmResponse {
    LlmResponse { ok: true, text: text, code: "", status: status }
}

fn err_resp(take code: str, status: i64) -> LlmResponse {
    LlmResponse { ok: false, text: "", code: code, status: status }
}

/// Only `[a-z0-9._:-]`, length 1..=64. Rejects whitespace, slashes, control
/// bytes and non-ASCII so a model name cannot inject HTTP headers or paths.
pub fn valid_model(model: str) -> bool {
    let n = str.len(model)
    if n < 1 || n > MAX_MODEL_LEN { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(model, i)
        if !((c >= 97 && c <= 122) || (c >= 48 && c <= 57)
            || c == 46 || c == 45 || c == 95 || c == 58) {
            return false
        }
        i += 1
    }
    true
}

/// Bounds and shape validation shared by `guard_prompt` and `send_http`.
fn valid_request(req: LlmRequest) -> bool {
    if !valid_model(req.model) { return false }
    let plen = str.len(req.prompt)
    if plen < 1 || plen > MAX_PROMPT_BYTES { return false }
    if str.len(str.trim(req.prompt)) == 0 { return false }
    if str.len(req.system) > MAX_SYSTEM_BYTES { return false }
    if req.max_tokens < 1 || req.max_tokens > MAX_TOKENS { return false }
    if req.temperature_x100 < 0 || req.temperature_x100 > MAX_TEMP_X100 { return false }
    true
}

/// Rejects CR/LF and control bytes that could inject extra HTTP headers.
fn safe_header_value(s: str) -> bool {
    let n = str.len(s)
    if n < 1 || n > MAX_HEADER_BYTES { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        if c <= 32 || c == 127 { return false }
        i += 1
    }
    true
}

/// OpenAI-compatible chat completions JSON body, with RFC 8259 escaping.
pub fn build_request_body(take req: LlmRequest) -> str {
    var jb = JsonBuilder.with_capacity(256 + str.len(req.system) + str.len(req.prompt))
    jb.begin_obj()
    jb.kv_str("model", req.model)
    jb.key("messages")
    jb.begin_arr()
    jb.begin_obj()
    jb.kv_str("role", "system")
    jb.kv_str("content", req.system)
    jb.end_obj()
    jb.begin_obj()
    jb.kv_str("role", "user")
    jb.kv_str("content", req.prompt)
    jb.end_obj()
    jb.end_arr()
    jb.kv_i64("max_tokens", req.max_tokens)
    jb.kv_f64("temperature", (req.temperature_x100 as f64) / 100.0)
    jb.end_obj()
    jb.finish()
}

/// Reads a string-typed value at `path` from a parsed JSON document.
fn json_str_at(doc: JsonDoc, path: str) -> str {
    if doc.path_kind(path) != JSON_KIND_STR { return "" }
    doc.get_path(path)
}

/// Extracts `choices[0].message.content` (chat completions) or
/// `choices[0].delta.content` (streaming SSE chunks).
fn extract_content(doc: JsonDoc) -> str {
    let msg = json_str_at(doc, "choices.0.message.content")
    if str.len(msg) > 0 { return msg }
    json_str_at(doc, "choices.0.delta.content")
}

/// True when the body consists of SSE `data:` / `event:` lines.
fn is_sse(raw: str) -> bool {
    let lines = str.lines(raw)
    var i: i64 = 0
    while i < lines.len() {
        let ln = str.trim(lines.get(i))
        if str.len(ln) > 0 {
            return str.starts_with(ln, "data:") || str.starts_with(ln, "event:")
        }
        i += 1
    }
    false
}

/// Accumulates assistant text across SSE `data:` JSON events. `[DONE]` is
/// ignored; any malformed JSON event fails closed with `ERR_HTTP`.
fn parse_sse(raw: str) -> LlmResponse {
    var sb = StringBuilder.new()
    var events: i64 = 0
    let lines = str.lines(raw)
    var i: i64 = 0
    while i < lines.len() {
        let ln = str.trim(lines.get(i))
        if str.starts_with(ln, "data:") {
            let payload = str.trim(str.slice(ln, 5, str.len(ln)))
            if str.len(payload) > 0 && !str.eq(payload, "[DONE]") {
                let doc = JsonDoc.parse(payload)
                if !doc.is_valid() { return err_resp(ERR_HTTP, 0) }
                sb.push_str(extract_content(doc))
                events += 1
            }
        }
        i += 1
    }
    if events == 0 { return err_resp(ERR_HTTP, 0) }
    let text = sb.finish()
    if str.len(text) == 0 { return err_resp(ERR_EMPTY, 0) }
    ok_resp(text, 200)
}

/// Parses an OpenAI-compatible JSON response body or a stream of SSE chunks.
/// Invalid JSON returns `ERR_HTTP`; empty/missing content returns `ERR_EMPTY`.
pub fn parse_response_body(raw: str) -> LlmResponse {
    if is_sse(raw) { return parse_sse(raw) }
    let doc = JsonDoc.parse(raw)
    if !doc.is_valid() { return err_resp(ERR_HTTP, 0) }
    let content = extract_content(doc)
    if str.len(content) == 0 { return err_resp(ERR_EMPTY, 0) }
    ok_resp(content, 200)
}

/// Fail-closed prompt admission. Any violation returns `ERR_GUARD_DENY` with
/// `ok = false`; an allowed request returns `ok = true` with empty text.
pub fn guard_prompt(take req: LlmRequest, take deny_topics: StrVec) -> LlmResponse {
    if !valid_request(req) { return err_resp(ERR_GUARD_DENY, 0) }
    let low_prompt = str.to_lower(req.prompt)
    let low_system = str.to_lower(req.system)
    var i: i64 = 0
    while i < deny_topics.len() {
        let topic = str.to_lower(str.trim(deny_topics.get(i)))
        if str.len(topic) > 0 {
            if str.contains(low_prompt, topic) || str.contains(low_system, topic) {
                return err_resp(ERR_GUARD_DENY, 0)
            }
        }
        i += 1
    }
    ok_resp("", 0)
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body; returns "" on
/// malformed framing or truncation.
fn dechunk(raw: str) -> str {
    var out = StringBuilder.new()
    var p: i64 = 0
    let n = str.len(raw)
    while p + 2 <= n {
        let nl = str.find_from(raw, "\r\n", p)
        if nl < 0 { break }
        let size_line = str.trim(str.slice(raw, p, nl))
        let semi = str.find(size_line, ";")
        let size_str = if semi >= 0 { str.slice(size_line, 0, semi) } else { size_line }
        var csz: i64 = 0
        var i: i64 = 0
        while i < str.len(size_str) {
            let c = str.byte_at(size_str, i)
            var d: i64 = -1
            if c >= 48 && c <= 57 { d = c - 48 }
            else if c >= 65 && c <= 70 { d = c - 55 }
            else if c >= 97 && c <= 102 { d = c - 87 }
            else { return "" }
            csz = csz * 16 + d
            if csz > MAX_RESPONSE_BYTES { return "" }
            i += 1
        }
        p = nl + 2
        if csz == 0 { break }
        if p + csz > n { break }
        out.push_slice(raw, p, p + csz)
        p += csz
        if p + 2 <= n && str.byte_at(raw, p) == 13 && str.byte_at(raw, p + 1) == 10 {
            p += 2
        }
    }
    out.finish()
}

fn header_value(head: str, name_lower: str) -> str {
    let lines = str.split(head, "\n")
    var i: i64 = 0
    while i < lines.len() {
        let ln = str.trim(lines.get(i))
        let col = str.find(ln, ":")
        if col > 0 {
            let k = str.to_lower(str.trim(str.slice(ln, 0, col)))
            if str.eq(k, name_lower) {
                return str.trim(str.slice(ln, col + 1, str.len(ln)))
            }
        }
        i += 1
    }
    ""
}

/// Sends one HTTP/1.1 POST over `conn` and parses the response. `conn` is
/// borrowed (`mut`), so the caller retains ownership of the socket. Every
/// validation, write, read, status or JSON failure yields `ERR_HTTP` (or
/// `ERR_GUARD_DENY` for request admission) without panicking.
pub fn send_http(mut conn: net.TcpStream, take req: LlmRequest, take api_key: str) -> LlmResponse with net.Tcp {
    if !valid_request(req) { return err_resp(ERR_GUARD_DENY, 0) }
    if !safe_header_value(api_key) { return err_resp(ERR_HTTP, 0) }
    if !conn.is_valid() { return err_resp(ERR_HTTP, 0) }
    conn.set_timeout_ms(DEFAULT_TIMEOUT_MS)

    let peer = conn.peer_addr()
    let host = if safe_header_value(peer) { peer } else { DEFAULT_HOST }
    let body = build_request_body(take req)

    var wire = StringBuilder.with_capacity(512 + str.len(body))
    wire.push_str("POST ")
    wire.push_str(DEFAULT_PATH)
    wire.push_str(" HTTP/1.1\r\n")
    wire.push_str("Host: ")
    wire.push_str(host)
    wire.push_str("\r\n")
    wire.push_str("Authorization: Bearer ")
    wire.push_str(api_key)
    wire.push_str("\r\n")
    wire.push_str("Content-Type: application/json\r\n")
    wire.push_str("Content-Length: ")
    wire.push_i64(str.len(body))
    wire.push_str("\r\n")
    wire.push_str("Accept: application/json, text/event-stream\r\n")
    wire.push_str("Connection: close\r\n\r\n")
    wire.push_str(body)
    if !conn.write_all(Bytes.from_str(wire.finish())) {
        return err_resp(ERR_HTTP, 0)
    }

    // Stop as soon as a Content-Length or chunked terminator is complete;
    // otherwise read until EOF (Connection: close).
    var buf = Bytes.new()
    while true {
        if buf.len() > MAX_RESPONSE_BYTES { return err_resp(ERR_HTTP, 0) }
        let so_far = buf.to_str()
        let sep = str.find(so_far, "\r\n\r\n")
        if sep >= 0 {
            let head = str.slice(so_far, 0, sep)
            let bdy = str.slice(so_far, sep + 4, str.len(so_far))
            let cl = header_value(head, "content-length")
            let te = str.to_lower(header_value(head, "transfer-encoding"))
            if str.len(cl) > 0 {
                let need = str.parse_i64_or(cl, -1)
                if need < 0 || need > MAX_RESPONSE_BYTES { return err_resp(ERR_HTTP, 0) }
                if str.len(bdy) >= need { break }
            } else if str.contains(te, "chunked") {
                if str.contains(bdy, "0\r\n\r\n") { break }
            }
        }
        let n = conn.read_into(mut buf, READ_CHUNK)
        if n < 0 { return err_resp(ERR_HTTP, 0) }
        if n == 0 { break }
    }

    let raw = buf.to_str()
    var sep = str.find(raw, "\r\n\r\n")
    var head_len = sep
    var body_off = sep + 4
    if sep < 0 {
        sep = str.find(raw, "\n\n")
        if sep < 0 { return err_resp(ERR_HTTP, 0) }
        head_len = sep
        body_off = sep + 2
    }
    let head = str.slice(raw, 0, head_len)
    let nl = str.find(head, "\n")
    let status_line = str.trim(if nl > 0 { str.slice(head, 0, nl) } else { head })
    if !str.starts_with(status_line, "HTTP/1.") { return err_resp(ERR_HTTP, 0) }
    let sp1 = str.find(status_line, " ")
    if sp1 <= 0 || sp1 + 4 > str.len(status_line) { return err_resp(ERR_HTTP, 0) }
    let status = str.parse_i64_or(str.slice(status_line, sp1 + 1, sp1 + 4), 0)
    if status < 100 || status > 599 { return err_resp(ERR_HTTP, 0) }
    if status < 200 || status >= 300 { return err_resp(ERR_HTTP, status) }

    var body_raw = str.slice(raw, body_off, str.len(raw))
    let te = str.to_lower(header_value(head, "transfer-encoding"))
    if str.contains(te, "chunked") {
        body_raw = dechunk(body_raw)
        if str.len(body_raw) == 0 { return err_resp(ERR_HTTP, status) }
    }

    var result = parse_response_body(body_raw)
    result.status = status
    result
}

/// Redacted JSON report: status and error metadata only. Never emits the
/// API key, prompt, system message, or response text.
pub fn report_json(take res: LlmResponse) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", res.ok)
    jb.kv_str("code", res.code)
    jb.kv_i64("status", res.status)
    jb.kv_i64("text_bytes", str.len(res.text))
    jb.end_obj()
    jb.finish()
}
