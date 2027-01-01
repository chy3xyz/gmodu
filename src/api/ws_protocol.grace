//! WebSocket line-protocol envelope and cross-replica fanout codec.
//!
//! Defines the canonical JSON envelope exchanged on `/app-api/ws/im` and a
//! compact payload suitable for `data.pg_events.publish` LISTEN/NOTIFY fanout.
//! This module is a pure value codec: it never opens sockets and never imports
//! `data.pg_events`; the caller wires the transport layer explicitly. All
//! decoding is fail-closed and returns `v=""` with `seq=-1` on any violation.

use std.str
use std.json.{JsonDoc, JsonBuilder, minify as json_minify}

pub const FRAME_JSON: str = "json"
pub const FRAME_BINARY: str = "binary"
pub const FRAME_PING: str = "ping"
pub const FRAME_PONG: str = "pong"
pub const MAX_ENVELOPE: i64 = 8192

const PROTOCOL_V: str = "1"
const SCOPE_ADMIN_API: str = "admin-api"
const SCOPE_APP_API: str = "app-api"
const SCOPE_CLUSTER: str = "cluster"

const MAX_ROOM: i64 = 64
const MAX_TENANT: i64 = 128

const JSON_INT: i64 = 2
const JSON_STRING: i64 = 4
const JSON_OBJECT: i64 = 6

pub struct WsEnvelope {
    pub v: str,
    pub tenant: str,
    pub kind: str,
    pub scope: str,
    pub room: str,
    pub payload: str,
    pub seq: i64,
}

fn fail_envelope() -> WsEnvelope {
    WsEnvelope {
        v: "",
        tenant: "",
        kind: "",
        scope: "",
        room: "",
        payload: "",
        seq: -1,
    }
}

/// Detects ASCII C0 controls, DEL and UTF-8 encoded C1 controls (U+0080..U+009F).
fn has_control(s: str) -> bool {
    let n = str.len(s)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        if c < 32 || c == 127 { return true }
        if c == 0xC2 && i + 1 < n {
            let next = str.byte_at(s, i + 1)
            if next >= 0x80 && next <= 0x9F { return true }
        }
        i += 1
    }
    false
}

fn valid_kind(kind: str) -> bool {
    str.eq(kind, FRAME_JSON) || str.eq(kind, FRAME_BINARY) ||
    str.eq(kind, FRAME_PING) || str.eq(kind, FRAME_PONG)
}

fn valid_scope(scope: str) -> bool {
    str.eq(scope, SCOPE_ADMIN_API) || str.eq(scope, SCOPE_APP_API) ||
    str.eq(scope, SCOPE_CLUSTER)
}

fn valid_tenant(tenant: str) -> bool {
    let n = str.len(tenant)
    if n <= 0 || n > MAX_TENANT { return false }
    !has_control(tenant)
}

fn valid_envelope(env: WsEnvelope) -> bool {
    if !str.eq(env.v, PROTOCOL_V) { return false }
    if !valid_tenant(env.tenant) || !valid_kind(env.kind) || !valid_scope(env.scope) { return false }
    if !valid_room(env.room) || env.seq < 0 { return false }
    if str.len(env.payload) > MAX_ENVELOPE || has_control(env.payload) { return false }
    true
}

/// Room identifier: 1..=64 bytes from `[a-z0-9_-:]`, no whitespace, controls or slashes.
pub fn valid_room(room: str) -> bool {
    let n = str.len(room)
    if n <= 0 || n > MAX_ROOM { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(room, i)
        let lower = c >= 97 && c <= 122
        let digit = c >= 48 && c <= 57
        let punct = c == 45 || c == 95 || c == 58
        if !(lower || digit || punct) { return false }
        i += 1
    }
    true
}

/// Encodes a canonical compact JSON envelope; invalid input yields `""`.
pub fn encode_envelope(take env: WsEnvelope) -> str {
    if !valid_envelope(env) { return "" }
    var jb = JsonBuilder.with_capacity(256)
    jb.begin_obj()
    jb.kv_str("v", env.v)
    jb.kv_str("tenant", env.tenant)
    jb.kv_str("kind", env.kind)
    jb.kv_str("scope", env.scope)
    jb.kv_str("room", env.room)
    jb.kv_str("payload", env.payload)
    jb.kv_i64("seq", env.seq)
    jb.end_obj()
    let out = jb.finish()
    if str.len(out) <= 0 || str.len(out) > MAX_ENVELOPE || has_control(out) { return "" }
    out
}

/// Strictly parses and validates an envelope; any failure returns `v=""`, `seq=-1`.
pub fn decode_envelope(raw: str) -> WsEnvelope {
    if str.len(raw) <= 0 || str.len(raw) > MAX_ENVELOPE { return fail_envelope() }
    let doc = JsonDoc.parse(raw)
    if !doc.is_valid() || doc.root_kind() != JSON_OBJECT { return fail_envelope() }

    let vi = doc.obj_find(0, "v")
    let ti = doc.obj_find(0, "tenant")
    let ki = doc.obj_find(0, "kind")
    let si = doc.obj_find(0, "scope")
    let ri = doc.obj_find(0, "room")
    let pi = doc.obj_find(0, "payload")
    let qi = doc.obj_find(0, "seq")
    if vi < 0 || ti < 0 || ki < 0 || si < 0 || ri < 0 || pi < 0 || qi < 0 {
        return fail_envelope()
    }
    if doc.node_kind(vi) != JSON_STRING || doc.node_kind(ti) != JSON_STRING ||
       doc.node_kind(ki) != JSON_STRING || doc.node_kind(si) != JSON_STRING ||
       doc.node_kind(ri) != JSON_STRING || doc.node_kind(pi) != JSON_STRING ||
       doc.node_kind(qi) != JSON_INT {
        return fail_envelope()
    }

    let v = doc.node_str(vi)
    let tenant = doc.node_str(ti)
    let kind = doc.node_str(ki)
    let scope = doc.node_str(si)
    let room = doc.node_str(ri)
    let payload = doc.node_str(pi)
    let seq = doc.node_i64(qi)

    let env = WsEnvelope {
        v: v,
        tenant: tenant,
        kind: kind,
        scope: scope,
        room: room,
        payload: payload,
        seq: seq,
    }
    if !valid_envelope(env) { return fail_envelope() }
    env
}

/// Compact, control-free envelope string for `data.pg_events.publish` fanout.
pub fn cluster_payload(take env: WsEnvelope) -> str {
    let encoded = encode_envelope(env)
    if str.len(encoded) <= 0 || str.len(encoded) > MAX_ENVELOPE { return "" }
    let compact = json_minify(encoded)
    if str.len(compact) <= 0 || str.len(compact) > MAX_ENVELOPE || has_control(compact) { return "" }
    compact
}

/// JSON summary of an envelope without disclosing the payload body.
pub fn report_json(take env: WsEnvelope) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("v", env.v)
    jb.kv_str("kind", env.kind)
    jb.kv_str("scope", env.scope)
    jb.kv_str("room", env.room)
    jb.kv_i64("seq", env.seq)
    jb.kv_i64("payload_bytes", str.len(env.payload))
    jb.end_obj()
    jb.finish()
}
