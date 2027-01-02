//! P2.6-2: dispatch of `api.ws_binary.BinaryFrame` to business opcodes and ACK encoding.
//!
//! Fixed mapping rules (compatible with `api.ws_binary.FRAME_ENVELOPE=1` /
//! `FRAME_ACK=2`, never colliding with those wire kinds):
//!   1. Non-empty `frame.findings`, or a frame rejected by `ws_binary.encode_frame`
//!      field rules (tenant/room/payload UTF-8, control chars, seq, size), or a
//!      wildcard room (`*`) -> fail-closed `kind=""` action with `fatal|ws_frame_*`.
//!   2. `frame.kind == ws_binary.FRAME_ACK`: ACK receipt -> `OP_ACK`,
//!      `kind="ack"`, `broadcast=false`, `reply=""`.
//!   3. `frame.kind == ws_binary.FRAME_ENVELOPE`: `frame.payload` has the
//!      `scope|kind|env.payload` layout produced by `ws_binary.envelope_to_frame`.
//!      The middle segment `kind` (the original `WsEnvelope.kind`, also validated
//!      through `ws_binary.frame_to_envelope`) selects the business opcode:
//!        "json" / "binary" -> `OP_FANOUT` (`kind="fanout"`, `broadcast=true`,
//!                             `reply=env.payload`, exact tenant+room only)
//!        "ping"            -> `OP_ACK`    (`kind="ack"`, `broadcast=false`, `reply="ack"`)
//!        "pong"            -> `OP_STATUS` (`kind="status"`, `broadcast=false`, status JSON)
//!      Unparseable payload, invalid scope/room/tenant or unknown kind -> fail-closed.
//!   4. Any other `frame.kind` -> fail-closed `kind=""` with a `fatal|ws_frame_*` finding.
//!
//! Pure value layer: imports only `api.*` and `std.*`, no mutable globals, no `net.Tcp`.

use std.str
use std.json.{JsonBuilder}
use api.ws_binary
use api.ws_protocol

pub const OP_ACK: i64 = 1
pub const OP_FANOUT: i64 = 1001
pub const OP_STATUS: i64 = 1002
pub const MAX_REPLY_LEN: i64 = 4000

const KIND_ACK: str = "ack"
const KIND_FANOUT: str = "fanout"
const KIND_STATUS: str = "status"
const SEP: str = "|"
const WILDCARD_ROOM: str = "*"

const ERR_FINDINGS: str = "fatal|ws_frame_input_findings"
const ERR_BAD_FRAME: str = "fatal|ws_frame_bad_frame"
const ERR_WILDCARD: str = "fatal|ws_frame_wildcard_room"
const ERR_BAD_KIND: str = "fatal|ws_frame_bad_kind"
const ERR_BAD_ENVELOPE: str = "fatal|ws_frame_bad_envelope"
const ERR_UNKNOWN_OP: str = "fatal|ws_frame_unknown_op"
const ERR_REPLY_TOO_LONG: str = "fatal|ws_frame_reply_too_long"

pub struct FrameAction {
    pub kind: str,
    pub tenant: str,
    pub room: str,
    pub reply: str,
    pub broadcast: bool,
    pub findings: StrVec,
}

fn copy_str(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s))
    sb.push_str(s)
    sb.finish()
}

fn fail_action(take code: str) -> FrameAction {
    var fs = StrVec.new()
    fs.push(code)
    FrameAction {
        kind: "",
        tenant: "",
        room: "",
        reply: "",
        broadcast: false,
        findings: fs,
    }
}

fn action(take kind: str, take tenant: str, take room: str, take reply: str,
          broadcast: bool) -> FrameAction {
    FrameAction {
        kind: kind,
        tenant: tenant,
        room: room,
        reply: reply,
        broadcast: broadcast,
        findings: StrVec.new(),
    }
}

/// Field-only copy used to probe `ws_binary` validators without carrying findings.
fn probe_frame(frame: ws_binary.BinaryFrame) -> ws_binary.BinaryFrame {
    ws_binary.BinaryFrame {
        kind: frame.kind,
        seq: frame.seq,
        tenant: copy_str(frame.tenant),
        room: copy_str(frame.room),
        payload: copy_str(frame.payload),
        findings: StrVec.new(),
    }
}

/// Rejects ASCII C0 controls, DEL and UTF-8 encoded C1 controls (U+0080..U+009F).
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

/// Dispatches a binary frame to a fail-closed business `FrameAction`.
pub fn dispatch_frame(take frame: ws_binary.BinaryFrame) -> FrameAction {
    if frame.findings.len() > 0 {
        var fs = StrVec.new()
        var i: i64 = 0
        while i < frame.findings.len() {
            fs.push(copy_str(frame.findings[i]))
            i += 1
        }
        fs.push(ERR_FINDINGS)
        return FrameAction {
            kind: "",
            tenant: "",
            room: "",
            reply: "",
            broadcast: false,
            findings: fs,
        }
    }

    // Reuse ws_binary.encode_frame's exact field validation (UTF-8, controls,
    // non-empty tenant, kind, seq, MAX_FRAME_LEN).
    if ws_binary.encode_frame(probe_frame(frame)).len() <= 0 {
        return fail_action(ERR_BAD_FRAME)
    }
    if str.eq(frame.room, WILDCARD_ROOM) {
        return fail_action(ERR_WILDCARD)
    }
    if frame.kind == ws_binary.FRAME_ACK {
        return action(copy_str(KIND_ACK), copy_str(frame.tenant), copy_str(frame.room), "", false)
    }
    if frame.kind != ws_binary.FRAME_ENVELOPE {
        return fail_action(ERR_BAD_KIND)
    }

    // Middle segment of `scope|kind|env.payload` is the business kind.
    let p1 = str.find(frame.payload, SEP)
    if p1 <= 0 { return fail_action(ERR_BAD_ENVELOPE) }
    let p2 = str.find_from(frame.payload, SEP, p1 + 1)
    if p2 <= p1 + 1 { return fail_action(ERR_BAD_ENVELOPE) }
    let env_kind = str.slice(frame.payload, p1 + 1, p2)
    var op: i64 = 0
    if str.eq(env_kind, ws_protocol.FRAME_JSON) || str.eq(env_kind, ws_protocol.FRAME_BINARY) {
        op = OP_FANOUT
    } else if str.eq(env_kind, ws_protocol.FRAME_PING) {
        op = OP_ACK
    } else if str.eq(env_kind, ws_protocol.FRAME_PONG) {
        op = OP_STATUS
    } else {
        return fail_action(ERR_UNKNOWN_OP)
    }

    // Full ws_binary/ws_protocol compatibility check (scope whitelist, valid_room, etc.).
    let env = ws_binary.frame_to_envelope(probe_frame(frame))
    if !str.eq(env.v, "1") || !str.eq(env.kind, env_kind) ||
       str.len(env.tenant) <= 0 || !ws_protocol.valid_room(env.room) {
        return fail_action(ERR_BAD_ENVELOPE)
    }

    if op == OP_FANOUT {
        let body = str.slice(frame.payload, p2 + 1, str.len(frame.payload))
        if str.len(body) > MAX_REPLY_LEN { return fail_action(ERR_REPLY_TOO_LONG) }
        return action(copy_str(KIND_FANOUT), copy_str(frame.tenant), copy_str(frame.room),
                      copy_str(body), true)
    }
    if op == OP_ACK {
        return action(copy_str(KIND_ACK), copy_str(frame.tenant), copy_str(frame.room),
                      "ack", false)
    }

    // OP_STATUS: compact status summary, never echoing the payload body.
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("op", OP_STATUS)
    jb.kv_i64("seq", frame.seq)
    jb.kv_str("tenant", copy_str(frame.tenant))
    jb.kv_str("room", copy_str(frame.room))
    jb.end_obj()
    let summary = jb.finish()
    if str.len(summary) <= 0 || str.len(summary) > MAX_REPLY_LEN {
        return fail_action(ERR_REPLY_TOO_LONG)
    }
    action(copy_str(KIND_STATUS), copy_str(frame.tenant), copy_str(frame.room),
           summary, false)
}

/// Encodes a fail-closed `FRAME_ACK` carrying `text`; empty `Vec[u8]` on any violation.
pub fn encode_ack(take frame: ws_binary.BinaryFrame, take text: str) -> Vec[u8] {
    if frame.findings.len() > 0 { return Vec[u8].new() }
    if str.len(text) > MAX_REPLY_LEN || !str.is_valid_utf8(text) || has_control(text) {
        return Vec[u8].new()
    }
    let ack = ws_binary.BinaryFrame {
        kind: ws_binary.FRAME_ACK,
        seq: frame.seq,
        tenant: copy_str(frame.tenant),
        room: copy_str(frame.room),
        payload: text,
        findings: StrVec.new(),
    }
    ws_binary.encode_frame(ack)
}

/// JSON summary of a `FrameAction`; never discloses `reply` body or `findings` text.
pub fn report_json(take action: FrameAction) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("kind", copy_str(action.kind))
    jb.kv_str("tenant", copy_str(action.tenant))
    jb.kv_str("room", copy_str(action.room))
    jb.kv_bool("broadcast", action.broadcast)
    jb.kv_i64("reply_len", str.len(action.reply))
    jb.kv_i64("findings_count", action.findings.len())
    jb.end_obj()
    jb.finish()
}
