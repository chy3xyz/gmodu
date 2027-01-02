//! Versioned WebSocket binary frame codec for gmodu.
//!
//! This is an explicitly scoped **protobuf-like varint + GOB-lite type-tag
//! subset**, NOT a full protobuf or GOB runtime. It carries a fixed field
//! layout with unsigned LEB128 varints, length-prefixed UTF-8 strings and a
//! trailing IEEE CRC32 checksum; there are no unknown fields, no reflection,
//! no type registry and no streaming messages.
//!
//! Wire layout (all integer fields are unsigned LEB128 varints):
//!   magic(4B LE = 0x55 0x44 0x4D 0x47) | version | kind | seq |
//!   varint(len(tenant)) + tenant | varint(len(room)) + room |
//!   varint(len(payload)) + payload | CRC32-IEEE(LE 4B)
//!
//! The CRC covers every byte from `magic` through the end of `payload`.
//! This module is a pure value codec: no mutable global state, no sockets, no I/O.
//! All encoding and decoding is fail-closed (empty `Vec[u8]` on encode error,
//! empty `BinaryFrame` carrying a `fatal|ws_binary_*` finding on decode error).

use std.str.{Str}
use std.str
use std.bits
use std.json.{JsonBuilder}
use api.ws_protocol

pub const MAGIC: i64 = 0x474D4455 // "GMDU"
pub const VERSION: i64 = 1
pub const FRAME_ENVELOPE: i64 = 1
pub const FRAME_ACK: i64 = 2
pub const MAX_FRAME_LEN: i64 = 8000

const MAGIC_B0: i64 = 0x55
const MAGIC_B1: i64 = 0x44
const MAGIC_B2: i64 = 0x4D
const MAGIC_B3: i64 = 0x47
const CRC_LEN: i64 = 4
const HEADER_MIN: i64 = 4 + 1 + 1 + 1
const SEP: str = "|"

const ERR_MAGIC: str = "fatal|ws_binary_bad_magic"
const ERR_VERSION: str = "fatal|ws_binary_bad_version"
const ERR_KIND: str = "fatal|ws_binary_bad_kind"
const ERR_VARINT: str = "fatal|ws_binary_bad_varint"
const ERR_LENGTH: str = "fatal|ws_binary_bad_length"
const ERR_UTF8: str = "fatal|ws_binary_bad_utf8"
const ERR_CONTROL: str = "fatal|ws_binary_bad_control"
const ERR_CRC: str = "fatal|ws_binary_bad_crc"
const ERR_SIZE: str = "fatal|ws_binary_too_large"
const ERR_TRUNCATED: str = "fatal|ws_binary_truncated"
const ERR_ENVELOPE: str = "fatal|ws_binary_bad_envelope"
const ERR_ENVELOPE_PAYLOAD: str = "fatal|ws_binary_bad_envelope_payload"

pub struct BinaryFrame {
    pub kind: i64,
    pub seq: i64,
    pub tenant: str,
    pub room: str,
    pub payload: str,
    pub findings: StrVec,
}

/// Empty, fail-closed frame (kind=0, seq=0, all strings empty).
fn empty_frame() -> BinaryFrame {
    BinaryFrame {
        kind: 0,
        seq: 0,
        tenant: "",
        room: "",
        payload: "",
        findings: StrVec.new(),
    }
}

fn failed_frame(code: str) -> BinaryFrame {
    var f = empty_frame()
    f.findings.push(code)
    f
}

fn fail_envelope() -> ws_protocol.WsEnvelope {
    ws_protocol.WsEnvelope {
        v: "",
        tenant: "",
        kind: "",
        scope: "",
        room: "",
        payload: "",
        seq: -1,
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

fn valid_text(s: str, allow_empty: bool) -> bool {
    if !str.is_valid_utf8(s) { return false }
    let n = str.len(s)
    if n <= 0 && !allow_empty { return false }
    !has_control(s)
}

fn has_control_bytes(raw: Vec[u8], off: i64, n: i64) -> bool {
    var i: i64 = 0
    while i < n {
        let c = raw[off + i] as i64
        if c < 32 || c == 127 { return true }
        if c == 0xC2 && i + 1 < n {
            let next = raw[off + i + 1] as i64
            if next >= 0x80 && next <= 0x9F { return true }
        }
        i += 1
    }
    false
}

/// Strict RFC 3629 UTF-8 validation over a byte range (rejects overlong forms,
/// surrogates, code points > U+10FFFF, truncated and stray continuation bytes).
fn valid_utf8_bytes(raw: Vec[u8], off: i64, n: i64) -> bool {
    var i: i64 = 0
    while i < n {
        let b0 = raw[off + i] as i64
        if b0 < 128 { i += 1; continue }
        var need: i64 = 0
        var min_cp: i64 = 0
        var cp: i64 = 0
        if b0 >= 0xC2 && b0 <= 0xDF {
            need = 1
            min_cp = 0x80
            cp = b0 & 0x1F
        } else if b0 >= 0xE0 && b0 <= 0xEF {
            need = 2
            min_cp = 0x800
            cp = b0 & 0x0F
        } else if b0 >= 0xF0 && b0 <= 0xF4 {
            need = 3
            min_cp = 0x10000
            cp = b0 & 0x07
        } else {
            return false
        }
        if i + need >= n { return false }
        var k: i64 = 1
        while k <= need {
            let bx = raw[off + i + k] as i64
            if (bx & 0xC0) != 0x80 { return false }
            cp = (cp << 6) | (bx & 0x3F)
            k += 1
        }
        if cp < min_cp || cp > 0x10FFFF { return false }
        if cp >= 0xD800 && cp <= 0xDFFF { return false }
        i += need + 1
    }
    true
}

fn bytes_to_str(raw: Vec[u8], off: i64, n: i64) -> str {
    var sb = Str.new()
    var i: i64 = 0
    while i < n {
        sb.push_byte(raw[off + i] as i64)
        i += 1
    }
    sb.to_str()
}

fn push_str_bytes(mut out: Vec[u8], s: str) {
    let n = str.len(s)
    var i: i64 = 0
    while i < n {
        out.push((str.byte_at(s, i) & 0xFF) as u8)
        i += 1
    }
}

/// Unsigned LEB128 varint encoder for non-negative `i64` values (1..=10 bytes).
fn push_varint(mut out: Vec[u8], v: i64) {
    var u = v
    var i: i64 = 0
    while i < 10 {
        let b = u & 0x7F
        u = bits.lshr(u, 7)
        if u != 0 {
            out.push((b | 0x80) as u8)
        } else {
            out.push(b as u8)
            return
        }
        i += 1
    }
}

/// Encoded byte length of a canonical unsigned LEB128 varint.
fn varint_len(v: i64) -> i64 {
    var u = v
    var n: i64 = 1
    while bits.uge(u, 128) && n < 10 {
        u = bits.lshr(u, 7)
        n += 1
    }
    n
}

/// Canonical unsigned LEB128 decoder over `raw[pos..limit)`.
/// Returns `(-1, pos)` on truncation, overflow, non-minimal encoding or values
/// exceeding the positive `i64` range.
fn read_varint(raw: Vec[u8], pos: i64, limit: i64) -> (i64, i64) {
    var value: i64 = 0
    var factor: i64 = 1
    var i: i64 = 0
    while i < 10 && pos + i < limit {
        let b = raw[pos + i] as i64
        if i == 9 && b > 1 { return (-1, pos) }
        value = value | bits.mul_wrap(b & 0x7F, factor)
        if (b & 0x80) == 0 {
            if i > 0 && (b & 0x7F) == 0 { return (-1, pos) }
            if value < 0 { return (-1, pos) }
            return (value, pos + i + 1)
        }
        factor = bits.mul_wrap(factor, 128)
        i += 1
    }
    (-1, pos)
}

/// Standard IEEE CRC32 (polynomial 0xEDB88320 reflected, init 0xFFFFFFFF,
/// final XOR 0xFFFFFFFF) over `raw[0..n)`.
fn crc32_update(crc: i64, byte: i64) -> i64 {
    var c = crc ^ (byte & 0xFF)
    var k: i64 = 0
    while k < 8 {
        if (c & 1) != 0 {
            c = bits.lshr(c, 1) ^ 0xEDB88320
        } else {
            c = bits.lshr(c, 1)
        }
        k += 1
    }
    c
}

fn crc32_raw(raw: Vec[u8], n: i64) -> i64 {
    var crc: i64 = 0xFFFFFFFF
    var i: i64 = 0
    while i < n {
        crc = crc32_update(crc, raw[i] as i64)
        i += 1
    }
    (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF
}

fn read_u32_le(raw: Vec[u8], off: i64) -> i64 {
    (raw[off] as i64) | ((raw[off + 1] as i64) << 8) |
    ((raw[off + 2] as i64) << 16) | ((raw[off + 3] as i64) << 24)
}

fn push_u32_le(mut out: Vec[u8], v: i64) {
    out.push((v & 0xFF) as u8)
    out.push(((bits.lshr(v, 8)) & 0xFF) as u8)
    out.push(((bits.lshr(v, 16)) & 0xFF) as u8)
    out.push(((bits.lshr(v, 24)) & 0xFF) as u8)
}

/// Validates all frame fields and returns the exact encoded length, or -1 on
/// any violation (including `MAX_FRAME_LEN` overflow).
fn planned_len(frame: BinaryFrame) -> i64 {
    if frame.kind != FRAME_ENVELOPE && frame.kind != FRAME_ACK { return -1 }
    if frame.seq < 0 { return -1 }
    if !valid_text(frame.tenant, false) { return -1 }
    if !valid_text(frame.room, true) { return -1 }
    if !valid_text(frame.payload, true) { return -1 }

    let tl = str.len(frame.tenant)
    let rl = str.len(frame.room)
    let pl = str.len(frame.payload)
    var total: i64 = 4 + CRC_LEN
    total += varint_len(VERSION) + varint_len(frame.kind) + varint_len(frame.seq)
    total += varint_len(tl) + tl + varint_len(rl) + rl + varint_len(pl) + pl
    if total > MAX_FRAME_LEN { return -1 }
    total
}

/// Encodes a `BinaryFrame` into a single versioned wire frame.
/// Any invalid field or size overflow returns an empty `Vec[u8]` (no half frame).
pub fn encode_frame(take frame: BinaryFrame) -> Vec[u8] {
    let total = planned_len(frame)
    if total < 0 { return Vec[u8].new() }

    var out = Vec[u8].with_capacity(total)
    out.push(MAGIC_B0 as u8)
    out.push(MAGIC_B1 as u8)
    out.push(MAGIC_B2 as u8)
    out.push(MAGIC_B3 as u8)
    push_varint(mut out, VERSION)
    push_varint(mut out, frame.kind)
    push_varint(mut out, frame.seq)
    push_varint(mut out, str.len(frame.tenant))
    push_str_bytes(mut out, frame.tenant)
    push_varint(mut out, str.len(frame.room))
    push_str_bytes(mut out, frame.room)
    push_varint(mut out, str.len(frame.payload))
    push_str_bytes(mut out, frame.payload)
    push_u32_le(mut out, crc32_raw(out, out.len()))
    out
}

/// Strictly decodes one wire frame; any failure returns an empty `BinaryFrame`
/// carrying a single `fatal|ws_binary_*` finding.
pub fn decode_frame(raw: Vec[u8]) -> BinaryFrame {
    let n = raw.len()
    if n > MAX_FRAME_LEN { return failed_frame(ERR_SIZE) }
    if n < HEADER_MIN + CRC_LEN + 3 { return failed_frame(ERR_TRUNCATED) }
    if raw[0] as i64 != MAGIC_B0 || raw[1] as i64 != MAGIC_B1 ||
       raw[2] as i64 != MAGIC_B2 || raw[3] as i64 != MAGIC_B3 {
        return failed_frame(ERR_MAGIC)
    }

    let body = n - CRC_LEN
    var pos: i64 = 4

    let v = read_varint(raw, pos, body)
    if v.0 < 0 { return failed_frame(ERR_VARINT) }
    if v.0 != VERSION { return failed_frame(ERR_VERSION) }
    pos = v.1

    let k = read_varint(raw, pos, body)
    if k.0 < 0 { return failed_frame(ERR_VARINT) }
    if k.0 != FRAME_ENVELOPE && k.0 != FRAME_ACK { return failed_frame(ERR_KIND) }
    pos = k.1

    let q = read_varint(raw, pos, body)
    if q.0 < 0 { return failed_frame(ERR_VARINT) }
    pos = q.1

    let (tl, tnext) = read_varint(raw, pos, body)
    if tl < 0 { return failed_frame(ERR_VARINT) }
    pos = tnext
    if tl > body - pos { return failed_frame(ERR_LENGTH) }
    let toff = pos
    pos += tl

    let (rl, rnext) = read_varint(raw, pos, body)
    if rl < 0 { return failed_frame(ERR_VARINT) }
    pos = rnext
    if rl > body - pos { return failed_frame(ERR_LENGTH) }
    let roff = pos
    pos += rl

    let (pl, pnext) = read_varint(raw, pos, body)
    if pl < 0 { return failed_frame(ERR_VARINT) }
    pos = pnext
    if pl > body - pos { return failed_frame(ERR_LENGTH) }
    let poff = pos
    pos += pl

    if pos != body { return failed_frame(ERR_LENGTH) }
    if crc32_raw(raw, body) != read_u32_le(raw, body) { return failed_frame(ERR_CRC) }
    if !valid_utf8_bytes(raw, toff, tl) || !valid_utf8_bytes(raw, roff, rl) ||
       !valid_utf8_bytes(raw, poff, pl) {
        return failed_frame(ERR_UTF8)
    }
    let tenant = bytes_to_str(raw, toff, tl)
    let room = bytes_to_str(raw, roff, rl)
    let payload = bytes_to_str(raw, poff, pl)
    if str.len(tenant) <= 0 { return failed_frame(ERR_LENGTH) }
    if has_control_bytes(raw, toff, tl) || has_control_bytes(raw, roff, rl) ||
       has_control_bytes(raw, poff, pl) {
        return failed_frame(ERR_CONTROL)
    }
    if !str.is_valid_utf8(tenant) || !str.is_valid_utf8(room) ||
       !str.is_valid_utf8(payload) {
        return failed_frame(ERR_UTF8)
    }

    BinaryFrame {
        kind: k.0,
        seq: q.0,
        tenant: tenant,
        room: room,
        payload: payload,
        findings: StrVec.new(),
    }
}

/// Maps a canonical `ws_protocol.WsEnvelope` to a `FRAME_ENVELOPE` binary frame.
/// `frame.payload` packs `scope|kind|env.payload`; `frame_to_envelope` reverses
/// this split so `ws_protocol.decode_envelope` accepts the reconstructed JSON.
/// Invalid envelopes or frames exceeding `MAX_FRAME_LEN` fail closed.
pub fn envelope_to_frame(take env: ws_protocol.WsEnvelope) -> BinaryFrame {
    let probe = ws_protocol.WsEnvelope {
        v: env.v,
        tenant: env.tenant,
        kind: env.kind,
        scope: env.scope,
        room: env.room,
        payload: env.payload,
        seq: env.seq,
    }
    let canon = ws_protocol.encode_envelope(probe)
    if str.len(canon) <= 0 { return failed_frame(ERR_ENVELOPE) }

    let packed = str.concat(str.concat(str.concat(env.scope, SEP), env.kind),
                            str.concat(SEP, env.payload))
    let frame = BinaryFrame {
        kind: FRAME_ENVELOPE,
        seq: env.seq,
        tenant: env.tenant,
        room: env.room,
        payload: packed,
        findings: StrVec.new(),
    }
    if planned_len(frame) < 0 { return failed_frame(ERR_SIZE) }
    frame
}

/// Reconstructs a `ws_protocol.WsEnvelope` from a `FRAME_ENVELOPE` frame.
/// Returns `v=""`, `seq=-1` on any violation; guarantees that
/// `ws_protocol.encode_envelope` / `decode_envelope` accept the result.
pub fn frame_to_envelope(take frame: BinaryFrame) -> ws_protocol.WsEnvelope {
    if frame.findings.len() > 0 || frame.kind != FRAME_ENVELOPE ||
       frame.seq < 0 || str.len(frame.tenant) <= 0 ||
       has_control(frame.tenant) || has_control(frame.room) ||
       has_control(frame.payload) || !str.is_valid_utf8(frame.payload) {
        return fail_envelope()
    }
    if !ws_protocol.valid_room(frame.room) { return fail_envelope() }
    let n = str.len(frame.payload)
    let p1 = str.find(frame.payload, SEP)
    if p1 <= 0 { return fail_envelope() }
    let p2 = str.find_from(frame.payload, SEP, p1 + 1)
    if p2 <= p1 + 1 { return fail_envelope() }
    let scope = str.slice(frame.payload, 0, p1)
    let kind = str.slice(frame.payload, p1 + 1, p2)
    let body = str.slice(frame.payload, p2 + 1, n)
    let env = ws_protocol.WsEnvelope {
        v: "1",
        tenant: frame.tenant,
        kind: kind,
        scope: scope,
        room: frame.room,
        payload: body,
        seq: frame.seq,
    }
    let canon = ws_protocol.encode_envelope(env)
    if str.len(canon) <= 0 { return fail_envelope() }
    ws_protocol.decode_envelope(canon)
}

/// JSON summary of a frame; never discloses `payload` or `findings` bodies.
pub fn report_json(take frame: BinaryFrame) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("kind", frame.kind)
    jb.kv_i64("seq", frame.seq)
    jb.kv_str("tenant", frame.tenant)
    jb.kv_str("room", frame.room)
    jb.kv_i64("findings_count", frame.findings.len())
    jb.kv_i64("payload_bytes", str.len(frame.payload))
    jb.end_obj()
    jb.finish()
}
