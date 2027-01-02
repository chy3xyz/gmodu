//! Pure cross-replica fanout delivery state machine for the healing Life Contract OS.
//!
//! Mirrors `data.pg_events.publish`'s 8000-byte payload limit and keeps a bounded
//! FIFO `event_id` dedup window. Delivery is strictly scoped to exact
//! `(tenant, room)` matches: there is never a fallback broadcast across rooms or
//! tenants. Invalid inputs and duplicate event ids are fail-closed (counted in
//! `dropped` and/or reported as `fatal|fanout_*` findings). All state is owned
//! by value; no mutable global state, no I/O, and no `api`/`data` imports.

use std.str
use std.json.{JsonBuilder, validate}

pub const MAX_PAYLOAD: i64 = 8000   // 与 data.pg_events.publish 上限一致
pub const MAX_SEEN: i64 = 256

const MAX_ROOM: i64 = 128
const MAX_TENANT: i64 = 128
const MAX_PEER_ID: i64 = 64

pub struct Subscription {
    pub tenant: str,
    pub room: str,
    pub peer_id: str,
}

pub struct Delivery {
    pub peer_id: str,
    pub tenant: str,
    pub room: str,
    pub payload: str,
    pub seq: i64,
}

pub struct FanoutState {
    pub subs: Vec[Subscription],
    pub seen_ids: StrVec,
    pub deliveries: Vec[Delivery],
    pub findings: StrVec,
    pub dropped: i64,
}

/// `[a-zA-Z_][a-zA-Z0-9_]*` with a 64-byte cap, matching peer identifiers used
/// elsewhere in the runtime.
fn valid_ident(id: str) -> bool {
    let n = str.len(id)
    if n <= 0 || n > MAX_PEER_ID { return false }
    let first = str.byte_at(id, 0)
    if !((first >= 65 && first <= 90) || (first >= 97 && first <= 122) || first == 95) {
        return false
    }
    var i: i64 = 1
    while i < n {
        let c = str.byte_at(id, i)
        if !((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95) {
            return false
        }
        i += 1
    }
    true
}

/// Room whitelist `[a-zA-Z0-9_:-]` with length 1..=128, mirroring the
/// `api.ws_protocol.valid_room` whitelist rule without importing the api layer.
fn valid_room(room: str) -> bool {
    let n = str.len(room)
    if n <= 0 || n > MAX_ROOM { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(room, i)
        let upper = c >= 65 && c <= 90
        let lower = c >= 97 && c <= 122
        let digit = c >= 48 && c <= 57
        let punct = c == 95 || c == 58 || c == 45
        if !(upper || lower || digit || punct) { return false }
        i += 1
    }
    true
}

/// Tenant must be non-empty, at most 128 bytes and free of control characters.
fn valid_tenant(tenant: str) -> bool {
    let n = str.len(tenant)
    if n <= 0 || n > MAX_TENANT { return false }
    !has_control(tenant)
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

fn fanout_finding(reason: str, code: str, detail: str) -> str {
    "fatal|fanout_" + reason + "|" + code + "|" + detail
}

fn has_peer(st: FanoutState, peer_id: str) -> bool {
    var i: i64 = 0
    while i < st.subs.len() {
        if str.eq(st.subs[i].peer_id, peer_id) { return true }
        i += 1
    }
    false
}

fn seen_before(st: FanoutState, event_id: str) -> bool {
    var i: i64 = 0
    while i < st.seen_ids.len() {
        if str.eq(st.seen_ids[i], event_id) { return true }
        i += 1
    }
    false
}

fn fresh_state(st: FanoutState) -> FanoutState {
    FanoutState {
        subs: st.subs.clone(),
        seen_ids: st.seen_ids.clone(),
        deliveries: st.deliveries.clone(),
        findings: st.findings.clone(),
        dropped: st.dropped,
    }
}

/// Bounded FIFO dedup window: append `event_id`, evicting the oldest entry when
/// `MAX_SEEN` is already occupied (`StrVec` has no front-removal primitive).
fn remember_id(mut st: FanoutState, event_id: str) {
    if st.seen_ids.len() >= MAX_SEEN {
        var rebuilt = StrVec.with_capacity(MAX_SEEN)
        var i: i64 = 1
        while i < st.seen_ids.len() {
            rebuilt.push(st.seen_ids[i])
            i += 1
        }
        rebuilt.push(event_id)
        st.seen_ids = take rebuilt
    } else {
        st.seen_ids.push(event_id)
    }
}

/// Admits `sub` only when tenant, room and peer_id are all valid and peer_id is
/// not already subscribed. Failures append one `fatal|fanout_*` finding.
pub fn add_sub(mut st: FanoutState, take sub: Subscription) -> FanoutState {
    if !valid_tenant(sub.tenant) {
        st.findings.push(fanout_finding("invalid_tenant", "invalid_sub", sub.peer_id))
        return fresh_state(st)
    }
    if !valid_room(sub.room) {
        st.findings.push(fanout_finding("invalid_room", "invalid_sub", sub.peer_id))
        return fresh_state(st)
    }
    if !valid_ident(sub.peer_id) {
        st.findings.push(fanout_finding("invalid_peer_id", "invalid_sub", sub.peer_id))
        return fresh_state(st)
    }
    if has_peer(st, sub.peer_id) {
        st.findings.push(fanout_finding("duplicate_peer", "invalid_sub", sub.peer_id))
        return fresh_state(st)
    }
    st.subs.push(sub)
    fresh_state(st)
}

/// Removes every subscription belonging to `peer_id`. Unknown peers are an
/// idempotent no-op (no finding, no state change).
pub fn remove_sub(mut st: FanoutState, take peer_id: str) -> FanoutState {
    var kept = Vec[Subscription].new()
    var removed: i64 = 0
    var i: i64 = 0
    while i < st.subs.len() {
        let sub = st.subs[i]
        if str.eq(sub.peer_id, peer_id) {
            removed += 1
        } else {
            kept.push(sub)
        }
        i += 1
    }
    if removed == 0 { return fresh_state(st) }
    st.subs = take kept
    fresh_state(st)
}

/// Delivers `payload` only to subscribers whose tenant AND room both match
/// exactly. Invalid inputs and duplicate `event_id` increment `dropped` without
/// any delivery; invalid inputs also append a `fatal|fanout_*` finding and do
/// not consume the id into `seen_ids`. An event with no matching subscribers is
/// consumed normally (no `dropped`, no finding: absence of listeners is not a
/// protocol violation).
pub fn dispatch(
    mut st: FanoutState,
    take event_id: str,
    take tenant: str,
    take room: str,
    take payload: str,
    seq: i64,
) -> FanoutState {
    if str.len(event_id) == 0 {
        st.dropped += 1
        st.findings.push(fanout_finding("empty_event_id", "invalid_event", tenant))
        return fresh_state(st)
    }
    if !valid_tenant(tenant) {
        st.dropped += 1
        st.findings.push(fanout_finding("invalid_tenant", "invalid_event", event_id))
        return fresh_state(st)
    }
    if !valid_room(room) {
        st.dropped += 1
        st.findings.push(fanout_finding("invalid_room", "invalid_event", event_id))
        return fresh_state(st)
    }
    if seq < 0 {
        st.dropped += 1
        st.findings.push(fanout_finding("invalid_seq", "invalid_event", event_id))
        return fresh_state(st)
    }
    if str.len(payload) > MAX_PAYLOAD {
        st.dropped += 1
        st.findings.push(fanout_finding("payload_too_large", "invalid_event", event_id))
        return fresh_state(st)
    }
    if has_control(payload) {
        st.dropped += 1
        st.findings.push(fanout_finding("payload_control_char", "invalid_event", event_id))
        return fresh_state(st)
    }
    if seen_before(st, event_id) {
        // Duplicate id: counted in `dropped`, no finding (not a malformed event).
        st.dropped += 1
        return fresh_state(st)
    }

    remember_id(st, event_id)

    var i: i64 = 0
    while i < st.subs.len() {
        let sub = st.subs[i]
        if str.eq(sub.tenant, tenant) && str.eq(sub.room, room) {
            st.deliveries.push(Delivery {
                peer_id: sub.peer_id,
                tenant: tenant,
                room: room,
                payload: payload,
                seq: seq,
            })
        }
        i += 1
    }
    fresh_state(st)
}

/// Deterministic, validated JSON summary. Payload bodies are never emitted.
pub fn report_json(st: FanoutState) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("subs", st.subs.len())
    jb.kv_i64("deliveries", st.deliveries.len())
    jb.kv_i64("seen", st.seen_ids.len())
    jb.kv_i64("dropped", st.dropped)
    jb.kv_i64("findings", st.findings.len())
    jb.kv_i64("max_payload", MAX_PAYLOAD)
    jb.kv_i64("max_seen", MAX_SEEN)
    jb.end_obj()
    let out = jb.finish()
    if validate(out) { out } else { "{}" }
}
