//! Raft RPC wire codec, in-memory dispatch and heartbeat scheduling for `runtime.raft`.
//!
//! `runtime.raft.RaftNode` is a pure in-memory state machine with no network or
//! clock dependency. This module supplies the missing transport seam: a stable
//! field-order JSON codec, kind-based dispatch onto `RaftNode`, heartbeat tick
//! cadence, bounded line-delimited TCP send/recv, and counters for observability.
//!
//! Everything except `send_rpc` is deterministic and network-free. TCP I/O is
//! explicit via `with net.Tcp`; connection, write and read failures return an
//! invalid `RaftRpc` instead of panicking. Snapshot installation here is an
//! in-memory higher-term notification marker only; durable snapshot storage is
//! owned by `runtime.raft_store` (`write_snapshot` / `load_snapshot`).

use std.str
use std.json.{JsonBuilder, JsonDoc}
use std.net
use runtime.raft
use runtime.raft.{RaftNode, ROLE_LEADER, ROLE_FOLLOWER}

pub const RPC_VOTE: str = "request_vote"
pub const RPC_APPEND: str = "append_entries"
pub const RPC_HEARTBEAT: str = "heartbeat"
pub const RPC_SNAPSHOT: str = "install_snapshot"
pub const RPC_OK: str = "ok"
pub const RPC_DENIED: str = "denied"
pub const RPC_ERR_INVALID: str = "invalid_rpc"

const JSON_OBJECT: i64 = 6
const JSON_INT: i64 = 2
const JSON_FLOAT: i64 = 3
const JSON_STR: i64 = 4
const READ_CHUNK: i64 = 256
const MAX_READ_CHUNKS: i64 = 64
const MAX_RESPONSE_BYTES: i64 = 8192

/// One newline-delimited Raft RPC request or response.
pub struct RaftRpc {
    pub kind: str,
    pub term: i64,
    pub from: str,
    pub to: str,
    pub payload: str,
    pub accepted: bool,
    pub valid: bool,
}

/// Counters accumulated by `handle_rpc_with_stats` across dispatches.
pub struct TransportStats {
    pub sent: i64,
    pub received: i64,
    pub rejected: i64,
    pub heartbeats: i64,
}

/// Decision of a heartbeat scheduling tick for a leader.
pub struct HeartbeatResult {
    pub due: bool,
    pub targets: StrVec,
    pub term: i64,
}

fn copy_str(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s))
    sb.push_str(s)
    sb.finish()
}

fn copy_str_vec(src: StrVec) -> StrVec {
    var out = StrVec.new()
    var i: i64 = 0
    while i < src.len() {
        out.push(src.get(i))
        i += 1
    }
    out
}

fn valid_kind(kind: str) -> bool {
    str.eq(kind, RPC_VOTE) || str.eq(kind, RPC_APPEND) ||
    str.eq(kind, RPC_HEARTBEAT) || str.eq(kind, RPC_SNAPSHOT)
}

fn invalid_response(term: i64, from: str, to: str) -> RaftRpc {
    RaftRpc {
        kind: RPC_ERR_INVALID,
        term: term,
        from: copy_str(from),
        to: copy_str(to),
        payload: RPC_ERR_INVALID,
        accepted: false,
        valid: false,
    }
}

/// Serializes `rpc` with a fixed field order. Returns `""` for an unknown kind
/// or a negative term.
pub fn encode_rpc(rpc: RaftRpc) -> str {
    if !valid_kind(rpc.kind) || rpc.term < 0 { return "" }
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("kind", rpc.kind)
    jb.kv_i64("term", rpc.term)
    jb.kv_str("from", rpc.from)
    jb.kv_str("to", rpc.to)
    jb.kv_str("payload", rpc.payload)
    jb.kv_bool("accepted", rpc.accepted)
    jb.kv_bool("valid", true)
    jb.end_obj()
    jb.finish()
}

/// Parses one JSON RPC, validating object shape, string/integer field types,
/// known kind, non-negative term and non-empty `from`/`to`.
pub fn decode_rpc(text: str) -> RaftRpc {
    let doc = JsonDoc.parse(text)
    if !doc.is_valid() || doc.root_kind() != JSON_OBJECT {
        return invalid_response(0, "", "")
    }
    let kind_idx = doc.obj_find(0, "kind")
    let term_idx = doc.obj_find(0, "term")
    let from_idx = doc.obj_find(0, "from")
    let to_idx = doc.obj_find(0, "to")
    if kind_idx < 0 || term_idx < 0 || from_idx < 0 || to_idx < 0 {
        return invalid_response(0, "", "")
    }
    if doc.node_kind(kind_idx) != JSON_STR ||
       doc.node_kind(from_idx) != JSON_STR ||
       doc.node_kind(to_idx) != JSON_STR {
        return invalid_response(0, "", "")
    }
    let tk = doc.node_kind(term_idx)
    if tk != JSON_INT && tk != JSON_FLOAT {
        return invalid_response(0, "", "")
    }
    let kind = doc.get_str("kind")
    let term = doc.get_i64("term")
    let from = doc.get_str("from")
    let to = doc.get_str("to")
    if !valid_kind(kind) || term < 0 || str.len(from) == 0 || str.len(to) == 0 {
        return invalid_response(0, "", "")
    }
    RaftRpc {
        kind: kind,
        term: term,
        from: from,
        to: to,
        payload: doc.get_str("payload"),
        accepted: doc.get_bool("accepted"),
        valid: true,
    }
}

/// Simplified AppendEntries log write shared by leader and follower roles.
/// A candidate refuses writes; stale terms are rejected by the caller.
fn append_simplified(mut node: raft.RaftNode, term: i64, cmd: str) -> bool {
    if str.eq(node.role, ROLE_LEADER) {
        return node.append_entry(term, cmd)
    }
    if !str.eq(node.role, ROLE_FOLLOWER) || term != node.term { return false }
    let idx = node.log.len() + 1
    node.log.push(raft.LogEntry { term: term, index: idx, cmd: copy_str(cmd) })
    true
}

/// Dispatches one valid RPC and returns a response carrying `node.term`,
/// `to = rpc.from` and `accepted`. Invalid RPCs yield `valid = false`.
pub fn handle_rpc(mut node: raft.RaftNode, rpc: RaftRpc, now_ms: i64) -> RaftRpc {
    var zero = TransportStats { sent: 0, received: 0, rejected: 0, heartbeats: 0 }
    handle_rpc_with_stats(node, rpc, now_ms, zero)
}

/// Dispatch with explicit counters so callers can accumulate `sent`,
/// `received`, `rejected` and `heartbeats` without hidden global state.
/// `now_ms` is accepted for clock-driven callers; dispatch itself is pure.
pub fn handle_rpc_with_stats(mut node: raft.RaftNode, rpc: RaftRpc, now_ms: i64, mut stats: TransportStats) -> RaftRpc {
    if !rpc.valid || !valid_kind(rpc.kind) || rpc.term < 0 ||
       str.len(rpc.from) == 0 || str.len(rpc.to) == 0 {
        stats.rejected += 1
        return invalid_response(node.term, node.id, rpc.from)
    }
    stats.received += 1
    var ok: bool = false
    if str.eq(rpc.kind, RPC_VOTE) {
        ok = node.grant_vote(rpc.term, rpc.from)
    } else if str.eq(rpc.kind, RPC_APPEND) {
        node.step_down(rpc.term)
        ok = append_simplified(node, rpc.term, rpc.payload)
    } else if str.eq(rpc.kind, RPC_HEARTBEAT) {
        node.step_down(rpc.term)
        ok = true
        stats.heartbeats += 1
    } else if str.eq(rpc.kind, RPC_SNAPSHOT) {
        // Higher-term heartbeat-like notification; payload is a snapshot mark.
        // Durable snapshot persistence is done by runtime.raft_store, not here.
        if node.step_down(rpc.term) {
            ok = true
            stats.heartbeats += 1
        }
    }
    if !ok { stats.rejected += 1 }
    RaftRpc {
        kind: copy_str(rpc.kind),
        term: node.term,
        from: copy_str(node.id),
        to: copy_str(rpc.from),
        payload: if ok { RPC_OK } else { RPC_DENIED },
        accepted: ok,
        valid: true,
    }
}

/// Returns `due = true` only for a leader when `interval_ms > 0` and
/// `now_ms - last_ms >= interval_ms`. `targets` is a fresh copy of `peers`.
pub fn heartbeat_tick(node: raft.RaftNode, peers: StrVec, now_ms: i64, interval_ms: i64, last_ms: i64) -> HeartbeatResult {
    let due = str.eq(node.role, ROLE_LEADER) && interval_ms > 0 &&
              now_ms >= last_ms && now_ms - last_ms >= interval_ms
    let targets = if due { copy_str_vec(peers) } else { StrVec.new() }
    HeartbeatResult { due: due, targets: targets, term: node.term }
}

/// Sends one newline-terminated RPC to `host:port` and decodes one line of
/// response. Any encode, connect, write, read or decode error returns an
/// invalid `RaftRpc` with `valid = false`; never panics.
pub fn send_rpc(host: str, port: i64, rpc: RaftRpc, timeout_ms: i64) -> RaftRpc with net.Tcp {
    let wire = encode_rpc(rpc)
    if str.len(wire) == 0 || port <= 0 || port > 65535 || timeout_ms <= 0 {
        return invalid_response(0, "", "")
    }
    let stream = net.TcpStream.connect_timeout(host, port, timeout_ms)
    let fd = stream.fd
    if fd < 0 {
        return invalid_response(0, "", "")
    }
    stream.set_timeout_ms(timeout_ms)
    var out = Bytes.new()
    out.push_str(wire)
    out.push_byte(10)
    if net.fd_write_all(fd, out, 0, out.len()) != out.len() {
        net.fd_close(fd)
        return invalid_response(0, "", "")
    }
    var buf = Bytes.new()
    var line = ""
    var reads: i64 = 0
    while reads < MAX_READ_CHUNKS {
        let n = net.fd_read_into(fd, mut buf, READ_CHUNK)
        if n <= 0 { break }
        let text = buf.to_str_lossy()
        let nl = str.find(text, "\n")
        if nl >= 0 {
            var sb = StringBuilder.new()
            sb.push_slice(text, 0, nl)
            line = sb.finish()
            break
        }
        if str.len(text) > MAX_RESPONSE_BYTES { break }
        reads += 1
    }
    net.fd_close(fd)
    if str.len(line) == 0 {
        return invalid_response(0, "", "")
    }
    let resp = decode_rpc(line)
    if !resp.valid {
        return invalid_response(0, "", "")
    }
    resp
}

/// Compact stable-order JSON summary of transport counters.
pub fn stats_json(stats: TransportStats) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("sent", stats.sent)
    jb.kv_i64("received", stats.received)
    jb.kv_i64("rejected", stats.rejected)
    jb.kv_i64("heartbeats", stats.heartbeats)
    jb.end_obj()
    jb.finish()
}
