//! In-process WebSocket session registry, fanout and bounded single-thread server.
//!
//! The registry is a pure-value `WsHub` mutated through `mut` borrows, so it can
//! live in a single controlled `static mut` slot and stays compatible with
//! gmodu's `workers(1)` guardrail. Cross-replica fanout is intentionally out of
//! scope here: use `data.pg_events` (LISTEN/NOTIFY) between processes.

use std.str
use std.net
use std.ws
use std.time
use std.json.{JsonBuilder, JsonDoc}
use api.ws
use api.extract
use api.jwt

pub const ERR_HUB_FULL: str = "ws_hub_full"
pub const ERR_DUP_SESSION: str = "ws_duplicate_session"
pub const OP_ACK: i64 = 1
pub const OP_BROADCAST: i64 = 1001
pub const MAX_FRAMES_PER_SESSION: i64 = 64

pub struct WsPeer {
    pub id: str,
    pub fd: i64,
    pub tenant: str,
    pub user: str,
    pub opened_ms: i64,
}

pub struct WsHub {
    pub peers: Vec[WsPeer],
    pub max_sessions: i64,
    pub broadcasts: i64,
    pub rejects: i64,
}

pub struct WsServeStats {
    pub served: i64,
    pub rejected: i64,
    pub frames: i64,
    pub ok: bool,
}

pub fn hub_new(max_sessions: i64) -> WsHub {
    let cap = if max_sessions < 1 { ws.DEFAULT_MAX_SESSIONS } else { max_sessions }
    WsHub { peers: Vec[WsPeer].new(), max_sessions: cap, broadcasts: 0, rejects: 0 }
}

pub fn hub_size(hub: WsHub) -> i64 {
    hub.peers.len()
}

pub fn hub_find(hub: WsHub, id: str) -> WsPeer {
    var i: i64 = 0
    while i < hub.peers.len() {
        let p = hub.peers[i]
        if str.eq(p.id, id) { return p }
        i += 1
    }
    WsPeer { id: "", fd: -1, tenant: "", user: "", opened_ms: 0 }
}

pub fn hub_add(mut hub: WsHub, id: str, fd: i64, tenant: str, user: str, now_ms: i64) -> bool {
    if str.len(id) == 0 || fd < 0 || hub.peers.len() >= hub.max_sessions {
        hub.rejects += 1
        return false
    }
    if hub_find(hub, id).fd >= 0 {
        hub.rejects += 1
        return false
    }
    hub.peers.push(WsPeer {
        id: str.concat(id, ""),
        fd: fd,
        tenant: str.concat(tenant, ""),
        user: str.concat(user, ""),
        opened_ms: now_ms,
    })
    true
}

pub fn hub_remove(mut hub: WsHub, id: str) -> bool {
    var keep = Vec[WsPeer].new()
    var found = false
    var i: i64 = 0
    while i < hub.peers.len() {
        let p = hub.peers[i]
        if str.eq(p.id, id) { found = true }
        else { keep.push(p) }
        i += 1
    }
    hub.peers = take keep
    found
}

pub fn hub_tenants(hub: WsHub) -> StrVec {
    var out = StrVec.new()
    var i: i64 = 0
    while i < hub.peers.len() {
        let t = hub.peers[i].tenant
        if str.len(t) > 0 && !str_vec_has(out, t) { out.push(str.concat(t, "")) }
        i += 1
    }
    out
}

fn str_vec_has(list: StrVec, needle: str) -> bool {
    var i: i64 = 0
    while i < list.len() {
        if str.eq(list.get(i), needle) { return true }
        i += 1
    }
    false
}

/// Builds an unmasked server-to-client WebSocket text frame.
fn server_text_frame(text: str) -> Bytes {
    let payload = Bytes.from_str(text)
    let n = payload.len()
    var frame = Bytes.with_capacity(10 + n)
    frame.push(0x81)
    if n < 126 { frame.push(n) }
    else if n < 65536 { frame.push(126); frame.push_u16_be(n) }
    else { frame.push(127); frame.push_u64_be(n) }
    if n > 0 { frame.push_bytes_slice(payload, 0, n) }
    frame
}

fn server_close_frame() -> Bytes {
    var frame = Bytes.with_capacity(4)
    frame.push(0x88)
    frame.push(2)
    frame.push_u16_be(1000)
    frame
}

/// Sends a text frame to every peer except `exclude_id`; returns delivery count.
pub fn hub_broadcast_text(mut hub: WsHub, exclude_id: str, text: str) -> i64 with net.Tcp {
    let frame = server_text_frame(text)
    var sent: i64 = 0
    var i: i64 = 0
    while i < hub.peers.len() {
        let p = hub.peers[i]
        if !str.eq(p.id, exclude_id) {
            var sock = net.TcpStream.from_fd(p.fd)
            if sock.write_all(frame) { sent += 1 }
        }
        i += 1
    }
    hub.broadcasts += sent
    sent
}

/// Signals a graceful WebSocket close (1000) to one peer and removes it.
pub fn hub_kick(mut hub: WsHub, id: str) -> bool with net.Tcp {
    let p = hub_find(hub, id)
    if p.fd < 0 { return false }
    var sock = net.TcpStream.from_fd(p.fd)
    let _ = sock.write_all(server_close_frame())
    hub_remove(hub, id)
}

pub fn hub_report_json(hub: WsHub) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("sessions", hub.peers.len())
    jb.kv_i64("max_sessions", hub.max_sessions)
    jb.kv_i64("broadcasts", hub.broadcasts)
    jb.kv_i64("rejects", hub.rejects)
    jb.end_obj()
    jb.finish()
}

fn read_handshake(mut sock: net.TcpStream, timeout_ms: i64) -> str {
    if !sock.poll_readable(timeout_ms) { return "" }
    var rx = Bytes.with_capacity(ws.MAX_HANDSHAKE_BYTES)
    let n = sock.read_into(mut rx, ws.MAX_HANDSHAKE_BYTES)
    if n <= 0 { return "" }
    let all = rx.to_str()
    let end = str.find(all, "\r\n\r\n")
    if end < 0 { return "" }
    str.slice(all, 0, end + 4)
}

/// Serves one accepted TCP connection: handshake -> JWT -> register -> frame loop.
pub fn serve_one(take sock: net.TcpStream, cfg: ws.WsConfig, secret: str, aud: str, now_sec: i64, mut hub: WsHub) -> WsServeStats with net.Tcp {
    var stats = WsServeStats { served: 0, rejected: 0, frames: 0, ok: false }
    let raw = read_handshake(sock, cfg.read_timeout_ms)
    if str.len(raw) == 0 {
        let _ = ws.reject(sock, 400, ws.ERR_BAD_REQUEST)
        hub.rejects += 1
        stats.rejected += 1
        return stats
    }
    let hs = ws.parse_handshake(raw)
    if !hs.ok {
        let _ = ws.reject(sock, hs.status, hs.err)
        hub.rejects += 1
        stats.rejected += 1
        return stats
    }
    let auth = ws.authenticate(hs, secret, aud, now_sec)
    if cfg.require_auth && (!auth.ok || str.len(auth.claims.sub) == 0) {
        let _ = ws.reject(sock, 401, ws.ERR_UNAUTHORIZED)
        hub.rejects += 1
        stats.rejected += 1
        return stats
    }
    var conn = ws.upgrade(take sock, hs, Bytes.new())
    if !conn.is_open() {
        let _ = ws.close_conn(conn)
        hub.rejects += 1
        stats.rejected += 1
        return stats
    }
    let id = str.concat(auth.claims.sub, "") + ":" + str.from_i64(conn.fd())
    if !hub_add(hub, id, conn.fd(), auth.claims.tenant, auth.claims.sub, time.unix_ms()) {
        let _ = ws.close_conn(conn)
        stats.rejected += 1
        return stats
    }
    stats.served += 1
    stats.ok = true

    var i: i64 = 0
    while i < MAX_FRAMES_PER_SESSION {
        var msg = ws.recv_message(conn, cfg.read_timeout_ms)
        let abort = !msg.ok || msg.is_close() || !conn.is_open()
        if msg.is_text() {
            stats.frames += 1
            let doc = JsonDoc.parse(msg.text)
            let extracted = extract.json_i64(doc, "op", 0, 100000)
            let op = str.parse_i64_or(extracted.value, 0)
            let _ = ws.send_json(conn, op, "ack")
            if op == OP_BROADCAST {
                let _ = hub_broadcast_text(hub, id, msg.text)
            }
        } else if msg.is_binary() {
            stats.frames += 1
            let _ = ws.send_binary(conn, msg.data)
        }
        if abort { break }
        i += 1
    }
    let _ = hub_remove(hub, id)
    let _ = ws.close_conn(conn)
    stats
}

/// Bounded single-thread accept loop for integration self-tests and small deployments.
pub fn serve_bounded(take host: str, port: i64, cfg: ws.WsConfig, secret: str, aud: str, max_accepts: i64, now_sec: i64, mut hub: WsHub) -> WsServeStats with net.Tcp {
    var total = WsServeStats { served: 0, rejected: 0, frames: 0, ok: false }
    var listener = net.TcpListener.bind(host, port)
    if !listener.is_valid() { return total }
    total.ok = true
    var n: i64 = 0
    while n < max_accepts {
        let sock = listener.accept()
        if !sock.is_valid() { break }
        let one = serve_one(sock, cfg, secret, aud, now_sec, hub)
        total.served += one.served
        total.rejected += one.rejected
        total.frames += one.frames
        n += 1
    }
    let _ = listener.close()
    total
}
