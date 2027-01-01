//! RFC 6455 WebSocket upgrade, JWT authentication and bounded session I/O.
//!
//! Follows the OpenIM handshake shape (`?v=<version>&token=<jwt>` with a
//! `Sec-WebSocket-Key` upgrade), but stays fail-closed: malformed requests,
//! unsupported versions, invalid keys and failed authentication receive an
//! HTTP error before any WebSocket frame is accepted. Sessions remain
//! single-threaded (`EventLoop` / `poll_readable`) so gmodu's `workers(1)`
//! static-slot guardrail stays intact.

use std.str
use std.ws
use std.net
use std.url
use std.enc
use std.json.{JsonBuilder}
use api.jwt

pub const WS_VERSION: str = "13"
pub const MAX_HANDSHAKE_BYTES: i64 = 8192
pub const DEFAULT_READ_TIMEOUT_MS: i64 = 30000
pub const DEFAULT_MAX_SESSIONS: i64 = 256
pub const DEFAULT_MAX_MSG_BYTES: i64 = 65536

pub const ERR_BAD_REQUEST: str = "ws_bad_request"
pub const ERR_BAD_VERSION: str = "ws_bad_version"
pub const ERR_MISSING_KEY: str = "ws_missing_key"
pub const ERR_UNAUTHORIZED: str = "ws_unauthorized"

pub struct WsConfig {
    pub read_timeout_ms: i64,
    pub max_sessions: i64,
    pub max_msg_bytes: i64,
    pub require_auth: bool,
}

pub fn config(read_timeout_ms: i64, max_sessions: i64, max_msg_bytes: i64, require_auth: bool) -> WsConfig {
    let t = if read_timeout_ms < 1 { DEFAULT_READ_TIMEOUT_MS } else { read_timeout_ms }
    let s = if max_sessions < 1 { DEFAULT_MAX_SESSIONS } else { max_sessions }
    let m = if max_msg_bytes < 1 { DEFAULT_MAX_MSG_BYTES } else { max_msg_bytes }
    WsConfig { read_timeout_ms: t, max_sessions: s, max_msg_bytes: m, require_auth: require_auth }
}

pub struct WsHandshake {
    pub ok: bool,
    pub status: i64,
    pub err: str,
    pub path: str,
    pub version: str,
    pub token: str,
    pub key: str,
}

fn failed_handshake(status: i64, take reason: str) -> WsHandshake {
    WsHandshake { ok: false, status: status, err: reason, path: "", version: "", token: "", key: "" }
}

/// Restricts `?v=` to a short ASCII digit/dot token (e.g. OpenIM `3`).
pub fn valid_version(v: str) -> bool {
    let n = str.len(v)
    if n <= 0 || n > 8 { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(v, i)
        if !((c >= 48 && c <= 57) || c == 46) { return false }
        i += 1
    }
    true
}

/// Parses and validates an HTTP/1.1 WebSocket upgrade request.
pub fn parse_handshake(take raw: str) -> WsHandshake {
    if str.len(raw) <= 0 || str.len(raw) > MAX_HANDSHAKE_BYTES {
        return failed_handshake(400, ERR_BAD_REQUEST)
    }
    let lines = str.split(raw, "\r\n")
    if lines.len() < 4 { return failed_handshake(400, ERR_BAD_REQUEST) }
    let head = lines.get(0)
    if !str.starts_with(head, "GET ") || !str.ends_with(head, " HTTP/1.1") {
        return failed_handshake(400, ERR_BAD_REQUEST)
    }
    let target = str.slice(head, 4, str.len(head) - 9)
    var path = target
    var query = ""
    let qpos = str.find(target, "?")
    if qpos >= 0 {
        path = str.slice(target, 0, qpos)
        query = str.slice(target, qpos + 1, str.len(target))
    }
    if str.len(path) <= 0 || str.len(path) > 256 { return failed_handshake(400, ERR_BAD_REQUEST) }

    var version = ""
    var token = ""
    if str.len(query) > 0 {
        let pairs = str.split(query, "&")
        var i: i64 = 0
        while i < pairs.len() {
            let kv = str.split(pairs.get(i), "=")
            if kv.len() >= 2 {
                let k = kv.get(0)
                let v = url.form_decode(kv.get(1))
                if str.eq(k, "v") { version = v }
                else if str.eq(k, "token") { token = v }
            }
            i += 1
        }
    }
    if !valid_version(version) { return failed_handshake(400, ERR_BAD_VERSION) }

    var key = ""
    var upgrade = ""
    var connection = ""
    var ws_version = ""
    var auth_header = ""
    var i: i64 = 1
    while i < lines.len() {
        let line = lines.get(i)
        let colon = str.find(line, ":")
        if colon > 0 {
            let name = str.to_lower(str.trim(str.slice(line, 0, colon)))
            let val = str.trim(str.slice(line, colon + 1, str.len(line)))
            if str.eq(name, "sec-websocket-key") { key = val }
            else if str.eq(name, "upgrade") { upgrade = str.to_lower(val) }
            else if str.eq(name, "connection") { connection = str.to_lower(val) }
            else if str.eq(name, "sec-websocket-version") { ws_version = val }
            else if str.eq(name, "authorization") { auth_header = val }
        }
        i += 1
    }
    if !str.eq(upgrade, "websocket") || !str.contains(connection, "upgrade") {
        return failed_handshake(400, ERR_BAD_REQUEST)
    }
    if !str.eq(ws_version, WS_VERSION) || str.len(key) != 24 {
        return failed_handshake(400, ERR_MISSING_KEY)
    }
    if str.len(token) == 0 && str.starts_with(auth_header, "Bearer ") {
        token = str.slice(auth_header, 7, str.len(auth_header))
    }
    WsHandshake { ok: true, status: 101, err: "", path: path, version: version, token: token, key: key }
}

/// Verifies the handshake JWT and returns claims on success.
pub fn authenticate(hs: WsHandshake, secret: str, expected_aud: str, now_sec: i64) -> jwt.VerifyResult {
    if !hs.ok { return jwt.VerifyResult { ok: false, err: ERR_BAD_REQUEST, claims: jwt.Claims { sub: "", tenant: "", roles: "", permissions: "", aud: "", exp: 0, iat: 0 } } }
    jwt.verify(hs.token, secret, expected_aud, now_sec)
}

/// Completes the RFC 6455 upgrade on an accepted TCP socket.
pub fn upgrade(take sock: net.TcpStream, hs: WsHandshake, rx_initial: Bytes) -> ws.WsConn with net.Tcp {
    if !hs.ok || !sock.is_valid() {
        let _ = sock.close()
        return ws.accept_tcp(sock, "", Bytes.new())
    }
    var conn = ws.accept_tcp(sock, hs.key, rx_initial)
    if conn.is_open() {
        conn.tcp.set_timeout_ms(DEFAULT_READ_TIMEOUT_MS)
        conn.max_msg_bytes = DEFAULT_MAX_MSG_BYTES
    }
    conn
}

/// Sends a fail-closed HTTP error and closes the socket.
pub fn reject(mut sock: net.TcpStream, status: i64, take reason: str) -> bool with net.Tcp {
    if !sock.is_valid() { return false }
    let body = "{\"error\":\"" + reason + "\"}"
    var sb = StringBuilder.new()
    sb.push_str("HTTP/1.1 ")
    sb.push_str(str.from_i64(status))
    sb.push_str(" Rejected\r\nContent-Type: application/json\r\nContent-Length: ")
    sb.push_str(str.from_i64(str.len(body)))
    sb.push_str("\r\nConnection: close\r\n\r\n")
    sb.push_str(body)
    let ok = sock.write_all(Bytes.from_str(sb.finish()))
    sock.close()
    ok
}

/// Reads the next frame within `timeout_ms` using socket readability polling.
pub fn recv_message(mut conn: ws.WsConn, timeout_ms: i64) -> ws.WsMessage with net.Tcp {
    if !conn.is_open() || !conn.tcp.poll_readable(timeout_ms) {
        return ws.WsMessage { kind: 8, text: "", data: Bytes.new(), close_code: 1001, ok: false }
    }
    conn.recv()
}

pub fn send_text(mut conn: ws.WsConn, take text: str) -> bool with net.Tcp {
    conn.send_text(text)
}

pub fn send_binary(mut conn: ws.WsConn, mut data: Bytes) -> bool with net.Tcp {
    conn.send_binary(data)
}

pub fn send_json(mut conn: ws.WsConn, op: i64, take payload: str) -> bool with net.Tcp {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("op", op)
    jb.kv_str("payload", payload)
    jb.end_obj()
    conn.send_text(jb.finish())
}

pub fn close_conn(mut conn: ws.WsConn) with net.Tcp {
    if conn.is_open() { conn.close() }
}
