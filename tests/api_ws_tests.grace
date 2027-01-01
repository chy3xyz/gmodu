// Offline WebSocket handshake, JWT authentication and hub registry tests.

use std.str
use std.json.{JsonDoc, validate as json_valid}
use api.jwt
use api.ws
use api.ws_hub

const KEY = "dGhlIHNhbXBsZSBub25jZQ=="

fn valid_upgrade(take query: str, take extra_hdr: str) -> str {
    "GET /ws" + query + " HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + KEY + "\r\nSec-WebSocket-Version: 13\r\n" + extra_hdr + "\r\n"
}

test "ws version accepts short numeric tokens only" {
    assert ws.valid_version("3")
    assert ws.valid_version("1.2")
    assert !ws.valid_version("")
    assert !ws.valid_version("3;DROP")
    assert !ws.valid_version("123456789")
}

test "parse_handshake extracts version, path and query token" {
    let hs = ws.parse_handshake(valid_upgrade("?v=3&token=abc.def.ghi", ""))
    assert hs.ok && hs.status == 101
    assert str.eq(hs.path, "/ws")
    assert str.eq(hs.version, "3")
    assert str.eq(hs.token, "abc.def.ghi")
    assert str.eq(hs.key, KEY)

    let bearer = ws.parse_handshake(valid_upgrade("?v=2", "Authorization: Bearer tok-123\r\n"))
    assert bearer.ok && str.eq(bearer.version, "2")
    assert str.eq(bearer.token, "tok-123")
}

test "parse_handshake fails closed on malformed upgrade" {
    assert ws.parse_handshake("").status == 400
    assert ws.parse_handshake("POST /ws HTTP/1.1\r\nUpgrade: websocket\r\n\r\n").status == 400
    assert ws.parse_handshake(valid_upgrade("?v=bad", "")).status == 400
    let nokey = "GET /ws?v=3 HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n"
    assert ws.parse_handshake(nokey).err == ws.ERR_MISSING_KEY
    let raw = "GET /ws?v=3 HTTP/1.1\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + KEY + "\r\nSec-WebSocket-Version: 13\r\n\r\n"
    assert ws.parse_handshake(raw).status == 400
}

test "authenticate verifies HS256 JWT and rejects wrong audience" {
    let secret = "gmodu-ws-test-secret-0123456789abcdef"
    let now: i64 = 1700000000
    let tok = jwt.sign(secret, "u-1", "t-9", "member", "", "im", 60, now)
    let hs = ws.parse_handshake(valid_upgrade("?v=3&token=" + tok, ""))
    assert hs.ok
    let ok = ws.authenticate(hs, secret, "im", now)
    assert ok.ok && str.eq(ok.claims.sub, "u-1") && str.eq(ok.claims.tenant, "t-9")
    let wrong = ws.authenticate(hs, secret, "ops", now)
    assert !wrong.ok

    let bad = ws.parse_handshake(valid_upgrade("?v=3&token=not-a-jwt", ""))
    assert !ws.authenticate(bad, secret, "im", now).ok
}

test "ws config normalizes bounds and enforces auth flag" {
    let cfg = ws.config(0, 0, 0, true)
    assert cfg.read_timeout_ms == ws.DEFAULT_READ_TIMEOUT_MS
    assert cfg.max_sessions == ws.DEFAULT_MAX_SESSIONS
    assert cfg.max_msg_bytes == ws.DEFAULT_MAX_MSG_BYTES
    assert cfg.require_auth
    let tight = ws.config(500, 4, 1024, false)
    assert tight.read_timeout_ms == 500 && tight.max_sessions == 4
}

test "hub registers, scopes by tenant, rejects duplicates and removes" {
    var hub = ws_hub.hub_new(2)
    assert ws_hub.hub_size(hub) == 0
    assert ws_hub.hub_add(hub, "u1:3", 3, "t1", "u1", 1000)
    assert ws_hub.hub_add(hub, "u2:4", 4, "t1", "u2", 1001)
    assert ws_hub.hub_size(hub) == 2
    assert !ws_hub.hub_add(hub, "u3:5", 5, "t2", "u3", 1002)
    assert !ws_hub.hub_add(hub, "u1:3", 6, "t1", "u1", 1003)
    assert hub.rejects == 2

    let found = ws_hub.hub_find(hub, "u2:4")
    assert found.fd == 4 && str.eq(found.tenant, "t1")
    let tenants = ws_hub.hub_tenants(hub)
    assert tenants.len() == 1 && str.eq(tenants.get(0), "t1")

    assert ws_hub.hub_remove(hub, "u1:3")
    assert ws_hub.hub_size(hub) == 1
    assert !ws_hub.hub_remove(hub, "missing")
    let rep = ws_hub.hub_report_json(hub)
    assert json_valid(rep)
    let doc = JsonDoc.parse(rep)
    assert str.contains(rep, "\"sessions\":1")
}
