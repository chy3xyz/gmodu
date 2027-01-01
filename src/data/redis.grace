//! Bounded RESP2 Redis client and pipeline over `std.net.TcpStream`.
//!
//! Implements a 4 KiB-chunked RESP2 encoder/decoder and a fail-closed client
//! with an explicit pipeline cap (bounded backpressure, never silently grows).
//! All socket operations are fail-closed: `connect` returns `fd = -1` with
//! `errors = 1` instead of panicking, and every I/O error is counted in
//! `RedisClient.errors`.

use std.str
use std.net

pub const READ_BUF_CAP: i64 = 4096
pub const MAX_FRAME_READS: i64 = 64
pub const DEFAULT_PIPELINE_CAP: i64 = 64

const BAD_INT: i64 = -999999999999999999

/// RESP2 frame kinds: "simple", "error", "integer", "bulk", "array".
/// For "array", `value` is the declared element count; `$-1` null bulk maps
/// to kind "bulk" with an empty value.
pub struct RespFrame {
    pub kind: str,
    pub value: str,
    pub valid: bool,
}

pub struct RedisClient {
    pub fd: i64,
    pub addr: str,
    pub timeout_ms: i64,
    pub pipeline_cap: i64,
    pub requests: i64,
    pub errors: i64,
}

/// Strict decimal parser for `[start..end)`; returns `BAD_INT` on any
/// malformed or overflowing input.
fn parse_dec(s: str, start: i64, end: i64) -> i64 {
    if start >= end { return BAD_INT }
    var i = start
    var neg = false
    if str.byte_at(s, i) == 45 { neg = true; i += 1 }
    if i >= end { return BAD_INT }
    var v: i64 = 0
    while i < end {
        let c = str.byte_at(s, i)
        if c < 48 || c > 57 { return BAD_INT }
        if v > 100000000000000000 { return BAD_INT }
        v = v * 10 + (c - 48)
        i += 1
    }
    if neg { return -v }
    v
}

/// Returns bytes consumed by the first complete RESP2 frame in `data`,
/// `0` when more bytes may complete it, `-1` when the frame is malformed.
fn frame_len(data: str) -> i64 {
    let n = str.len(data)
    if n == 0 { return 0 }
    let crlf = str.find(data, "\r\n")
    if crlf < 0 { return 0 }
    let tag = str.byte_at(data, 0)
    if tag == 43 || tag == 45 || tag == 58 { return crlf + 2 }
    if tag == 42 {
        let count = parse_dec(data, 1, crlf)
        if count == BAD_INT || count < -1 { return -1 }
        return crlf + 2
    }
    if tag == 36 {
        let len = parse_dec(data, 1, crlf)
        if len == BAD_INT || len < -1 { return -1 }
        if len == -1 { return crlf + 2 }
        let body_start = crlf + 2
        let total = body_start + len + 2
        if n < total { return 0 }
        if str.byte_at(data, body_start + len) != 13 || str.byte_at(data, body_start + len + 1) != 10 {
            return -1
        }
        return total
    }
    -1
}

/// Encodes `args` as a RESP2 array command (`*N\r\n$len\r\narg\r\n...`).
/// Returns `""` for an empty argument list.
pub fn encode_command(args: StrVec) -> str {
    let argc = args.len()
    if argc == 0 { return "" }
    var sb = StringBuilder.new()
    sb.push_str("*")
    sb.push_i64(argc)
    sb.push_str("\r\n")
    var i: i64 = 0
    while i < argc {
        let arg = args.get(i)
        sb.push_str("$")
        sb.push_i64(str.len(arg))
        sb.push_str("\r\n")
        sb.push_str(arg)
        sb.push_str("\r\n")
        i += 1
    }
    sb.finish()
}

/// Decodes one RESP2 frame (header line plus bulk body when present).
/// Malformed or truncated input yields `valid = false` with empty kind/value.
pub fn decode_frame(data: str) -> RespFrame {
    let fl = frame_len(data)
    if fl <= 0 { return RespFrame { kind: "", value: "", valid: false } }
    let crlf = str.find(data, "\r\n")
    let tag = str.byte_at(data, 0)
    var hb = StringBuilder.new()
    hb.push_slice(data, 1, crlf)
    let head = hb.finish()

    if tag == 43 { return RespFrame { kind: "simple", value: head, valid: true } }
    if tag == 45 { return RespFrame { kind: "error", value: head, valid: true } }
    if tag == 58 {
        let v = parse_dec(data, 1, crlf)
        if v == BAD_INT { return RespFrame { kind: "", value: "", valid: false } }
        return RespFrame { kind: "integer", value: str.from_i64(v), valid: true }
    }
    if tag == 42 { return RespFrame { kind: "array", value: head, valid: true } }
    if str.eq(head, "-1") { return RespFrame { kind: "bulk", value: "", valid: true } }
    let len = parse_dec(data, 1, crlf)
    var bb = StringBuilder.new()
    bb.push_slice(data, crlf + 2, crlf + 2 + len)
    RespFrame { kind: "bulk", value: bb.finish(), valid: true }
}

impl RedisClient {
    /// Connects to `"host:port"` with `timeout_ms` millisecond timeout.
    /// Invalid addresses or refused connections yield `fd = -1`, `errors = 1`.
    pub fn connect(take addr: str, timeout_ms: i64) -> RedisClient with net.Tcp {
        let colon = str.rfind(addr, ":")
        if colon <= 0 || colon >= str.len(addr) - 1 {
            return RedisClient {
                fd: -1, addr: addr, timeout_ms: timeout_ms,
                pipeline_cap: DEFAULT_PIPELINE_CAP, requests: 0, errors: 1,
            }
        }
        var hb = StringBuilder.new()
        hb.push_slice(addr, 0, colon)
        let host = hb.finish()
        var pb = StringBuilder.new()
        pb.push_slice(addr, colon + 1, str.len(addr))
        let port = str.parse_i64_or(pb.finish(), -1)
        if port <= 0 || port > 65535 {
            return RedisClient {
                fd: -1, addr: addr, timeout_ms: timeout_ms,
                pipeline_cap: DEFAULT_PIPELINE_CAP, requests: 0, errors: 1,
            }
        }
        let stream = net.TcpStream.connect_timeout(host, port, timeout_ms)
        var fd = stream.fd
        if fd >= 0 {
            stream.set_timeout_ms(timeout_ms)
        } else {
            fd = -1
        }
        var err: i64 = 0
        if fd < 0 { err = 1 }
        RedisClient {
            fd: fd, addr: addr, timeout_ms: timeout_ms,
            pipeline_cap: DEFAULT_PIPELINE_CAP, requests: 0, errors: err,
        }
    }

    pub fn is_connected(self) -> bool {
        self.fd >= 0
    }
}

/// Connects to `"host:port"` with `timeout_ms` millisecond timeout.
/// Module-level alias for `RedisClient.connect`; never panics.
pub fn connect(take addr: str, timeout_ms: i64) -> RedisClient with net.Tcp {
    RedisClient.connect(take addr, timeout_ms)
}

impl RedisClient {

    /// Reads chunks of at most `READ_BUF_CAP` bytes into `buf` until one
    /// complete frame is present; returns consumed bytes, or `-1` on error.
    fn read_frame_bytes(mut self, mut buf: Bytes) -> i64 with net.Tcp {
        var reads: i64 = 0
        while reads < MAX_FRAME_READS {
            let fl = frame_len(buf.to_str())
            if fl < 0 { return -1 }
            if fl > 0 { return fl }
            let n = net.fd_read_into(self.fd, mut buf, READ_BUF_CAP)
            if n <= 0 { return -1 }
            reads += 1
        }
        -1
    }

    /// Sends one encoded command and reads one response frame. Error frames
    /// and I/O failures increment `errors` and return `""`.
    pub fn command(mut self, args: StrVec) -> str with net.Tcp {
        if !self.is_connected() { self.errors += 1; return "" }
        let payload = encode_command(args)
        if str.len(payload) == 0 { self.errors += 1; return "" }
        let out = Bytes.from_str(payload)
        if net.fd_write_all(self.fd, out, 0, out.len()) != out.len() {
            self.errors += 1
            return ""
        }
        self.requests += 1
        var buf = Bytes.new()
        let fl = self.read_frame_bytes(mut buf)
        if fl <= 0 { self.errors += 1; return "" }
        let frame = decode_frame(buf.to_str())
        if !frame.valid || str.eq(frame.kind, "error") {
            self.errors += 1
            return ""
        }
        frame.value
    }

    pub fn ping(mut self) -> bool with net.Tcp {
        var args = StrVec.new()
        args.push("PING")
        str.eq(self.command(args), "PONG")
    }

    pub fn get(mut self, take key: str) -> str with net.Tcp {
        var args = StrVec.new()
        args.push("GET")
        args.push(key)
        self.command(args)
    }

    pub fn set(mut self, take key: str, take value: str) -> bool with net.Tcp {
        var args = StrVec.new()
        args.push("SET")
        args.push(key)
        args.push(value)
        str.eq(self.command(args), "OK")
    }

    pub fn del(mut self, take key: str) -> bool with net.Tcp {
        var args = StrVec.new()
        args.push("DEL")
        args.push(key)
        str.parse_i64_or(self.command(args), 0) > 0
    }

    pub fn incr(mut self, take key: str) -> i64 with net.Tcp {
        var args = StrVec.new()
        args.push("INCR")
        args.push(key)
        str.parse_i64_or(self.command(args), 0)
    }

    /// Sends at most `pipeline_cap` commands as a single write and collects
    /// their responses in order. Oversized batches are rejected up front with
    /// `errors++` and zero socket I/O (bounded backpressure).
    pub fn pipeline(mut self, cmds: Vec[StrVec]) -> StrVec with net.Tcp {
        var out = StrVec.new()
        let count = cmds.len()
        if !self.is_connected() || self.pipeline_cap <= 0 || count > self.pipeline_cap {
            self.errors += 1
            return out
        }
        var wire = StringBuilder.new()
        var i: i64 = 0
        while i < count {
            let encoded = encode_command(cmds[i])
            if str.len(encoded) == 0 { self.errors += 1; return out }
            wire.push_str(encoded)
            i += 1
        }
        let bytes = Bytes.from_str(wire.finish())
        if net.fd_write_all(self.fd, bytes, 0, bytes.len()) != bytes.len() {
            self.errors += 1
            return out
        }
        self.requests += count
        var buf = Bytes.new()
        var j: i64 = 0
        while j < count {
            let fl = self.read_frame_bytes(mut buf)
            if fl <= 0 { self.errors += 1; return out }
            let frame = decode_frame(buf.to_str())
            if !frame.valid { self.errors += 1; return out }
            if str.eq(frame.kind, "error") {
                self.errors += 1
                out.push("")
            } else {
                out.push(frame.value)
            }
            buf.shift_front(fl)
            j += 1
        }
        out
    }

    pub fn close(mut self) with net.Tcp {
        if self.fd >= 0 {
            net.fd_close(self.fd)
            self.fd = -1
        }
    }
}
