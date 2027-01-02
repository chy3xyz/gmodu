//! Offline tests for the pure cross-replica fanout delivery state machine.
//! Covers subscription validation, exact tenant+room scoping, fail-closed
//! dispatch, bounded FIFO dedup, removal and payload-free JSON reporting.

use std.str
use std.json.{JsonDoc, validate as json_valid}
use runtime.fanout_driver as fd

fn empty_state() -> fd.FanoutState {
    fd.FanoutState {
        subs: Vec[fd.Subscription].new(),
        seen_ids: StrVec.new(),
        deliveries: Vec[fd.Delivery].new(),
        findings: StrVec.new(),
        dropped: 0,
    }
}

fn make_sub(take tenant: str, take room: str, take peer_id: str) -> fd.Subscription {
    fd.Subscription { tenant: tenant, room: room, peer_id: peer_id }
}

fn assert_finding(s: fd.FanoutState, idx: i64, code: str) {
    let f = s.findings.get(idx)
    assert str.starts_with(f, "fatal|fanout_")
    assert str.contains(f, code)
}

test "constants and empty report match contract" {
    assert fd.MAX_PAYLOAD == 8000
    assert fd.MAX_SEEN == 256
    let s = empty_state()
    let raw = fd.report_json(s)
    assert json_valid(raw)
    let d = JsonDoc.parse(raw)
    assert d.get_i64("subs") == 0
    assert d.get_i64("deliveries") == 0
    assert d.get_i64("seen") == 0
    assert d.get_i64("dropped") == 0
    assert d.get_i64("findings") == 0
    assert d.get_i64("max_payload") == 8000
    assert d.get_i64("max_seen") == 256
}

test "add_sub enforces tenant room whitelist and peer ident rules" {
    var s = empty_state()
    let max_room = str.repeat("Az09_:-", 18) + "AB" // 126 + 2 = 128 bytes
    assert str.len(max_room) == 128
    s = fd.add_sub(s, make_sub("tenant_a", max_room, "peer_1"))
    s = fd.add_sub(s, make_sub("t2", "room:1-A_z", "Peer_2"))
    assert s.subs.len() == 2
    assert s.findings.len() == 0
    assert str.len(s.subs[0].room) == 128
    assert str.eq(s.subs[1].peer_id, "Peer_2")

    let before = s.subs.len()
    s = fd.add_sub(s, make_sub("", "r1", "p_bad"))
    s = fd.add_sub(s, make_sub("t" + str.from_byte(10), "r1", "p_bad"))
    s = fd.add_sub(s, make_sub("t1", "", "p_bad"))
    s = fd.add_sub(s, make_sub("t1", "room with space", "p_bad"))
    s = fd.add_sub(s, make_sub("t1", "room/slash", "p_bad"))
    s = fd.add_sub(s, make_sub("t1", str.repeat("a", 129), "p_bad"))
    s = fd.add_sub(s, make_sub("t1", "r1", ""))
    s = fd.add_sub(s, make_sub("t1", "r1", "9bad"))
    s = fd.add_sub(s, make_sub("t1", "r1", "bad-id"))
    s = fd.add_sub(s, make_sub("t1", "r1", str.repeat("p", 65)))

    assert s.subs.len() == before
    assert s.findings.len() == 10
    assert_finding(s, 0, "invalid_tenant")
    assert_finding(s, 1, "invalid_tenant")
    assert_finding(s, 2, "invalid_room")
    assert_finding(s, 3, "invalid_room")
    assert_finding(s, 5, "invalid_room")
    assert_finding(s, 6, "invalid_peer_id")
    assert_finding(s, 7, "invalid_peer_id")
    assert_finding(s, 9, "invalid_peer_id")
}

test "add_sub rejects duplicate peer_id fail-closed" {
    var s = empty_state()
    s = fd.add_sub(s, make_sub("tenant_a", "room_1", "peer_1"))
    s = fd.add_sub(s, make_sub("tenant_b", "room_2", "peer_1"))
    assert s.subs.len() == 1
    assert s.findings.len() == 1
    assert_finding(s, 0, "duplicate_peer")
    assert str.eq(s.subs[0].tenant, "tenant_a")
    assert str.eq(s.subs[0].room, "room_1")
    assert str.eq(s.subs[0].peer_id, "peer_1")
}

test "remove_sub drops all subscriptions of a peer and is idempotent" {
    // Directly seed two subscriptions for one peer to exercise the "all subs" rule.
    var s = empty_state()
    s.subs.push(make_sub("t1", "r1", "peer_1"))
    s.subs.push(make_sub("t2", "r2", "peer_1"))
    s.subs.push(make_sub("t1", "r1", "peer_2"))

    s = fd.remove_sub(s, "peer_1")
    assert s.subs.len() == 1
    assert str.eq(s.subs[0].peer_id, "peer_2")
    assert s.findings.len() == 0

    // Unknown peer: no change, no finding (documented idempotent choice).
    s = fd.remove_sub(s, "peer_1")
    assert s.subs.len() == 1
    assert s.findings.len() == 0
    assert s.dropped == 0
}

test "dispatch delivers only to exact tenant and room matches" {
    var s = empty_state()
    s = fd.add_sub(s, make_sub("t1", "r1", "p_a"))
    s = fd.add_sub(s, make_sub("t1", "r1", "p_b"))
    s = fd.add_sub(s, make_sub("t1", "r2", "p_c"))
    s = fd.add_sub(s, make_sub("t2", "r1", "p_d"))
    assert s.findings.len() == 0

    s = fd.dispatch(s, "ev_1", "t1", "r1", "hello", 7)
    assert s.deliveries.len() == 2
    assert str.eq(s.deliveries[0].peer_id, "p_a")
    assert str.eq(s.deliveries[0].tenant, "t1")
    assert str.eq(s.deliveries[0].room, "r1")
    assert str.eq(s.deliveries[0].payload, "hello")
    assert s.deliveries[0].seq == 7
    assert str.eq(s.deliveries[1].peer_id, "p_b")
    assert s.dropped == 0
    assert s.findings.len() == 0

    // Tenant mismatch never falls back to broadcasting on room alone.
    s = fd.dispatch(s, "ev_2", "t3", "r1", "x", 8)
    assert s.deliveries.len() == 2
    // Room mismatch never falls back to broadcasting on tenant alone.
    s = fd.dispatch(s, "ev_3", "t1", "r3", "x", 9)
    assert s.deliveries.len() == 2
    assert s.seen_ids.len() == 3
    assert s.dropped == 0
}

test "dispatch fails closed on invalid event input" {
    var s = empty_state()
    s = fd.add_sub(s, make_sub("t1", "r1", "p_a"))

    s = fd.dispatch(s, "", "t1", "r1", "ok", 1)
    s = fd.dispatch(s, "e_tenant", "", "r1", "ok", 1)
    s = fd.dispatch(s, "e_ctrl_tenant", "t" + str.from_byte(127), "r1", "ok", 1)
    s = fd.dispatch(s, "e_room", "t1", "bad/room", "ok", 1)
    s = fd.dispatch(s, "e_seq", "t1", "r1", "ok", -1)
    s = fd.dispatch(s, "e_big", "t1", "r1", str.repeat("x", 8001), 1)
    s = fd.dispatch(s, "e_nl", "t1", "r1", "a\nb", 1)
    s = fd.dispatch(s, "e_tab", "t1", "r1", "a\tb", 1)
    s = fd.dispatch(s, "e_del", "t1", "r1", "a" + str.from_byte(127), 1)
    s = fd.dispatch(s, "e_c1", "t1", "r1", str.from_byte(0xC2) + str.from_byte(0x80), 1)

    assert s.deliveries.len() == 0
    assert s.seen_ids.len() == 0
    assert s.dropped == 10
    assert s.findings.len() == 10
    assert_finding(s, 0, "empty_event_id")
    assert_finding(s, 1, "invalid_tenant")
    assert_finding(s, 3, "invalid_room")
    assert_finding(s, 4, "invalid_seq")
    assert_finding(s, 5, "payload_too_large")
    assert_finding(s, 6, "payload_control_char")

    // Exactly MAX_PAYLOAD bytes is accepted.
    s = fd.dispatch(s, "e_exact", "t1", "r1", str.repeat("y", 8000), 0)
    assert s.deliveries.len() == 1
    assert s.deliveries[0].seq == 0
    assert str.len(s.deliveries[0].payload) == 8000
    assert s.dropped == 10
}

test "dispatch dedups event_id and consumes events without subscribers" {
    var s = empty_state()
    s = fd.add_sub(s, make_sub("t1", "r1", "p_a"))

    s = fd.dispatch(s, "ev_dup", "t1", "r1", "first", 1)
    s = fd.dispatch(s, "ev_dup", "t1", "r1", "second", 2)
    assert s.deliveries.len() == 1
    assert str.eq(s.deliveries[0].payload, "first")
    assert s.seen_ids.len() == 1
    assert s.dropped == 1

    // No matching subscribers: event id still consumed, no drop, no finding.
    s = fd.dispatch(s, "ev_quiet", "t9", "r9", "nobody", 3)
    assert s.deliveries.len() == 1
    assert s.seen_ids.len() == 2
    assert s.dropped == 1
    assert s.findings.len() == 0
    s = fd.dispatch(s, "ev_quiet", "t9", "r9", "nobody", 3)
    assert s.dropped == 2
}

test "seen_ids window is bounded to MAX_SEEN with FIFO eviction" {
    var s = empty_state()
    var i: i64 = 0
    while i < fd.MAX_SEEN + 44 {
        s = fd.dispatch(s, "ev_" + str.from_i64(i), "t1", "r9", "m", i)
        i += 1
    }
    assert s.seen_ids.len() == fd.MAX_SEEN
    assert str.eq(s.seen_ids[0], "ev_44")
    assert str.eq(s.seen_ids[fd.MAX_SEEN - 1], "ev_299")
    assert s.deliveries.len() == 0
    assert s.dropped == 0
    assert s.findings.len() == 0

    // Evicted id is no longer deduped; one dispatch evicts the next oldest.
    s = fd.dispatch(s, "ev_0", "t1", "r9", "m", 0)
    assert s.dropped == 0
    assert str.eq(s.seen_ids[0], "ev_45")
    assert str.eq(s.seen_ids[fd.MAX_SEEN - 1], "ev_0")
    s = fd.dispatch(s, "ev_44", "t1", "r9", "m", 0)
    assert s.dropped == 0
    assert str.eq(s.seen_ids[0], "ev_46")
    // A still-retained id is deduped.
    s = fd.dispatch(s, "ev_299", "t1", "r9", "m", 0)
    assert s.dropped == 1
    assert s.seen_ids.len() == fd.MAX_SEEN
}

test "report_json is deterministic and never leaks payload body" {
    var s = empty_state()
    s = fd.add_sub(s, make_sub("t1", "r1", "p_a"))
    s = fd.dispatch(s, "ev_secret", "t1", "r1", "TOP_SECRET_PAYLOAD_BODY", 3)
    s = fd.dispatch(s, "ev_secret", "t1", "r1", "TOP_SECRET_PAYLOAD_BODY", 4)
    s = fd.dispatch(s, "", "t1", "r1", "TOP_SECRET_PAYLOAD_BODY", 5)

    let raw = fd.report_json(s)
    assert json_valid(raw)
    assert str.eq(raw, fd.report_json(s))
    assert !str.contains(raw, "TOP_SECRET_PAYLOAD_BODY")
    let d = JsonDoc.parse(raw)
    assert d.get_i64("subs") == 1
    assert d.get_i64("deliveries") == 1
    assert d.get_i64("seen") == 1
    assert d.get_i64("dropped") == 2
    assert d.get_i64("findings") == 1
    assert str.contains(raw, "\"subs\":1")
    assert str.contains(raw, "\"dropped\":2")
}
