//! Raft RPC codec, dispatch, heartbeat scheduling and TCP failure-path tests.

use std.str
use runtime.raft
use runtime.raft_transport

fn copy_str(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s))
    sb.push_str(s)
    sb.finish()
}

fn make_rpc(kind: str, term: i64, from: str, to: str, payload: str) -> raft_transport.RaftRpc {
    raft_transport.RaftRpc {
        kind: copy_str(kind),
        term: term,
        from: copy_str(from),
        to: copy_str(to),
        payload: copy_str(payload),
        accepted: false,
        valid: true,
    }
}

fn make_peers(names: StrVec) -> StrVec {
    var out = StrVec.new()
    var i: i64 = 0
    while i < names.len() {
        out.push(names.get(i))
        i += 1
    }
    out
}

fn zero_stats() -> raft_transport.TransportStats {
    raft_transport.TransportStats { sent: 0, received: 0, rejected: 0, heartbeats: 0 }
}

test "encode_rpc and decode_rpc round-trip with stable field order and reject invalid" {
    let req = make_rpc(raft_transport.RPC_VOTE, 3, "n1", "n2", "term=3")
    let wire = raft_transport.encode_rpc(req)
    assert str.eq(wire, "{\"kind\":\"request_vote\",\"term\":3,\"from\":\"n1\",\"to\":\"n2\",\"payload\":\"term=3\",\"accepted\":false,\"valid\":true}")
    let back = raft_transport.decode_rpc(wire)
    assert back.valid
    assert str.eq(back.kind, raft_transport.RPC_VOTE)
    assert back.term == 3
    assert str.eq(back.from, "n1")
    assert str.eq(back.to, "n2")
    assert str.eq(back.payload, "term=3")
    assert !back.accepted

    let resp = raft_transport.RaftRpc {
        kind: raft_transport.RPC_HEARTBEAT,
        term: 5,
        from: "n2",
        to: "n1",
        payload: raft_transport.RPC_OK,
        accepted: true,
        valid: true,
    }
    let rb = raft_transport.decode_rpc(raft_transport.encode_rpc(resp))
    assert rb.valid && rb.accepted && rb.term == 5
    assert str.eq(rb.payload, raft_transport.RPC_OK)

    let bad_kind = raft_transport.RaftRpc {
        kind: "unknown", term: 1, from: "a", to: "b",
        payload: "", accepted: false, valid: true,
    }
    assert str.eq(raft_transport.encode_rpc(bad_kind), "")
    let bad_term = make_rpc(raft_transport.RPC_VOTE, -1, "a", "b", "")
    assert str.eq(raft_transport.encode_rpc(bad_term), "")

    let d1 = raft_transport.decode_rpc("not json")
    assert !d1.valid && str.eq(d1.kind, raft_transport.RPC_ERR_INVALID)
    assert !raft_transport.decode_rpc("{\"kind\":\"request_vote\",\"term\":1,\"from\":\"n1\"}").valid
    assert !raft_transport.decode_rpc("{\"kind\":\"bogus\",\"term\":1,\"from\":\"n1\",\"to\":\"n2\"}").valid
    assert !raft_transport.decode_rpc("{\"kind\":\"request_vote\",\"term\":-1,\"from\":\"n1\",\"to\":\"n2\"}").valid
    assert !raft_transport.decode_rpc("{\"kind\":\"request_vote\",\"term\":\"1\",\"from\":\"n1\",\"to\":\"n2\"}").valid
    assert !raft_transport.decode_rpc("{\"kind\":\"request_vote\",\"term\":1,\"from\":\"\",\"to\":\"n2\"}").valid
}

test "handle_rpc grants votes and rejects duplicate votes for another candidate" {
    var peers = StrVec.new()
    peers.push("n1")
    peers.push("n3")
    var node = raft.RaftNode.new("n2", peers)
    var st = zero_stats()

    let r1 = raft_transport.handle_rpc_with_stats(node, make_rpc(raft_transport.RPC_VOTE, 1, "n1", "n2", ""), 1000, st)
    assert r1.valid && r1.accepted
    assert str.eq(r1.kind, raft_transport.RPC_VOTE)
    assert str.eq(r1.payload, raft_transport.RPC_OK)
    assert r1.term == 1
    assert str.eq(r1.from, "n2")
    assert str.eq(r1.to, "n1")
    assert st.received == 1 && st.rejected == 0

    // Repeating the same candidate in the same term is idempotent.
    let r2 = raft_transport.handle_rpc_with_stats(node, make_rpc(raft_transport.RPC_VOTE, 1, "n1", "n2", ""), 1010, st)
    assert r2.valid && r2.accepted
    assert st.received == 2 && st.rejected == 0

    // A different candidate in the same term, and a stale term, are denied.
    let r3 = raft_transport.handle_rpc_with_stats(node, make_rpc(raft_transport.RPC_VOTE, 1, "n3", "n2", ""), 1020, st)
    assert r3.valid && !r3.accepted
    assert str.eq(r3.payload, raft_transport.RPC_DENIED)
    assert st.rejected == 1
    let r4 = raft_transport.handle_rpc_with_stats(node, make_rpc(raft_transport.RPC_VOTE, 0, "n3", "n2", ""), 1030, st)
    assert !r4.accepted && st.rejected == 2

    // Higher term clears the earlier vote and grants the new candidate.
    let r5 = raft_transport.handle_rpc_with_stats(node, make_rpc(raft_transport.RPC_VOTE, 2, "n3", "n2", ""), 1040, st)
    assert r5.valid && r5.accepted && r5.term == 2
    assert st.received == 5 && st.rejected == 2
    assert str.contains(raft_transport.stats_json(st), "\"received\":5")
    assert str.contains(raft_transport.stats_json(st), "\"rejected\":2")

    var bad = make_rpc(raft_transport.RPC_VOTE, 2, "n3", "n2", "")
    bad.valid = false
    let r6 = raft_transport.handle_rpc_with_stats(node, bad, 1050, st)
    assert !r6.valid && str.eq(r6.kind, raft_transport.RPC_ERR_INVALID)
    assert st.rejected == 3
    assert st.received == 5
}

test "handle_rpc dispatches append, heartbeat and snapshot with higher term step_down" {
    var solo = StrVec.new()
    var leader = raft.RaftNode.new("n1", solo)
    assert leader.start_election()
    assert str.eq(leader.role, raft.ROLE_LEADER)

    let a1 = raft_transport.handle_rpc(leader, make_rpc(raft_transport.RPC_APPEND, 1, "n2", "n1", "set:k=1"), 1000)
    assert a1.valid && a1.accepted && a1.term == 1
    assert str.eq(a1.payload, raft_transport.RPC_OK)
    assert leader.log.len() == 1
    assert str.eq(leader.log[0].cmd, "set:k=1")

    let hb = raft_transport.handle_rpc(leader, make_rpc(raft_transport.RPC_HEARTBEAT, 2, "n2", "n1", ""), 1100)
    assert hb.valid && hb.accepted && hb.term == 2
    assert str.eq(leader.role, raft.ROLE_FOLLOWER)
    assert str.eq(leader.voted_for, "")

    // Stale AppendEntries is denied; current-term append works for a follower.
    let stale = raft_transport.handle_rpc(leader, make_rpc(raft_transport.RPC_APPEND, 1, "n2", "n1", "stale"), 1200)
    assert stale.valid && !stale.accepted && stale.term == 2
    assert leader.log.len() == 1
    let a2 = raft_transport.handle_rpc(leader, make_rpc(raft_transport.RPC_APPEND, 2, "n2", "n1", "set:k=2"), 1300)
    assert a2.valid && a2.accepted
    assert leader.log.len() == 2
    assert leader.log[1].index == 2
    assert str.eq(leader.log[1].cmd, "set:k=2")

    // Snapshot marker is accepted only for a strictly higher term; no db write.
    let snap = raft_transport.handle_rpc(leader, make_rpc(raft_transport.RPC_SNAPSHOT, 3, "n2", "n1", "snap:2"), 1400)
    assert snap.valid && snap.accepted && snap.term == 3
    let snap_again = raft_transport.handle_rpc(leader, make_rpc(raft_transport.RPC_SNAPSHOT, 3, "n2", "n1", "snap:2"), 1500)
    assert snap_again.valid && !snap_again.accepted
    assert str.eq(snap_again.payload, raft_transport.RPC_DENIED)
    assert str.eq(leader.role, raft.ROLE_FOLLOWER)
}

test "heartbeat_tick honors interval and leader-only emission" {
    var peers = StrVec.new()
    peers.push("n2")
    peers.push("n3")
    var leader = raft.RaftNode.new("n1", peers)
    assert !leader.start_election()
    assert leader.grant_vote(1, "n1")
    assert str.eq(leader.role, raft.ROLE_LEADER)

    let early = raft_transport.heartbeat_tick(leader, peers, 1050, 100, 1000)
    assert !early.due && early.targets.len() == 0 && early.term == 1
    let due = raft_transport.heartbeat_tick(leader, peers, 1100, 100, 1000)
    assert due.due && due.term == 1
    assert due.targets.len() == 2
    assert str.eq(due.targets.get(0), "n2")
    assert str.eq(due.targets.get(1), "n3")
    assert !raft_transport.heartbeat_tick(leader, peers, 900, 100, 1000).due
    assert !raft_transport.heartbeat_tick(leader, peers, 5000, 0, 1000).due

    // A follower or candidate never emits heartbeats.
    assert leader.step_down(2)
    assert !raft_transport.heartbeat_tick(leader, peers, 5000, 100, 1000).due
    assert !leader.start_election()
    assert str.eq(leader.role, raft.ROLE_CANDIDATE)
    let cand = raft_transport.heartbeat_tick(leader, peers, 5000, 100, 1000)
    assert !cand.due && cand.targets.len() == 0 && cand.term == 3
}

test "send_rpc to refused local port fails gracefully without panicking" {
    let req = make_rpc(raft_transport.RPC_VOTE, 1, "n1", "n2", "")
    let r1 = raft_transport.send_rpc("127.0.0.1", 1, req, 200)
    assert !r1.valid && !r1.accepted
    assert str.eq(r1.kind, raft_transport.RPC_ERR_INVALID)

    let r2 = raft_transport.send_rpc("127.0.0.1", 0, req, 200)
    assert !r2.valid && !r2.accepted

    let bad = make_rpc("bogus", 1, "n1", "n2", "")
    let r3 = raft_transport.send_rpc("127.0.0.1", 1, bad, 200)
    assert !r3.valid && !r3.accepted
}

test "stats_json emits stable counters and heartbeat accounting" {
    let st = raft_transport.TransportStats { sent: 4, received: 3, rejected: 1, heartbeats: 2 }
    assert str.eq(raft_transport.stats_json(st), "{\"sent\":4,\"received\":3,\"rejected\":1,\"heartbeats\":2}")
}
