//! Deterministic multi-node Raft coordinator tests: election staggering,
//! voting/quorum, heartbeat split-brain protection and snapshot catch-up.

use std.str
use runtime.raft_cluster
use runtime.raft_transport

fn add_three(now_ms: i64) -> raft_cluster.ClusterCoordinator {
    var c = raft_cluster.ClusterCoordinator.new()
    assert c.add_node("n1", "127.0.0.1:9001", now_ms)
    assert c.add_node("n2", "127.0.0.1:9002", now_ms)
    assert c.add_node("n3", "127.0.0.1:9003", now_ms)
    c
}

fn elect_n1(take c: raft_cluster.ClusterCoordinator) -> raft_cluster.ClusterCoordinator {
    var c = c
    let deadline = c.deterministic_deadline("n1", 0, 0)
    var out = c.election_timeout("n1", deadline)
    assert out.valid
    out = c.handle_vote("n2", "n1", 1, deadline + 5)
    assert out.valid
    out = c.maybe_become_leader("n1", deadline + 10)
    assert out.valid
    c
}

test "deterministic_deadline staggers ids and rejects invalid add_node" {
    var c = raft_cluster.ClusterCoordinator.new()
    assert raft_cluster.ELECTION_MIN_MS == 150
    assert raft_cluster.ELECTION_JITTER_MS == 150
    assert raft_cluster.HEARTBEAT_INTERVAL_MS == 50
    assert raft_cluster.SNAPSHOT_LAG_ENTRIES == 64
    assert str.eq(raft_cluster.CLUSTER_FOLLOWER, "follower")
    assert str.eq(raft_cluster.CLUSTER_CANDIDATE, "candidate")
    assert str.eq(raft_cluster.CLUSTER_LEADER, "leader")

    let d1 = c.deterministic_deadline("n1", 0, 1000)
    let d2 = c.deterministic_deadline("n2", 0, 1000)
    let d3 = c.deterministic_deadline("n3", 0, 1000)
    assert d1 >= 1150 && d1 < 1300
    assert d2 >= 1150 && d2 < 1300
    assert d3 >= 1150 && d3 < 1300
    assert d1 == c.deterministic_deadline("n1", 0, 1000)
    assert !(d1 == d2 && d2 == d3)
    assert c.deterministic_deadline("n1", 1, 1000) != d1 || c.deterministic_deadline("n1", 2, 1000) != d1

    assert !c.add_node("", "127.0.0.1:9000", 0)
    assert c.add_node("n1", "127.0.0.1:9001", 0)
    assert !c.add_node("n1", "127.0.0.1:9999", 0)
    assert c.nodes.len() == 1
    assert c.nodes[0].election_deadline_ms == c.deterministic_deadline("n1", 0, 0)
    assert str.eq(c.nodes[0].role, raft_cluster.CLUSTER_FOLLOWER)
    assert str.eq(c.nodes[0].addr, "127.0.0.1:9001")
    assert c.quorum() == 1
    assert c.find("n1") == 0 && c.find("missing") == -1
}

test "election_timeout fires only at deadline and for non-leaders" {
    var c = add_three(0)
    assert c.quorum() == 2
    assert c.messages == 0

    let early = c.election_timeout("n1", c.deterministic_deadline("n1", 0, 0) - 1)
    assert !early.valid && str.eq(early.kind, raft_cluster.EVENT_REQUEST_VOTE)
    assert c.messages == 0 && c.term == 0

    let dl = c.deterministic_deadline("n1", 0, 0)
    let started = c.election_timeout("n1", dl)
    assert started.valid && started.term == 1
    assert str.eq(started.kind, raft_cluster.EVENT_REQUEST_VOTE)
    assert str.eq(started.from, "n1") && str.eq(started.to, "")
    assert str.eq(started.payload, "1")
    assert c.messages == 1 && c.term == 1
    assert str.eq(c.nodes[0].role, raft_cluster.CLUSTER_CANDIDATE)
    assert str.eq(c.nodes[0].voted_for, "n1")
    assert c.nodes[0].election_deadline_ms >= dl + 150 && c.nodes[0].election_deadline_ms < dl + 300

    let again = c.election_timeout("n1", c.nodes[0].election_deadline_ms)
    assert again.valid && again.term == 2 && c.term == 2
    assert !c.election_timeout("unknown", 9999).valid

    var elected = elect_n1(add_three(0))
    let leader_evt = elected.election_timeout("n1", 999999)
    assert !leader_evt.valid && elected.messages == 3
}

test "handle_vote grants higher term and rejects duplicate or stale votes" {
    var c = add_three(0)
    let dl = c.deterministic_deadline("n1", 0, 0)
    assert c.election_timeout("n1", dl).valid

    let g1 = c.handle_vote("n2", "n1", 1, 10)
    assert g1.valid && str.eq(g1.kind, raft_cluster.EVENT_REQUEST_VOTE)
    assert str.eq(g1.from, "n2") && str.eq(g1.to, "n1")
    assert str.eq(g1.payload, "granted") && g1.term == 1
    assert str.eq(c.nodes[1].voted_for, "n1")
    assert str.eq(c.nodes[1].leader_id, "")
    assert c.nodes[1].election_deadline_ms == c.deterministic_deadline("n2", 1, 10)
    assert c.count_votes(1, "n1") == 2

    // Repeating the same candidate in the same term is idempotent.
    assert c.handle_vote("n2", "n1", 1, 20).valid
    assert c.count_votes(1, "n1") == 2
    let dup = c.handle_vote("n2", "n3", 1, 30)
    assert !dup.valid && str.eq(dup.payload, "")
    assert !c.handle_vote("n2", "n3", 0, 40).valid
    assert !c.handle_vote("ghost", "n1", 2, 50).valid
    assert str.eq(c.nodes[1].voted_for, "n1") && c.nodes[1].term == 1

    // A higher term resets the prior vote and grants the new candidate.
    let g2 = c.handle_vote("n2", "n3", 2, 60)
    assert g2.valid && g2.term == 2
    assert c.nodes[1].term == 2 && str.eq(c.nodes[1].voted_for, "n3")
    assert c.count_votes(1, "n1") == 1
    assert c.count_votes(2, "n3") == 1
}

test "maybe_become_leader waits for quorum and emits elected" {
    var c = add_three(0)
    let dl = c.deterministic_deadline("n1", 0, 0)
    assert c.election_timeout("n1", dl).valid
    assert !c.maybe_become_leader("n1", dl + 1).valid
    assert c.elections == 0 && str.eq(c.leader(), "")

    assert c.handle_vote("n2", "n1", 1, dl + 2).valid
    assert c.count_votes(1, "n1") == 2
    let win = c.maybe_become_leader("n1", dl + 3)
    assert win.valid && win.term == 1
    assert str.eq(win.kind, raft_cluster.EVENT_ELECTED)
    assert str.eq(win.from, "n1") && str.eq(win.payload, "1")
    assert c.elections == 1 && str.eq(c.leader(), "n1")
    assert str.eq(c.nodes[0].role, raft_cluster.CLUSTER_LEADER)
    assert str.eq(c.nodes[0].leader_id, "n1")
    assert c.nodes[0].election_deadline_ms == dl + 3 + raft_cluster.HEARTBEAT_INTERVAL_MS
    assert !c.maybe_become_leader("n1", dl + 4).valid

    // A single-node cluster elects itself on the first self-vote.
    var solo = raft_cluster.ClusterCoordinator.new()
    assert solo.add_node("solo", "127.0.0.1:9100", 0)
    let sdl = solo.deterministic_deadline("solo", 0, 0)
    assert solo.election_timeout("solo", sdl).valid
    assert solo.maybe_become_leader("solo", sdl + 1).valid
    assert str.eq(solo.leader(), "solo") && solo.quorum() == 1
}

test "heartbeat maintains followers and stale term is rejected for split-brain safety" {
    var c = elect_n1(add_three(0))
    let bad = c.heartbeat("n2", 500)
    assert !bad.valid && c.messages == 3
    let hb = c.heartbeat("n1", 500)
    assert hb.valid && hb.term == 1
    assert str.eq(hb.kind, raft_cluster.EVENT_HEARTBEAT)
    assert str.eq(hb.payload, "1")
    assert c.nodes[0].last_heartbeat_ms == 500
    assert c.nodes[0].election_deadline_ms == 500 + raft_cluster.HEARTBEAT_INTERVAL_MS
    assert c.messages == 4

    assert c.apply_heartbeat("n2", "n1", 1, 510)
    assert str.eq(c.nodes[1].role, raft_cluster.CLUSTER_FOLLOWER)
    assert str.eq(c.nodes[1].leader_id, "n1")
    assert c.nodes[1].term == 1 && c.nodes[1].last_heartbeat_ms == 510
    assert c.nodes[1].election_deadline_ms == c.deterministic_deadline("n2", 1, 510)

    // Old-term heartbeats are denied; a higher term deposes the old leader.
    assert !c.apply_heartbeat("n2", "n1", 0, 520)
    assert str.eq(c.nodes[1].leader_id, "n1") && c.nodes[1].term == 1
    assert !c.apply_heartbeat("ghost", "n1", 2, 525)
    assert c.apply_heartbeat("n2", "n3", 2, 530)
    assert c.nodes[1].term == 2 && str.eq(c.nodes[1].leader_id, "n3")
    assert str.eq(c.nodes[1].voted_for, "")
    assert c.term == 2 && str.eq(c.leader(), "")
    assert str.eq(c.nodes[0].role, raft_cluster.CLUSTER_FOLLOWER)
    assert str.eq(c.nodes[0].leader_id, "")
    assert !c.heartbeat("n1", 540).valid
    assert c.is_split_brain_safe()
    assert str.eq(raft_cluster.EVENT_STEP_DOWN, "step_down")
    // Event shape is directly usable as a raft_transport.RaftRpc kind/payload.
    assert str.eq(raft_transport.RPC_HEARTBEAT, hb.kind)
    assert str.eq(raft_transport.RPC_VOTE, raft_cluster.EVENT_REQUEST_VOTE)
    assert str.eq(raft_transport.RPC_APPEND, raft_cluster.EVENT_APPEND_ENTRIES)
    assert str.eq(raft_transport.RPC_SNAPSHOT, raft_cluster.EVENT_INSTALL_SNAPSHOT)
}

test "replicate_entry commits at quorum and emits install_snapshot on large lag" {
    var c = elect_n1(add_three(0))
    let e1 = c.replicate_entry("n1", "set:a=1", 1, 0)
    assert e1.valid && str.eq(e1.kind, raft_cluster.EVENT_APPEND_ENTRIES)
    assert str.eq(e1.payload, "set:a=1") && e1.term == 1
    assert c.nodes[0].last_index == 1 && c.nodes[0].commit_index == 0
    assert !c.replicate_entry("n2", "unauthorized", 2, 0).valid

    assert c.apply_snapshot("n2", 1, "state:a=1")
    assert c.nodes[1].snapshot_idx == 1
    assert c.nodes[1].last_index == 1 && c.nodes[1].commit_index == 1
    let e2 = c.replicate_entry("n1", "set:b=2", 2, 1)
    assert e2.valid && str.eq(e2.payload, "set:b=2")
    assert c.nodes[0].last_index == 2 && c.nodes[0].commit_index == 2
    assert c.nodes[1].commit_index == 1
    assert c.nodes[1].last_index < c.nodes[0].last_index
    assert !c.apply_snapshot("ghost", 2, "no")
    assert !c.apply_snapshot("n3", -1, "no")

    // Follower is 64 entries behind: snapshot catch-up instead of log replay.
    let snap = c.replicate_entry("n1", "set:c=3", 3, raft_cluster.SNAPSHOT_LAG_ENTRIES)
    assert snap.valid && str.eq(snap.kind, raft_cluster.EVENT_INSTALL_SNAPSHOT)
    assert str.eq(snap.payload, "3") && snap.term == 1
    assert c.snapshots_sent == 1
    assert c.apply_snapshot("n3", 3, "state:a=1,b=2,c=3")
    assert c.nodes[2].snapshot_idx == 3
    assert c.nodes[2].last_index == 3 && c.nodes[2].commit_index == 3
    // Applying an older snapshot never rolls indices back.
    assert c.apply_snapshot("n3", 2, "old")
    assert c.nodes[2].snapshot_idx == 3 && c.nodes[2].commit_index == 3
    assert str.eq(raft_transport.RPC_SNAPSHOT, snap.kind)
}

test "is_split_brain_safe detects double leaders and stats_json reports counters" {
    var c = raft_cluster.ClusterCoordinator.new()
    assert c.is_split_brain_safe()
    let empty = c.stats_json()
    assert str.contains(empty, "\"leader_id\":\"\"")
    assert str.contains(empty, "\"nodes\":0")
    assert str.contains(empty, "\"elections\":0")
    assert str.contains(empty, "\"snapshots_sent\":0")
    assert str.contains(empty, "\"split_brain_safe\":true")

    c = elect_n1(add_three(0))
    let hb = c.heartbeat("n1", 600)
    assert hb.valid
    let e = c.replicate_entry("n1", "k:v", 2, 64)
    assert e.valid
    assert c.is_split_brain_safe()
    let st = c.stats_json()
    assert str.contains(st, "\"leader_id\":\"n1\"")
    assert str.contains(st, "\"term\":1")
    assert str.contains(st, "\"nodes\":3")
    assert str.contains(st, "\"quorum\":2")
    assert str.contains(st, "\"elections\":1")
    assert str.contains(st, "\"snapshots_sent\":1")
    assert str.contains(st, "\"messages\":5")

    // Two leaders in the same term break the invariant.
    c.nodes[1].role = raft_cluster.CLUSTER_LEADER
    assert !c.is_split_brain_safe()
    c.nodes[1].role = raft_cluster.CLUSTER_FOLLOWER
    assert c.is_split_brain_safe()
    // A leader whose term disagrees with the cluster term also breaks it.
    c.nodes[0].term = 2
    assert !c.is_split_brain_safe()
    c.nodes[0].term = 1
    assert c.is_split_brain_safe()
}

test "full deterministic election, heartbeat, replication and snapshot cycle" {
    var c = add_three(1000)
    var i: i64 = 0
    while i < 3 {
        let id = c.nodes[i].id
        let dl = c.deterministic_deadline(id, 0, 1000)
        let ev = c.election_timeout(id, dl)
        let accepted = c.handle_vote("n2", id, 1, dl + 1)
        if ev.valid && accepted.valid && c.maybe_become_leader(id, dl + 2).valid {
            break
        }
        i += 1
    }
    assert str.eq(c.leader(), "n1")
    assert c.elections == 1
    assert c.is_split_brain_safe()

    var t: i64 = 1200
    var round: i64 = 0
    while round < 70 {
        assert c.heartbeat(c.leader(), t).valid
        assert c.apply_heartbeat("n2", c.leader(), c.term, t + 10)
        assert c.apply_heartbeat("n3", c.leader(), c.term, t + 10)
        let lag = c.nodes[0].last_index - c.nodes[2].last_index
        let rep = c.replicate_entry(c.leader(), "cmd", c.quorum(), lag)
        assert rep.valid
        if round >= 64 {
            if str.eq(rep.kind, raft_cluster.EVENT_INSTALL_SNAPSHOT) {
                assert c.apply_snapshot("n3", c.nodes[0].last_index, "compacted")
            } else {
                c.nodes[2].last_index += 1
                c.nodes[2].commit_index = c.nodes[0].commit_index
            }
        }
        t += raft_cluster.HEARTBEAT_INTERVAL_MS
        round += 1
    }
    assert c.snapshots_sent >= 1
    assert c.nodes[0].commit_index == 70
    assert c.nodes[2].last_index == 70
    assert c.nodes[2].commit_index == 70
    assert c.is_split_brain_safe()
    assert str.contains(c.stats_json(), "\"messages\":")
}
