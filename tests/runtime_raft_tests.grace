// In-memory Raft-lite election, log replication, commit and joint membership change.

use std.str
use runtime.raft.{RaftNode, ROLE_FOLLOWER, ROLE_CANDIDATE, ROLE_LEADER, CHANGE_NONE, CHANGE_JOINT}

fn make_peers(names: StrVec) -> StrVec {
    var p = StrVec.new()
    var i: i64 = 0
    while i < names.len() {
        p.push(names.get(i))
        i += 1
    }
    p
}

fn make_leader(id: str, peers: StrVec) -> RaftNode {
    var n = RaftNode.new(id, peers)
    if n.start_election() { return n }
    assert n.grant_vote(n.term, id)
    n
}

test "quorum tracks voting membership and conservative joint majority" {
    var solo = StrVec.new()
    var one = RaftNode.new("n1", solo)
    assert one.quorum() == 1
    assert str.eq(one.role, ROLE_FOLLOWER)
    assert str.eq(one.change_state, CHANGE_NONE)
    assert one.term == 0
    assert one.log.len() == 0

    var p2 = StrVec.new()
    p2.push("n2")
    p2.push("n3")
    var three = RaftNode.new("n1", p2)
    assert three.quorum() == 2

    var p4 = StrVec.new()
    p4.push("n2")
    p4.push("n3")
    p4.push("n4")
    p4.push("n5")
    p4.push("n6")
    p4.push("n7")
    var seven = RaftNode.new("n1", p4)
    assert seven.quorum() == 4

    // Joint quorum uses max(old majority, new majority) as a conservative
    // single-value approximation of intersecting old/new quorums.
    var joint_peers = StrVec.new()
    joint_peers.push("n2")
    joint_peers.push("n3")
    joint_peers.push("n4")
    joint_peers.push("n5")
    var joint = make_leader("n1", p2)
    assert joint.start_joint_change(joint_peers)
    assert str.eq(joint.change_state, CHANGE_JOINT)
    assert joint.quorum() == 3
    assert str.contains(joint.stats_json(), "\"change_state\":\"joint\"")
    assert str.contains(joint.stats_json(), "\"quorum\":3")
}

test "start_election elects single node immediately and multi-node via grant_vote" {
    var solo = StrVec.new()
    var one = RaftNode.new("solo", solo)
    assert one.start_election()
    assert one.term == 1
    assert str.eq(one.role, ROLE_LEADER)
    assert str.eq(one.voted_for, "solo")
    assert str.eq(one.leader_id, "solo")

    var peers = make_peers(solo)
    peers.push("n2")
    peers.push("n3")
    var n1 = RaftNode.new("n1", peers)
    assert !n1.start_election()
    assert n1.term == 1
    assert str.eq(n1.role, ROLE_CANDIDATE)
    assert str.eq(n1.voted_for, "n1")
    assert str.eq(n1.leader_id, "")
    assert n1.grant_vote(1, "n1")
    assert str.eq(n1.role, ROLE_LEADER)
    assert str.eq(n1.leader_id, "n1")
    assert str.contains(n1.stats_json(), "\"role\":\"leader\"")
    assert str.contains(n1.stats_json(), "\"term\":1")
}

test "grant_vote rejects stale terms and duplicate votes for another candidate" {
    var peers = StrVec.new()
    peers.push("n1")
    peers.push("n3")
    var n2 = RaftNode.new("n2", peers)
    assert n2.grant_vote(1, "n1")
    assert str.eq(n2.voted_for, "n1")
    assert n2.grant_vote(1, "n1")
    assert !n2.grant_vote(1, "n3")
    assert !n2.grant_vote(0, "n3")
    assert str.eq(n2.voted_for, "n1")
    assert n2.term == 1

    // A higher term clears the previous vote and allows a new decision.
    assert n2.grant_vote(2, "n3")
    assert n2.term == 2
    assert str.eq(n2.voted_for, "n3")
    assert !n2.grant_vote(2, "n1")
}

test "higher term forces step_down and clears voted_for" {
    var solo = StrVec.new()
    var n = RaftNode.new("solo", solo)
    assert n.start_election()
    assert str.eq(n.role, ROLE_LEADER)
    assert !n.step_down(0)
    assert !n.step_down(1)
    assert str.eq(n.role, ROLE_LEADER)

    assert n.step_down(2)
    assert n.term == 2
    assert str.eq(n.role, ROLE_FOLLOWER)
    assert str.eq(n.voted_for, "")
    assert str.eq(n.leader_id, "")
    assert !n.append_entry(2, "after_step_down")
    assert n.start_election()
    assert n.term == 3
    assert str.eq(n.role, ROLE_LEADER)
}

test "leader appends log entries with monotonic indices" {
    var peers = StrVec.new()
    peers.push("n2")
    peers.push("n3")
    var n = make_leader("n1", peers)
    assert n.append_entry(1, "set:a=1")
    assert n.append_entry(1, "set:b=2")
    assert !n.append_entry(2, "stale_term")
    assert n.log.len() == 2
    assert n.log[0].term == 1
    assert n.log[0].index == 1
    assert str.eq(n.log[0].cmd, "set:a=1")
    assert n.log[1].index == 2
    assert str.eq(n.log[1].cmd, "set:b=2")
    assert n.commit_index == 0
    assert n.last_applied == 0

    var follower = RaftNode.new("n2", peers)
    assert !follower.append_entry(0, "follower_write")
    assert follower.log.len() == 0
}

test "replicate checks follower log index and commits when index reaches quorum" {
    var peers = StrVec.new()
    peers.push("n2")
    peers.push("n3")
    var n = make_leader("n1", peers)
    assert n.quorum() == 2
    assert n.replicate(1, 0, "put:1")
    assert n.log.len() == 1
    assert n.commit_index == 0
    assert n.last_applied == 0
    assert !n.replicate(1, 0, "stale_follower_index")
    assert !n.replicate(0, 1, "stale_term")
    assert n.log.len() == 1

    assert n.replicate(1, 1, "put:2")
    assert n.log.len() == 2
    assert n.commit_index == 2
    assert n.last_applied == 2
    assert !n.replicate(1, 0, "wrong_prev_index")
    assert str.contains(n.stats_json(), "\"commit_index\":2")
    assert str.contains(n.stats_json(), "\"last_applied\":2")

    var wide_peers = StrVec.new()
    wide_peers.push("n2")
    wide_peers.push("n3")
    wide_peers.push("n4")
    wide_peers.push("n5")
    var wide = make_leader("n1", wide_peers)
    assert wide.quorum() == 3
    assert wide.replicate(1, 0, "w:1")
    assert wide.replicate(1, 1, "w:2")
    assert wide.commit_index == 0
    assert wide.replicate(1, 2, "w:3")
    assert wide.commit_index == 3
    assert wide.last_applied == 3
}

test "advance_commit requires explicit quorum votes and applies log tail" {
    var peers = StrVec.new()
    peers.push("n2")
    peers.push("n3")
    var n = make_leader("n1", peers)
    assert !n.advance_commit(1)
    assert !n.advance_commit(2)
    assert n.append_entry(1, "k:v")
    assert !n.advance_commit(1)
    assert n.advance_commit(2)
    assert n.commit_index == 1
    assert n.last_applied == 1
    assert !n.advance_commit(3)
    assert n.append_entry(1, "k2:v2")
    assert n.advance_commit(2)
    assert n.commit_index == 2
    assert n.last_applied == 2
}

test "joint membership change is refused until committed then switches peers" {
    var peers = StrVec.new()
    peers.push("n2")
    peers.push("n3")
    var follower = RaftNode.new("n1", peers)
    var next = StrVec.new()
    next.push("n2")
    next.push("n3")
    next.push("n4")
    next.push("n5")
    assert !follower.start_joint_change(next)

    var n = make_leader("n1", peers)
    assert !n.start_joint_change(peers)
    assert n.start_joint_change(next)
    assert str.eq(n.change_state, CHANGE_JOINT)
    assert n.joint_peers.len() == 4
    assert n.peers.len() == 2
    assert n.quorum() == 3
    assert !n.start_joint_change(next)
    assert !n.finalize_change()
    assert str.eq(n.change_state, CHANGE_JOINT)
    assert n.peers.len() == 2

    // The config-change entry is at index 1 and needs a committed quorum.
    assert !n.advance_commit(2)
    assert n.advance_commit(3)
    assert n.commit_index == 1
    assert n.finalize_change()
    assert str.eq(n.change_state, CHANGE_NONE)
    assert n.peers.len() == 4
    assert n.joint_peers.len() == 0
    assert n.quorum() == 3
    assert !n.finalize_change()
    assert str.contains(n.stats_json(), "\"change_state\":\"none\"")
    assert str.contains(n.stats_json(), "\"peers\":4")
}

test "stale term commands are rejected across voting and log paths" {
    var peers = StrVec.new()
    peers.push("n2")
    peers.push("n3")
    var n = make_leader("n1", peers)
    assert n.term == 1
    assert n.step_down(2)
    assert !n.start_election()
    assert n.term == 3
    assert n.grant_vote(3, "n1")
    assert str.eq(n.role, ROLE_LEADER)

    assert !n.grant_vote(2, "n2")
    assert !n.step_down(2)
    assert !n.step_down(3)
    assert !n.append_entry(2, "stale")
    assert !n.replicate(2, 0, "stale")
    assert n.log.len() == 0
    assert n.term == 3
    assert str.eq(n.role, ROLE_LEADER)
}
