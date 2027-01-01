//! Deterministic in-memory Raft-lite replication and membership state machine.
//!
//! zmodu ships a Raft-backed cluster; gmodu's runtime layer previously only had
//! the read-side `ClusterView` and lease-based `LockManager`. `RaftNode` fills
//! the consensus gap with a pure-memory, clock-free and network-free state
//! machine: term/vote bookkeeping, leader election, monotonic log append,
//! follower replication, quorum commit/application, and joint-consensus
//! membership change with a commit-before-switch safety boundary.
//!
//! Network transport, randomized election timeouts and persistent storage are
//! deliberately deferred to P3; all transitions here are explicit and
//! reproducible from the caller's inputs.

use std.str
use std.json.{JsonBuilder}

pub const ROLE_FOLLOWER: str = "follower"
pub const ROLE_CANDIDATE: str = "candidate"
pub const ROLE_LEADER: str = "leader"
pub const CHANGE_NONE: str = "none"
pub const CHANGE_JOINT: str = "joint"

/// Log record of a single committed-or-pending state machine command.
const CHANGE_CMD: str = "joint_change"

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

fn str_vec_eq(a: StrVec, b: StrVec) -> bool {
    if a.len() != b.len() { return false }
    var i: i64 = 0
    while i < a.len() {
        if !str.eq(a.get(i), b.get(i)) { return false }
        i += 1
    }
    true
}

pub struct LogEntry {
    pub term: i64,
    pub index: i64,
    pub cmd: str,
}

pub struct RaftNode {
    pub id: str,
    pub peers: StrVec,
    pub term: i64,
    pub voted_for: str,
    pub role: str,
    pub log: Vec[LogEntry],
    pub commit_index: i64,
    pub last_applied: i64,
    pub leader_id: str,
    pub change_state: str,
    pub joint_peers: StrVec,
}

impl RaftNode {
    /// Creates a follower at term 0 with an empty log and a copied peer list.
    /// `peers` holds the other voting members (not `id`).
    pub fn new(id: str, peers: StrVec) -> RaftNode {
        RaftNode {
            id: copy_str(id),
            peers: copy_str_vec(peers),
            term: 0,
            voted_for: "",
            role: ROLE_FOLLOWER,
            log: Vec[LogEntry].new(),
            commit_index: 0,
            last_applied: 0,
            leader_id: "",
            change_state: CHANGE_NONE,
            joint_peers: StrVec.new(),
        }
    }

    /// Majority of the current voting configuration. In `CHANGE_JOINT`, takes
    /// the larger of the old and new configuration majorities.
    ///
    /// Simplification: real joint consensus requires a majority in *both* the
    /// old and the new configuration and intersects those quorums. Using a
    /// single conservative threshold `max(old_quorum, new_quorum)` keeps the
    /// in-memory state machine deterministic; P3's network layer will split it
    /// into two independent quorum checks.
    pub fn quorum(self) -> i64 {
        let old_q = (self.peers.len() + 1) / 2 + 1
        if str.eq(self.change_state, CHANGE_JOINT) {
            let new_q = (self.joint_peers.len() + 1) / 2 + 1
            if new_q > old_q { return new_q }
            return old_q
        }
        old_q
    }

    /// Starts a new term as candidate with a self-vote. A single-node cluster
    /// (quorum <= 1) becomes leader immediately; otherwise the caller supplies
    /// the aggregated peer majority through `grant_vote`.
    pub fn start_election(mut self) -> bool {
        self.term += 1
        self.role = ROLE_CANDIDATE
        self.voted_for = copy_str(self.id)
        self.leader_id = ""
        if self.quorum() <= 1 {
            self.role = ROLE_LEADER
            self.leader_id = copy_str(self.id)
            return true
        }
        false
    }

    /// Records a vote for `candidate` in `term`. Stale terms and a second vote
    /// for a different candidate in the same term are rejected. When invoked on
    /// a candidate voting for itself, this represents the peer quorum having
    /// granted its votes and promotes the candidate to leader.
    pub fn grant_vote(mut self, term: i64, candidate: str) -> bool {
        if term < self.term { return false }
        if term > self.term {
            self.term = term
            self.role = ROLE_FOLLOWER
            self.voted_for = ""
            self.leader_id = ""
        }
        if str.len(self.voted_for) > 0 && !str.eq(self.voted_for, candidate) {
            return false
        }
        self.voted_for = copy_str(candidate)
        if str.eq(self.role, ROLE_CANDIDATE) && str.eq(candidate, self.id) {
            self.role = ROLE_LEADER
            self.leader_id = copy_str(self.id)
        }
        true
    }

    /// Steps down to follower upon observing a strictly higher term.
    pub fn step_down(mut self, term: i64) -> bool {
        if term <= self.term { return false }
        self.term = term
        self.role = ROLE_FOLLOWER
        self.voted_for = ""
        self.leader_id = ""
        true
    }

    /// Appends a command to the leader's log with a monotonically increasing
    /// index; requires the current term and the leader role.
    pub fn append_entry(mut self, term: i64, cmd: str) -> bool {
        if !str.eq(self.role, ROLE_LEADER) || term != self.term { return false }
        let idx = self.log.len() + 1
        self.log.push(LogEntry {
            term: term,
            index: idx,
            cmd: copy_str(cmd),
        })
        true
    }

    /// Leader-side replication of `cmd` to a follower whose last matched index
    /// is `follower_last_index`. The follower must be caught up with the
    /// leader's log tail (log consistency check). Once the new entry's index
    /// reaches quorum, `commit_index` and `last_applied` advance to it.
    pub fn replicate(mut self, term: i64, follower_last_index: i64, cmd: str) -> bool {
        if !str.eq(self.role, ROLE_LEADER) || term != self.term { return false }
        let prev = self.log.len()
        if follower_last_index != prev { return false }
        let idx = prev + 1
        self.log.push(LogEntry {
            term: term,
            index: idx,
            cmd: copy_str(cmd),
        })
        if idx >= self.quorum() {
            self.commit_index = idx
            self.last_applied = idx
        }
        true
    }

    /// Explicitly advances `commit_index` to the log tail and applies it once
    /// `votes` reaches the current quorum and new entries exist.
    pub fn advance_commit(mut self, votes: i64) -> bool {
        if !str.eq(self.role, ROLE_LEADER) { return false }
        if votes < self.quorum() { return false }
        let n = self.log.len()
        if n <= self.commit_index { return false }
        self.commit_index = n
        self.last_applied = n
        true
    }

    /// Starts a joint-consensus membership change from the leader, recording a
    /// config-change log entry that must be committed before `finalize_change`.
    pub fn start_joint_change(mut self, new_peers: StrVec) -> bool {
        if !str.eq(self.role, ROLE_LEADER) { return false }
        if !str.eq(self.change_state, CHANGE_NONE) { return false }
        if str_vec_eq(new_peers, self.peers) { return false }
        self.change_state = CHANGE_JOINT
        self.joint_peers = copy_str_vec(new_peers)
        let idx = self.log.len() + 1
        self.log.push(LogEntry {
            term: self.term,
            index: idx,
            cmd: CHANGE_CMD,
        })
        true
    }

    /// Switches to `joint_peers` and leaves `CHANGE_JOINT` only after the
    /// config-change log entry has been committed (safety boundary).
    pub fn finalize_change(mut self) -> bool {
        if !str.eq(self.role, ROLE_LEADER) { return false }
        if !str.eq(self.change_state, CHANGE_JOINT) { return false }
        var change_idx: i64 = -1
        var i: i64 = 0
        while i < self.log.len() {
            if str.eq(self.log[i].cmd, CHANGE_CMD) {
                change_idx = self.log[i].index
            }
            i += 1
        }
        if change_idx < 0 || self.commit_index < change_idx { return false }
        self.peers.clear()
        i = 0
        while i < self.joint_peers.len() {
            self.peers.push(self.joint_peers.get(i))
            i += 1
        }
        self.joint_peers.clear()
        self.change_state = CHANGE_NONE
        true
    }

    pub fn stats_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_str("id", self.id)
        jb.kv_i64("term", self.term)
        jb.kv_str("voted_for", self.voted_for)
        jb.kv_str("role", self.role)
        jb.kv_str("leader_id", self.leader_id)
        jb.kv_i64("peers", self.peers.len())
        jb.kv_i64("log_len", self.log.len())
        jb.kv_i64("commit_index", self.commit_index)
        jb.kv_i64("last_applied", self.last_applied)
        jb.kv_i64("quorum", self.quorum())
        jb.kv_str("change_state", self.change_state)
        jb.kv_i64("joint_peers", self.joint_peers.len())
        jb.end_obj()
        jb.finish()
    }
}
