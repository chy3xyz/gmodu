//! Deterministic multi-node Raft cluster coordinator for `runtime.raft`.
//!
//! `runtime.raft` owns a single node's state machine, `runtime.raft_store` owns
//! SQLite persistence, and `runtime.raft_transport` owns RPC codec/dispatch.
//! This module wires those pieces into a clock-driven, network-free cluster
//! driver: deterministic election deadlines, vote broadcast/grant/quorum
//! promotion, leader heartbeats, majority log commit, and snapshot catch-up for
//! lagging followers.
//!
//! All state is in-memory and every transition is a pure function of the
//! supplied `now_ms` and arguments, so a host can replay the exact same
//! election and replication sequence in tests. The caller serializes each
//! emitted `ClusterEvent` into a `raft_transport.RaftRpc` and delivers it with
//! `raft_transport.send_rpc`; no socket or effect capability is used here.

use std.str
use std.json.{JsonBuilder}
use runtime.raft

pub const CLUSTER_FOLLOWER: str = raft.ROLE_FOLLOWER
pub const CLUSTER_CANDIDATE: str = raft.ROLE_CANDIDATE
pub const CLUSTER_LEADER: str = raft.ROLE_LEADER
pub const ELECTION_MIN_MS: i64 = 150
pub const ELECTION_JITTER_MS: i64 = 150
pub const HEARTBEAT_INTERVAL_MS: i64 = 50
pub const SNAPSHOT_LAG_ENTRIES: i64 = 64

pub const EVENT_REQUEST_VOTE: str = "request_vote"
pub const EVENT_HEARTBEAT: str = "heartbeat"
pub const EVENT_APPEND_ENTRIES: str = "append_entries"
pub const EVENT_INSTALL_SNAPSHOT: str = "install_snapshot"
pub const EVENT_ELECTED: str = "elected"
pub const EVENT_STEP_DOWN: str = "step_down"

const FNV_OFFSET: i64 = 2166136261
const FNV_PRIME: i64 = 16777619
const FNV_MASK: i64 = 4294967295
const PIPE_BYTE: i64 = 124

fn copy_str(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s))
    sb.push_str(s)
    sb.finish()
}

/// 32-bit FNV-1a over `id + "|" + str.from_i64(term)` (hashing the separator
/// byte directly avoids an intermediate concatenation). Masking after each
/// multiply keeps `--checked-arith` free of overflow.
fn fnv1a_id_term(id: str, term: i64) -> i64 {
    var h: i64 = FNV_OFFSET
    var i: i64 = 0
    while i < str.len(id) {
        h = ((h ^ str.byte_at(id, i)) * FNV_PRIME) & FNV_MASK
        i += 1
    }
    h = ((h ^ PIPE_BYTE) * FNV_PRIME) & FNV_MASK
    let ts = str.from_i64(term)
    i = 0
    while i < str.len(ts) {
        h = ((h ^ str.byte_at(ts, i)) * FNV_PRIME) & FNV_MASK
        i += 1
    }
    h
}

fn invalid_event(kind: str, from: str, to: str, term: i64) -> ClusterEvent {
    ClusterEvent {
        kind: copy_str(kind),
        from: copy_str(from),
        to: copy_str(to),
        term: term,
        payload: "",
        valid: false,
    }
}

/// Per-node persistent-in-memory Raft state, including the logical clock
/// fields used to schedule elections and heartbeats.
pub struct ClusterNodeState {
    pub id: str,
    pub addr: str,
    pub term: i64,
    pub voted_for: str,
    pub role: str,
    pub leader_id: str,
    pub last_index: i64,
    pub commit_index: i64,
    pub snapshot_idx: i64,
    pub last_heartbeat_ms: i64,
    pub election_deadline_ms: i64,
}

/// One outgoing protocol event. `to == ""` denotes a broadcast whose concrete
/// target is chosen by the caller; `payload` is ready for `RaftRpc.payload`.
pub struct ClusterEvent {
    pub kind: str,
    pub from: str,
    pub to: str,
    pub term: i64,
    pub payload: str,
    pub valid: bool,
}

/// Cluster-wide deterministic Raft coordinator. Only scalar fields of
/// `self.nodes[i]` are mutated in place; the `Vec` handle is never copied out.
pub struct ClusterCoordinator {
    pub nodes: Vec[ClusterNodeState],
    pub leader_id: str,
    pub term: i64,
    pub tick_ms: i64,
    pub elections: i64,
    pub snapshots_sent: i64,
    pub messages: i64,
}

impl ClusterCoordinator {
    pub fn new() -> ClusterCoordinator {
        ClusterCoordinator {
            nodes: Vec[ClusterNodeState].new(),
            leader_id: "",
            term: 0,
            tick_ms: 0,
            elections: 0,
            snapshots_sent: 0,
            messages: 0,
        }
    }

    /// Adds a voting member. Empty or duplicate ids are rejected. Every new
    /// node starts as a follower at the cluster term with a deterministic
    /// election deadline, so the first node and later joiners are all staggered.
    pub fn add_node(mut self, take id: str, take addr: str, now_ms: i64) -> bool {
        if str.len(id) == 0 || self.find(id) >= 0 { return false }
        let term = self.term
        let deadline = self.deterministic_deadline(id, term, now_ms)
        self.nodes.push(ClusterNodeState {
            id: id,
            addr: addr,
            term: term,
            voted_for: "",
            role: CLUSTER_FOLLOWER,
            leader_id: "",
            last_index: 0,
            commit_index: 0,
            snapshot_idx: 0,
            last_heartbeat_ms: now_ms,
            election_deadline_ms: deadline,
        })
        if now_ms > self.tick_ms { self.tick_ms = now_ms }
        true
    }

    /// Index of `id` in `nodes`, or -1 when absent.
    pub fn find(self, id: str) -> i64 {
        var i: i64 = 0
        while i < self.nodes.len() {
            if str.eq(self.nodes[i].id, id) { return i }
            i += 1
        }
        -1
    }

    /// Stable election deadline `base_ms + [150, 300)` derived from FNV-1a of
    /// `id|term`, spreading candidates across distinct timeouts.
    pub fn deterministic_deadline(self, id: str, term: i64, base_ms: i64) -> i64 {
        let jitter = fnv1a_id_term(id, term) % ELECTION_JITTER_MS
        base_ms + ELECTION_MIN_MS + jitter
    }

    /// Starts an election if `now_ms` reached the node's deadline and it is not
    /// already leader. Increments the term, self-votes and resets the deadline.
    pub fn election_timeout(mut self, id: str, now_ms: i64) -> ClusterEvent {
        if now_ms > self.tick_ms { self.tick_ms = now_ms }
        let idx = self.find(id)
        if idx < 0 { return invalid_event(EVENT_REQUEST_VOTE, id, "", 0) }
        if str.eq(self.nodes[idx].role, CLUSTER_LEADER) ||
           now_ms < self.nodes[idx].election_deadline_ms {
            return invalid_event(EVENT_REQUEST_VOTE, id, "", self.nodes[idx].term)
        }
        let term = self.nodes[idx].term + 1
        let deadline = self.deterministic_deadline(id, term, now_ms)
        self.nodes[idx].term = term
        self.nodes[idx].role = CLUSTER_CANDIDATE
        self.nodes[idx].voted_for = copy_str(id)
        self.nodes[idx].leader_id = ""
        self.nodes[idx].election_deadline_ms = deadline
        if term > self.term {
            self.term = term
            self.leader_id = ""
        }
        self.messages += 1
        ClusterEvent {
            kind: EVENT_REQUEST_VOTE,
            from: copy_str(id),
            to: "",
            term: term,
            payload: str.from_i64(term),
            valid: true,
        }
    }

    /// Grants or denies `candidate`'s vote request in `term`. A vote is granted
    /// only for a strictly higher term, or the same term when the target has
    /// not voted yet or already voted for this candidate. A higher term also
    /// forces any older-term leader to step down.
    pub fn handle_vote(mut self, target: str, candidate: str, term: i64, now_ms: i64) -> ClusterEvent {
        if now_ms > self.tick_ms { self.tick_ms = now_ms }
        let idx = self.find(target)
        let tterm = if idx >= 0 { self.nodes[idx].term } else { 0 }
        if idx < 0 || term < 0 {
            return invalid_event(EVENT_REQUEST_VOTE, target, candidate, tterm)
        }
        let same_term_ok = term == tterm &&
            (str.len(self.nodes[idx].voted_for) == 0 ||
             str.eq(self.nodes[idx].voted_for, candidate))
        if !(term > tterm || same_term_ok) {
            return invalid_event(EVENT_REQUEST_VOTE, target, candidate, tterm)
        }
        let deadline = self.deterministic_deadline(target, term, now_ms)
        self.nodes[idx].term = term
        self.nodes[idx].voted_for = copy_str(candidate)
        self.nodes[idx].role = CLUSTER_FOLLOWER
        self.nodes[idx].leader_id = ""
        self.nodes[idx].last_heartbeat_ms = now_ms
        self.nodes[idx].election_deadline_ms = deadline
        if term > self.term {
            self.term = term
            if str.len(self.leader_id) > 0 {
                let old = self.find(self.leader_id)
                if old >= 0 && self.nodes[old].term < term {
                    self.nodes[old].role = CLUSTER_FOLLOWER
                    self.nodes[old].leader_id = ""
                }
                self.leader_id = ""
            }
        }
        self.messages += 1
        ClusterEvent {
            kind: EVENT_REQUEST_VOTE,
            from: copy_str(target),
            to: copy_str(candidate),
            term: term,
            payload: "granted",
            valid: true,
        }
    }

    /// Number of nodes in `term` whose vote is recorded for `candidate`.
    pub fn count_votes(self, term: i64, candidate: str) -> i64 {
        var n: i64 = 0
        var i: i64 = 0
        while i < self.nodes.len() {
            if self.nodes[i].term == term && str.eq(self.nodes[i].voted_for, candidate) {
                n += 1
            }
            i += 1
        }
        n
    }

    /// Promotes `candidate` to leader once its votes in the current term reach
    /// quorum. Emits an `elected` event and bumps the election counter.
    pub fn maybe_become_leader(mut self, candidate: str, now_ms: i64) -> ClusterEvent {
        if now_ms > self.tick_ms { self.tick_ms = now_ms }
        let idx = self.find(candidate)
        if idx < 0 {
            return invalid_event(EVENT_ELECTED, candidate, "", self.term)
        }
        let term = self.nodes[idx].term
        if !str.eq(self.nodes[idx].role, CLUSTER_CANDIDATE) || term != self.term ||
           self.count_votes(term, candidate) < self.quorum() {
            return invalid_event(EVENT_ELECTED, candidate, "", term)
        }
        self.nodes[idx].role = CLUSTER_LEADER
        self.nodes[idx].leader_id = copy_str(candidate)
        self.nodes[idx].last_heartbeat_ms = now_ms
        // For a leader this field carries the next heartbeat due time.
        self.nodes[idx].election_deadline_ms = now_ms + HEARTBEAT_INTERVAL_MS
        self.leader_id = copy_str(candidate)
        self.elections += 1
        self.messages += 1
        ClusterEvent {
            kind: EVENT_ELECTED,
            from: copy_str(candidate),
            to: "",
            term: term,
            payload: str.from_i64(term),
            valid: true,
        }
    }

    /// Emits a heartbeat broadcast on behalf of the current leader and refreshes
    /// its `last_heartbeat_ms`. Non-leaders are rejected.
    pub fn heartbeat(mut self, leader: str, now_ms: i64) -> ClusterEvent {
        if now_ms > self.tick_ms { self.tick_ms = now_ms }
        let idx = self.find(leader)
        if idx < 0 || !str.eq(self.nodes[idx].role, CLUSTER_LEADER) ||
           !str.eq(self.leader_id, leader) || self.nodes[idx].term != self.term {
            return invalid_event(EVENT_HEARTBEAT, leader, "", self.term)
        }
        let term = self.nodes[idx].term
        self.nodes[idx].last_heartbeat_ms = now_ms
        self.nodes[idx].election_deadline_ms = now_ms + HEARTBEAT_INTERVAL_MS
        self.messages += 1
        ClusterEvent {
            kind: EVENT_HEARTBEAT,
            from: copy_str(leader),
            to: "",
            term: term,
            payload: str.from_i64(term),
            valid: true,
        }
    }

    /// Applies a leader heartbeat to `follower`, resetting its election timer.
    /// Terms older than the follower's term are rejected for split-brain safety.
    pub fn apply_heartbeat(mut self, follower: str, leader: str, term: i64, now_ms: i64) -> bool {
        if now_ms > self.tick_ms { self.tick_ms = now_ms }
        let idx = self.find(follower)
        if idx < 0 || term < self.nodes[idx].term { return false }
        if term > self.nodes[idx].term {
            self.nodes[idx].term = term
            self.nodes[idx].voted_for = ""
            if term > self.term {
                self.term = term
                if str.len(self.leader_id) > 0 {
                    let old = self.find(self.leader_id)
                    if old >= 0 && self.nodes[old].term < term {
                        self.nodes[old].role = CLUSTER_FOLLOWER
                        self.nodes[old].leader_id = ""
                    }
                    self.leader_id = ""
                }
            }
        }
        let deadline = self.deterministic_deadline(follower, term, now_ms)
        self.nodes[idx].role = CLUSTER_FOLLOWER
        self.nodes[idx].leader_id = copy_str(leader)
        self.nodes[idx].last_heartbeat_ms = now_ms
        self.nodes[idx].election_deadline_ms = deadline
        true
    }

    /// Leader-side append and replication event. `acks >= quorum()` commits the
    /// new index on the leader and on every node whose log covers it. When
    /// `lag_index >= SNAPSHOT_LAG_ENTRIES` a snapshot installation is emitted
    /// instead of an incremental `append_entries`.
    pub fn replicate_entry(mut self, leader: str, cmd: str, acks: i64, lag_index: i64) -> ClusterEvent {
        let idx = self.find(leader)
        if idx < 0 || !str.eq(self.nodes[idx].role, CLUSTER_LEADER) ||
           !str.eq(self.leader_id, leader) || self.nodes[idx].term != self.term {
            return invalid_event(EVENT_APPEND_ENTRIES, leader, "", self.term)
        }
        let term = self.nodes[idx].term
        self.nodes[idx].last_index += 1
        let new_idx = self.nodes[idx].last_index
        if acks >= self.quorum() {
            self.nodes[idx].commit_index = new_idx
            var i: i64 = 0
            while i < self.nodes.len() {
                if self.nodes[i].last_index >= new_idx && self.nodes[i].commit_index < new_idx {
                    self.nodes[i].commit_index = new_idx
                }
                i += 1
            }
        }
        self.messages += 1
        if lag_index >= SNAPSHOT_LAG_ENTRIES {
            self.snapshots_sent += 1
            ClusterEvent {
                kind: EVENT_INSTALL_SNAPSHOT,
                from: copy_str(leader),
                to: "",
                term: term,
                payload: str.from_i64(new_idx),
                valid: true,
            }
        } else {
            ClusterEvent {
                kind: EVENT_APPEND_ENTRIES,
                from: copy_str(leader),
                to: "",
                term: term,
                payload: copy_str(cmd),
                valid: true,
            }
        }
    }

    /// Installs a snapshot up to `upto_idx` on `node`, advancing its snapshot,
    /// last and commit indices monotonically. `state` is the caller's serialized
    /// snapshot payload.
    pub fn apply_snapshot(mut self, node: str, upto_idx: i64, state: str) -> bool {
        let _ = str.len(state)
        let idx = self.find(node)
        if idx < 0 || upto_idx < 0 { return false }
        if self.nodes[idx].snapshot_idx < upto_idx {
            self.nodes[idx].snapshot_idx = upto_idx
        }
        if self.nodes[idx].last_index < upto_idx {
            self.nodes[idx].last_index = upto_idx
        }
        if self.nodes[idx].commit_index < upto_idx {
            self.nodes[idx].commit_index = upto_idx
        }
        true
    }

    pub fn leader(self) -> str {
        copy_str(self.leader_id)
    }

    /// Simple majority of the configured voting members.
    pub fn quorum(self) -> i64 {
        self.nodes.len() / 2 + 1
    }

    /// True when at most one node claims leadership globally (and, when a leader
    /// exists, its term matches the cluster term and id matches `leader_id`).
    pub fn is_split_brain_safe(self) -> bool {
        var leaders: i64 = 0
        var leader_term: i64 = -1
        var i: i64 = 0
        while i < self.nodes.len() {
            if str.eq(self.nodes[i].role, CLUSTER_LEADER) {
                leaders += 1
                if leaders > 1 { return false }
                leader_term = self.nodes[i].term
                if !str.eq(self.nodes[i].id, self.leader_id) { return false }
            }
            i += 1
        }
        if leaders == 0 { return str.len(self.leader_id) == 0 }
        leader_term == self.term
    }

    /// Compact stable-order JSON summary of cluster counters.
    pub fn stats_json(self) -> str {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_str("leader_id", self.leader_id)
        jb.kv_i64("term", self.term)
        jb.kv_i64("tick_ms", self.tick_ms)
        jb.kv_i64("nodes", self.nodes.len())
        jb.kv_i64("quorum", self.quorum())
        jb.kv_i64("elections", self.elections)
        jb.kv_i64("snapshots_sent", self.snapshots_sent)
        jb.kv_i64("messages", self.messages)
        jb.kv_bool("split_brain_safe", self.is_split_brain_safe())
        jb.end_obj()
        jb.finish()
    }
}
