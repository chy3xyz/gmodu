//! Pure cron / SOP scheduling state machine for the healing Life Contract OS.
//!
//! Tasks are bounded (`MAX_TASKS`), validated before admission, and advanced
//! only when enabled and due. Invalid inputs, duplicate ids and a saturated
//! queue are fail-closed: a `fatal|cron_*` finding is recorded and the task is
//! never admitted. All state is owned by value; no `static mut` and no I/O.

use std.str
use std.json.{JsonBuilder, validate}

pub const ERR_INVALID_SCHEDULE: str = "invalid_schedule"
pub const ERR_QUEUE_FULL: str = "cron_queue_full"
pub const MAX_TASKS: i64 = 128

pub struct CronTask {
    pub id: str,
    pub tenant: str,
    pub kind: str,
    pub interval_sec: i64,
    pub next_due: i64,
    pub payload_json: str,
    pub enabled: bool,
}

pub struct CronScheduler {
    pub tasks: Vec[CronTask],
    pub findings: StrVec,
    pub ticks: i64,
    pub fired: i64,
}

pub struct DueEvent {
    pub task_id: str,
    pub tenant: str,
    pub kind: str,
    pub payload_json: str,
    pub due_at: i64,
}

/// Only SOP steps, renewal reminders and assessment follow-ups may be scheduled.
pub fn valid_kind(kind: str) -> bool {
    str.eq(kind, "sop_step")
        || str.eq(kind, "renewal_reminder")
        || str.eq(kind, "assessment_followup")
}

/// `[a-zA-Z_][a-zA-Z0-9_]*` with a 64-byte cap.
fn valid_ident(id: str) -> bool {
    let n = str.len(id)
    if n <= 0 || n > 64 { return false }
    let first = str.byte_at(id, 0)
    if !((first >= 65 && first <= 90) || (first >= 97 && first <= 122) || first == 95) {
        return false
    }
    var i: i64 = 1
    while i < n {
        let c = str.byte_at(id, i)
        if !((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95) {
            return false
        }
        i += 1
    }
    true
}

fn cron_finding(reason: str, code: str, detail: str) -> str {
    "fatal|cron_" + reason + "|" + code + "|" + detail
}

fn has_task_id(sched: CronScheduler, id: str) -> bool {
    var i: i64 = 0
    while i < sched.tasks.len() {
        if str.eq(sched.tasks[i].id, id) { return true }
        i += 1
    }
    false
}

fn fresh_state(sched: CronScheduler) -> CronScheduler {
    CronScheduler {
        tasks: sched.tasks.clone(),
        findings: sched.findings.clone(),
        ticks: sched.ticks,
        fired: sched.fired,
    }
}

/// Admits `task` only when every scheduling invariant holds and capacity remains.
/// Failures append one `fatal|cron_*` finding and return the unchanged state.
pub fn add_task(mut sched: CronScheduler, take task: CronTask) -> CronScheduler {
    if !valid_ident(task.id) {
        sched.findings.push(cron_finding("invalid_id", ERR_INVALID_SCHEDULE, task.id))
        return fresh_state(sched)
    }
    if str.len(task.tenant) == 0 {
        sched.findings.push(cron_finding("invalid_tenant", ERR_INVALID_SCHEDULE, task.id))
        return fresh_state(sched)
    }
    if task.interval_sec < 60 {
        sched.findings.push(cron_finding(
            "invalid_interval",
            ERR_INVALID_SCHEDULE,
            str.from_i64(task.interval_sec),
        ))
        return fresh_state(sched)
    }
    if task.next_due < 0 {
        sched.findings.push(cron_finding(
            "invalid_next_due",
            ERR_INVALID_SCHEDULE,
            str.from_i64(task.next_due),
        ))
        return fresh_state(sched)
    }
    if !valid_kind(task.kind) {
        sched.findings.push(cron_finding("invalid_kind", ERR_INVALID_SCHEDULE, task.kind))
        return fresh_state(sched)
    }
    if has_task_id(sched, task.id) {
        sched.findings.push(cron_finding("duplicate_id", ERR_INVALID_SCHEDULE, task.id))
        return fresh_state(sched)
    }
    if sched.tasks.len() >= MAX_TASKS {
        sched.findings.push(cron_finding(
            "queue_full",
            ERR_QUEUE_FULL,
            str.from_i64(sched.tasks.len()),
        ))
        return fresh_state(sched)
    }
    sched.tasks.push(task)
    fresh_state(sched)
}

/// Enabled tasks whose `next_due <= now_sec`, ordered by `(next_due, id)`.
/// `DueEvent.due_at` carries the task's scheduled `next_due`; `sched` is unchanged.
pub fn due_at(sched: CronScheduler, now_sec: i64) -> Vec[DueEvent] {
    var out = Vec[DueEvent].new()
    var taken = Vec[i64].new()
    var i: i64 = 0
    while i < sched.tasks.len() {
        taken.push(0)
        i += 1
    }
    var remaining: i64 = sched.tasks.len()
    while remaining > 0 {
        var best: i64 = -1
        var j: i64 = 0
        while j < sched.tasks.len() {
            if taken[j] == 0 {
                let t = sched.tasks[j]
                if t.enabled && t.next_due <= now_sec {
                    if best < 0 || t.next_due < sched.tasks[best].next_due
                        || (t.next_due == sched.tasks[best].next_due
                            && str.cmp(t.id, sched.tasks[best].id) < 0)
                    {
                        best = j
                    }
                }
            }
            j += 1
        }
        if best < 0 { break }
        taken[best] = 1
        let picked = sched.tasks[best]
        out.push(DueEvent {
            task_id: picked.id,
            tenant: picked.tenant,
            kind: picked.kind,
            payload_json: picked.payload_json,
            due_at: picked.next_due,
        })
        remaining -= 1
    }
    out
}

/// Next fire strictly after `now_sec`, aligned to `interval_sec` multiples.
fn next_fire(now_sec: i64, interval_sec: i64) -> i64 {
    var due = now_sec + interval_sec
    while due <= now_sec {
        due += interval_sec
    }
    due
}

/// Fires every due event once and advances each affected `next_due` past `now_sec`.
pub fn tick(mut sched: CronScheduler, now_sec: i64) -> CronScheduler {
    let events = due_at(sched, now_sec)
    var i: i64 = 0
    while i < events.len() {
        let id = events[i].task_id
        var j: i64 = 0
        while j < sched.tasks.len() {
            if str.eq(sched.tasks[j].id, id) {
                let interval_sec = sched.tasks[j].interval_sec
                sched.tasks[j].next_due = next_fire(now_sec, interval_sec)
                break
            }
            j += 1
        }
        i += 1
    }
    sched.ticks += 1
    sched.fired += events.len()
    fresh_state(sched)
}

/// Disables a scheduled task. Unknown ids append a finding without changing tasks.
pub fn pause_task(mut sched: CronScheduler, take id: str) -> CronScheduler {
    var i: i64 = 0
    while i < sched.tasks.len() {
        if str.eq(sched.tasks[i].id, id) {
            sched.tasks[i].enabled = false
            return fresh_state(sched)
        }
        i += 1
    }
    sched.findings.push(cron_finding("unknown_task", ERR_INVALID_SCHEDULE, id))
    fresh_state(sched)
}

/// Deterministic, validated JSON report of the scheduler state.
pub fn report_json(sched: CronScheduler) -> str {
    var enabled: i64 = 0
    var i: i64 = 0
    while i < sched.tasks.len() {
        if sched.tasks[i].enabled { enabled += 1 }
        i += 1
    }
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("tasks", sched.tasks.len())
    jb.kv_i64("enabled", enabled)
    jb.kv_i64("ticks", sched.ticks)
    jb.kv_i64("fired", sched.fired)
    jb.kv_i64("findings", sched.findings.len())
    jb.kv_i64("max_tasks", MAX_TASKS)
    jb.end_obj()
    let out = jb.finish()
    if validate(out) { out } else { "{}" }
}
