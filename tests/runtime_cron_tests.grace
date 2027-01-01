//! Offline tests for the pure cron / SOP scheduling state machine.
//! Covers admission validation, fail-closed findings, deterministic due events,
//! tick advancement, pause, JSON reporting and the 128-task bound.

use std.str
use std.json.{JsonDoc, validate as json_valid}
use runtime.cron

fn empty_sched() -> cron.CronScheduler {
    cron.CronScheduler {
        tasks: Vec[cron.CronTask].new(),
        findings: StrVec.new(),
        ticks: 0,
        fired: 0,
    }
}

fn make_task(take id: str, take tenant: str, take kind: str, interval_sec: i64, next_due: i64) -> cron.CronTask {
    cron.CronTask {
        id: id,
        tenant: tenant,
        kind: kind,
        interval_sec: interval_sec,
        next_due: next_due,
        payload_json: "{}",
        enabled: true,
    }
}

fn expect_reject(mut s: cron.CronScheduler, take t: cron.CronTask, code: str) -> cron.CronScheduler {
    let before = s.findings.len()
    let tasks_before = s.tasks.len()
    let ticks_before = s.ticks
    let fired_before = s.fired
    let out = cron.add_task(s, t)
    assert out.findings.len() == before + 1
    assert out.tasks.len() == tasks_before
    assert out.ticks == ticks_before
    assert out.fired == fired_before
    let f = out.findings.get(before)
    assert str.starts_with(f, "fatal|cron_")
    assert str.contains(f, code)
    out
}

fn count_enabled(s: cron.CronScheduler) -> i64 {
    var n: i64 = 0
    var i: i64 = 0
    while i < s.tasks.len() {
        if s.tasks[i].enabled { n += 1 }
        i += 1
    }
    n
}

test "valid_kind accepts only the three healing SOP kinds" {
    assert cron.valid_kind("sop_step")
    assert cron.valid_kind("renewal_reminder")
    assert cron.valid_kind("assessment_followup")

    assert !cron.valid_kind("")
    assert !cron.valid_kind("SOP_STEP")
    assert !cron.valid_kind("sop_step ")
    assert !cron.valid_kind("cron_job")
    assert !cron.valid_kind("assessment_followup_v2")
    assert !cron.valid_kind("sop_step; DROP TABLE life_contract")
    assert str.eq(cron.ERR_INVALID_SCHEDULE, "invalid_schedule")
    assert str.eq(cron.ERR_QUEUE_FULL, "cron_queue_full")
    assert cron.MAX_TASKS == 128
}

test "add_task rejects bad id tenant interval due time and kind fail-closed" {
    var s = empty_sched()
    s = expect_reject(s, make_task("", "t1", "sop_step", 60, 0), cron.ERR_INVALID_SCHEDULE)
    s = expect_reject(s, make_task("1bad", "t1", "sop_step", 60, 0), cron.ERR_INVALID_SCHEDULE)
    s = expect_reject(s, make_task("bad-id", "t1", "sop_step", 60, 0), cron.ERR_INVALID_SCHEDULE)
    s = expect_reject(s, make_task("bad.id", "t1", "sop_step", 60, 0), cron.ERR_INVALID_SCHEDULE)
    s = expect_reject(s, make_task("bad id", "t1", "sop_step", 60, 0), cron.ERR_INVALID_SCHEDULE)
    s = expect_reject(s, make_task(str.repeat("a", 65), "t1", "sop_step", 60, 0), cron.ERR_INVALID_SCHEDULE)
    s = expect_reject(s, make_task("good_task", "", "sop_step", 60, 0), cron.ERR_INVALID_SCHEDULE)
    s = expect_reject(s, make_task("good_task", "t1", "sop_step", 59, 0), cron.ERR_INVALID_SCHEDULE)
    s = expect_reject(s, make_task("good_task", "t1", "sop_step", -60, 0), cron.ERR_INVALID_SCHEDULE)
    s = expect_reject(s, make_task("good_task", "t1", "sop_step", 60, -1), cron.ERR_INVALID_SCHEDULE)
    s = expect_reject(s, make_task("good_task", "t1", "unknown_kind", 60, 0), cron.ERR_INVALID_SCHEDULE)
    assert s.tasks.len() == 0
    assert s.findings.len() == 11
    assert str.starts_with(s.findings.get(0), "fatal|cron_invalid_id|")
    assert str.starts_with(s.findings.get(6), "fatal|cron_invalid_tenant|")
    assert str.starts_with(s.findings.get(7), "fatal|cron_invalid_interval|")
    assert str.starts_with(s.findings.get(9), "fatal|cron_invalid_next_due|")
    assert str.starts_with(s.findings.get(10), "fatal|cron_invalid_kind|")

    let acceptable = make_task(str.repeat("A", 64), "t1", "sop_step", 60, 0)
    let ok = cron.add_task(s, acceptable)
    assert ok.tasks.len() == 1
    assert ok.findings.len() == 11
    assert ok.tasks[0].interval_sec == 60
    assert ok.tasks[0].next_due == 0
}

test "add_task rejects duplicate ids fail-closed" {
    var s = empty_sched()
    s = cron.add_task(s, make_task("renew_1", "tenant_a", "renewal_reminder", 3600, 100))
    assert s.tasks.len() == 1
    s = expect_reject(s, make_task("renew_1", "tenant_b", "sop_step", 120, 500), cron.ERR_INVALID_SCHEDULE)
    assert s.findings.get(0) == "fatal|cron_duplicate_id|invalid_schedule|renew_1"
    assert s.tasks.len() == 1
    assert str.eq(s.tasks[0].tenant, "tenant_a")
    assert str.eq(s.tasks[0].kind, "renewal_reminder")
}

test "due_at filters tenants enabled and due time with stable ordering" {
    var s = empty_sched()
    s = cron.add_task(s, make_task("t_b", "tenant_b", "sop_step", 60, 500))
    s = cron.add_task(s, make_task("a_tie", "tenant_a", "assessment_followup", 60, 500))
    s = cron.add_task(s, make_task("z_tie", "tenant_b", "renewal_reminder", 60, 500))
    s = cron.add_task(s, make_task("early", "tenant_c", "sop_step", 60, 100))
    s = cron.add_task(s, make_task("future", "tenant_a", "sop_step", 60, 1001))
    s = cron.add_task(s, make_task("disabled_due", "tenant_a", "sop_step", 60, 50))
    s = cron.pause_task(s, "disabled_due")
    assert s.findings.len() == 0

    let events = cron.due_at(s, 1000)
    assert events.len() == 4
    assert str.eq(events[0].task_id, "early")
    assert events[0].due_at == 100
    assert str.eq(events[0].tenant, "tenant_c")
    assert str.eq(events[1].task_id, "a_tie")
    assert events[1].due_at == 500
    assert str.eq(events[1].kind, "assessment_followup")
    assert str.eq(events[2].task_id, "t_b")
    assert str.eq(events[2].tenant, "tenant_b")
    assert str.eq(events[2].payload_json, "{}")
    assert str.eq(events[3].task_id, "z_tie")
    assert events[3].due_at == 500
    assert str.eq(events[3].kind, "renewal_reminder")

    // due_at is pure: no task or counter mutation.
    assert s.tasks.len() == 6
    assert count_enabled(s) == 5
    assert s.tasks[3].next_due == 100
    assert s.ticks == 0
    assert s.fired == 0
    assert s.findings.len() == 0
}

test "tick fires due tasks once and advances next_due past now_sec" {
    var s = empty_sched()
    s = cron.add_task(s, make_task("step_1", "t1", "sop_step", 60, 100))
    s = cron.add_task(s, make_task("renew_1", "t2", "renewal_reminder", 300, 950))
    s = cron.add_task(s, make_task("future_1", "t1", "assessment_followup", 600, 5000))
    s = cron.add_task(s, make_task("paused_1", "t1", "sop_step", 60, 50))
    s = cron.pause_task(s, "paused_1")

    s = cron.tick(s, 1000)
    assert s.ticks == 1
    assert s.fired == 2
    assert s.tasks[0].next_due == 1060
    assert s.tasks[1].next_due == 1300
    assert s.tasks[2].next_due == 5000
    assert !s.tasks[3].enabled
    assert cron.due_at(s, 1000).len() == 0

    // Same timestamp does not re-fire anything.
    s = cron.tick(s, 1000)
    assert s.ticks == 2
    assert s.fired == 2
    assert cron.due_at(s, 1000).len() == 0

    // At the next due instant only step_1 fires.
    s = cron.tick(s, 1060)
    assert s.ticks == 3
    assert s.fired == 3
    assert s.tasks[0].next_due == 1120
    assert s.tasks[1].next_due == 1300
    assert cron.due_at(s, 1060).len() == 0

    // A heavily overdue task still fires exactly once and jumps past now_sec.
    s = cron.add_task(s, make_task("late_1", "t3", "sop_step", 120, 0))
    s = cron.tick(s, 100000)
    assert s.fired == 7
    assert s.tasks[0].next_due == 100060
    assert s.tasks[1].next_due == 100300
    assert s.tasks[2].next_due == 100600
    assert s.tasks[s.tasks.len() - 1].next_due == 100120
    assert cron.due_at(s, 100000).len() == 0
}

test "pause_task disables matching task and records unknown ids" {
    var s = empty_sched()
    s = cron.add_task(s, make_task("a", "t1", "sop_step", 60, 10))
    s = cron.add_task(s, make_task("b", "t2", "sop_step", 60, 10))
    assert count_enabled(s) == 2
    assert cron.due_at(s, 100).len() == 2

    s = cron.pause_task(s, "a")
    assert s.findings.len() == 0
    assert count_enabled(s) == 1
    assert !s.tasks[0].enabled
    assert s.tasks[1].enabled
    assert cron.due_at(s, 100).len() == 1
    assert str.eq(cron.due_at(s, 100)[0].task_id, "b")

    // Idempotent pause, no extra finding.
    s = cron.pause_task(s, "a")
    assert s.findings.len() == 0
    assert count_enabled(s) == 1

    s = cron.pause_task(s, "missing")
    assert s.findings.len() == 1
    assert str.starts_with(s.findings.get(0), "fatal|cron_unknown_task|")
    assert str.contains(s.findings.get(0), cron.ERR_INVALID_SCHEDULE)
    assert s.tasks.len() == 2
    assert count_enabled(s) == 1
}

test "report_json returns stable validated JSON with accurate counts" {
    var s = empty_sched()
    let r0 = cron.report_json(s)
    assert json_valid(r0)
    let d0 = JsonDoc.parse(r0)
    assert d0.get_i64("tasks") == 0
    assert d0.get_i64("enabled") == 0
    assert d0.get_i64("ticks") == 0
    assert d0.get_i64("fired") == 0
    assert d0.get_i64("findings") == 0
    assert d0.get_i64("max_tasks") == 128

    s = cron.add_task(s, make_task("a", "t1", "sop_step", 60, 10))
    s = cron.add_task(s, make_task("b", "t2", "sop_step", 60, 10))
    s = cron.pause_task(s, "b")
    s = cron.tick(s, 100)
    s = cron.pause_task(s, "no_such_task")

    let r1 = cron.report_json(s)
    let r2 = cron.report_json(s)
    assert str.eq(r1, r2)
    assert json_valid(r1)
    let d = JsonDoc.parse(r1)
    assert d.get_i64("tasks") == 2
    assert d.get_i64("enabled") == 1
    assert d.get_i64("ticks") == 1
    assert d.get_i64("fired") == 1
    assert d.get_i64("findings") == 1
    assert d.get_i64("max_tasks") == 128
    assert str.contains(r1, "\"tasks\":2")
    assert str.contains(r1, "\"enabled\":1")
}

test "MAX_TASKS boundary admits 128 tasks and rejects the 129th" {
    var s = empty_sched()
    var i: i64 = 0
    while i < cron.MAX_TASKS {
        let id = "task_" + str.from_i64(i)
        s = cron.add_task(s, make_task(id, "tenant_a", "sop_step", 60, i))
        assert s.tasks.len() == i + 1
        i += 1
    }
    assert s.findings.len() == 0
    assert count_enabled(s) == 128

    s = expect_reject(s, make_task("task_128", "tenant_b", "sop_step", 60, 0), cron.ERR_QUEUE_FULL)
    assert str.starts_with(s.findings.get(0), "fatal|cron_queue_full|")
    assert s.tasks.len() == 128
    assert count_enabled(s) == 128

    // Pausing does not release a slot in the bounded task table.
    s = cron.pause_task(s, "task_0")
    s = expect_reject(s, make_task("task_extra", "tenant_b", "sop_step", 60, 0), cron.ERR_QUEUE_FULL)
    assert s.findings.len() == 2
    assert s.tasks.len() == 128

    let raw = cron.report_json(s)
    assert json_valid(raw)
    let doc = JsonDoc.parse(raw)
    assert doc.get_i64("tasks") == 128
    assert doc.get_i64("enabled") == 127
    assert doc.get_i64("findings") == 2
}
