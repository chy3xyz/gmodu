//! Offline tests for the six heyhai Life Contract OS primitives.
//! Covers contract lifecycle, entitlement deduction, billing status,
//! journey SOP progression, fulfillment crisis guardrails, attribution splits,
//! tenant isolation, checked-arithmetic bounds and JSON reporting.

use std.str
use std.json.{JsonDoc, validate as json_valid}
use core.life_primitives as life

fn make_contract(take id: str, take tenant: str, take status: str, revision: i64) -> life.ContractState {
    life.ContractState {
        id: id,
        tenant: tenant,
        status: status,
        revision: revision,
        findings: StrVec.new(),
    }
}

fn make_entitlement(total: i64, used: i64, take cycle: str) -> life.EntitlementState {
    life.EntitlementState {
        id: "ent_1",
        tenant: "t1",
        total_units: total,
        used_units: used,
        reset_cycle: cycle,
        findings: StrVec.new(),
    }
}

fn make_billing(amount: i64, take status: str, due_at: i64) -> life.BillingState {
    life.BillingState {
        id: "bill_1",
        tenant: "t1",
        amount_cents: amount,
        status: status,
        due_at: due_at,
        findings: StrVec.new(),
    }
}

fn make_journey(take stage: str, sop_step: i64) -> life.JourneyState {
    life.JourneyState {
        id: "jour_1",
        tenant: "t1",
        stage: stage,
        sop_step: sop_step,
        findings: StrVec.new(),
    }
}

fn make_fulfillment(take event_type: str, take evidence: str, crisis_flag: bool) -> life.FulfillmentState {
    life.FulfillmentState {
        id: "ful_1",
        tenant: "t1",
        event_type: event_type,
        evidence_json: evidence,
        crisis_flag: crisis_flag,
        findings: StrVec.new(),
    }
}

fn make_attribution() -> life.AttributionState {
    life.AttributionState {
        id: "attr_1",
        tenant: "t1",
        legs: Vec[life.SplitLeg].new(),
        findings: StrVec.new(),
    }
}

fn make_leg(take beneficiary: str, rate_bps: i64) -> life.SplitLeg {
    life.SplitLeg { beneficiary_id: beneficiary, rate_bps: rate_bps }
}

fn expect_contract_reject(mut st: life.ContractState, take next: str, code: str) -> life.ContractState {
    let before = st.findings.len()
    let status_before = st.status
    let rev_before = st.revision
    let out = life.transition_contract(st, next)
    assert out.findings.len() == before + 1
    assert str.eq(out.status, status_before)
    assert out.revision == rev_before
    let f = out.findings.get(before)
    assert str.starts_with(f, "fatal|life_")
    assert str.contains(f, code)
    out
}

fn expect_entitlement_reject(mut st: life.EntitlementState, units: i64, code: str) -> life.EntitlementState {
    let before = st.findings.len()
    let used_before = st.used_units
    let out = life.consume_entitlement(st, units)
    assert out.findings.len() == before + 1
    assert out.used_units == used_before
    assert str.contains(out.findings.get(before), "fatal|life_")
    assert str.contains(out.findings.get(before), code)
    out
}

fn expect_journey_reject(mut st: life.JourneyState, take next: str, code: str) -> life.JourneyState {
    let before = st.findings.len()
    let stage_before = st.stage
    let step_before = st.sop_step
    let out = life.advance_journey(st, next)
    assert out.findings.len() == before + 1
    assert str.eq(out.stage, stage_before)
    assert out.sop_step == step_before
    let f = out.findings.get(before)
    assert str.starts_with(f, "fatal|life_")
    assert str.contains(f, code)
    out
}

fn expect_fulfillment_reject(
    mut st: life.FulfillmentState,
    take event_type: str,
    take evidence: str,
    crisis_flag: bool,
    code: str,
) -> life.FulfillmentState {
    let before = st.findings.len()
    let type_before = st.event_type
    let ev_before = st.evidence_json
    let flag_before = st.crisis_flag
    let out = life.record_fulfillment(st, event_type, evidence, crisis_flag)
    assert out.findings.len() == before + 1
    assert str.eq(out.event_type, type_before)
    assert str.eq(out.evidence_json, ev_before)
    assert out.crisis_flag == flag_before
    let f = out.findings.get(before)
    assert str.starts_with(f, "fatal|life_")
    assert str.contains(f, code)
    out
}

fn expect_leg_reject(mut st: life.AttributionState, take leg: life.SplitLeg, code: str) -> life.AttributionState {
    let before = st.findings.len()
    let count_before = st.legs.len()
    let out = life.add_split_leg(st, leg)
    assert out.findings.len() == before + 1
    assert out.legs.len() == count_before
    let f = out.findings.get(before)
    assert str.starts_with(f, "fatal|life_")
    assert str.contains(f, code)
    out
}

test "valid_tenant enforces required printable bounded tenant identity" {
    assert life.valid_tenant("t1")
    assert life.valid_tenant("tenant_a")
    assert life.valid_tenant("t-7")
    assert life.valid_tenant("10086")
    assert life.valid_tenant(str.repeat("a", 64))

    assert !life.valid_tenant("")
    assert !life.valid_tenant("   ")
    assert !life.valid_tenant(" t1")
    assert !life.valid_tenant("t1\n")
    assert !life.valid_tenant("t1;DROP")
    assert !life.valid_tenant(str.repeat("a", 65))
    assert str.eq(life.CONTRACT_DRAFT, "draft")
    assert str.eq(life.CONTRACT_PENDING_SIGN, "pending_sign")
    assert str.eq(life.CONTRACT_ACTIVE, "active")
    assert str.eq(life.CONTRACT_RENEWING, "renewing")
    assert str.eq(life.CONTRACT_EXPIRED, "expired")
    assert life.MAX_RATE_BPS == 10000
}

test "transition_contract follows the strict lifecycle graph and increments revision" {
    var st = make_contract("c_1", "t1", life.CONTRACT_DRAFT, 0)
    st = life.transition_contract(st, life.CONTRACT_PENDING_SIGN)
    assert st.findings.len() == 0
    assert str.eq(st.status, life.CONTRACT_PENDING_SIGN)
    assert st.revision == 1

    st = life.transition_contract(st, life.CONTRACT_ACTIVE)
    assert str.eq(st.status, life.CONTRACT_ACTIVE)
    assert st.revision == 2

    st = life.transition_contract(st, life.CONTRACT_RENEWING)
    assert str.eq(st.status, life.CONTRACT_RENEWING)
    assert st.revision == 3

    st = life.transition_contract(st, life.CONTRACT_ACTIVE)
    assert st.revision == 4
    st = life.transition_contract(st, life.CONTRACT_EXPIRED)
    assert str.eq(st.status, life.CONTRACT_EXPIRED)
    assert st.revision == 5

    // expired is terminal
    st = expect_contract_reject(st, life.CONTRACT_ACTIVE, life.ERR_INVALID_TRANSITION)
    st = expect_contract_reject(st, life.CONTRACT_EXPIRED, life.ERR_INVALID_TRANSITION)
    assert st.revision == 5
}

test "transition_contract rejects skips self transitions cancelled and bad tenants" {
    var st = expect_contract_reject(
        make_contract("c_1", "t1", life.CONTRACT_DRAFT, 0),
        life.CONTRACT_ACTIVE,
        life.ERR_INVALID_TRANSITION,
    )
    st = expect_contract_reject(st, life.CONTRACT_DRAFT, life.ERR_INVALID_TRANSITION)
    st = expect_contract_reject(st, "cancelled", life.ERR_INVALID_STATE)
    st = expect_contract_reject(st, "unknown", life.ERR_INVALID_STATE)
    st = life.transition_contract(st, life.CONTRACT_PENDING_SIGN)
    assert st.findings.len() == 4
    assert str.eq(st.status, life.CONTRACT_PENDING_SIGN)
    assert st.revision == 1

    st = expect_contract_reject(st, life.CONTRACT_RENEWING, life.ERR_INVALID_TRANSITION)
    st = expect_contract_reject(st, life.CONTRACT_EXPIRED, life.ERR_INVALID_TRANSITION)
    st = expect_contract_reject(st, "cancelled", life.ERR_INVALID_STATE)

    let bad_tenant = life.transition_contract(
        make_contract("c_1", "", life.CONTRACT_DRAFT, 0),
        life.CONTRACT_PENDING_SIGN,
    )
    assert str.eq(bad_tenant.status, life.CONTRACT_DRAFT)
    assert bad_tenant.revision == 0
    assert str.contains(bad_tenant.findings.get(0), life.ERR_INVALID_TENANT)

    let corrupt = expect_contract_reject(
        make_contract("c_1", "t1", "bogus", 0),
        life.CONTRACT_PENDING_SIGN,
        life.ERR_INVALID_STATE,
    )
    assert corrupt.findings.len() == 1
}

test "consume_entitlement deducts only within remaining units and whitelisted cycles" {
    var st = make_entitlement(10, 2, life.RESET_MONTHLY)
    st = life.consume_entitlement(st, 3)
    assert st.used_units == 5
    assert st.findings.len() == 0
    st = life.consume_entitlement(st, 5)
    assert st.used_units == 10
    assert st.findings.len() == 0

    st = expect_entitlement_reject(st, 1, life.ERR_INVALID_UNITS)
    st = expect_entitlement_reject(st, 0, life.ERR_INVALID_UNITS)
    st = expect_entitlement_reject(st, -4, life.ERR_INVALID_UNITS)
    assert st.used_units == 10
    assert st.findings.len() == 3
    assert str.starts_with(st.findings.get(0), "fatal|life_over_limit|")

    let daily = life.consume_entitlement(make_entitlement(1, 0, life.RESET_DAILY), 1)
    assert daily.used_units == 1
    assert daily.findings.len() == 0
    let none = life.consume_entitlement(make_entitlement(1, 0, life.RESET_NONE), 1)
    assert none.used_units == 1

    let bad_cycle = life.consume_entitlement(make_entitlement(10, 0, "weekly"), 1)
    assert bad_cycle.used_units == 0
    assert str.contains(bad_cycle.findings.get(0), "fatal|life_invalid_reset_cycle|")

    let over_used = life.consume_entitlement(make_entitlement(5, 9, life.RESET_NONE), 1)
    assert over_used.used_units == 9
    assert str.contains(over_used.findings.get(0), "fatal|life_invalid_entitlement|")
}

test "mark_billing accepts whitelisted statuses and rejects invalid due_at or amount" {
    var st = make_billing(19900, life.BILLING_DUE, 1700000000)
    st = life.mark_billing(st, life.BILLING_PAID, 1700000100)
    assert str.eq(st.status, life.BILLING_PAID)
    assert st.due_at == 1700000000
    assert st.findings.len() == 0
    st = life.mark_billing(st, life.BILLING_OVERDUE, 1700000200)
    assert str.eq(st.status, life.BILLING_OVERDUE)
    st = life.mark_billing(st, life.BILLING_VOID, 1700000300)
    assert str.eq(st.status, life.BILLING_VOID)
    assert st.findings.len() == 0

    let before = st.findings.len()
    st = life.mark_billing(st, "refunded", 1700000400)
    assert st.findings.len() == before + 1
    assert str.eq(st.status, life.BILLING_VOID)
    assert str.contains(st.findings.get(before), life.ERR_INVALID_STATE)

    let no_due = life.mark_billing(make_billing(100, life.BILLING_DUE, 0), life.BILLING_PAID, 100)
    assert str.eq(no_due.status, life.BILLING_DUE)
    assert str.contains(no_due.findings.get(0), life.ERR_INVALID_BILLING)
    assert str.contains(no_due.findings.get(0), "invalid_due_at")

    let neg_amount = life.mark_billing(make_billing(-1, life.BILLING_DUE, 10), life.BILLING_PAID, 100)
    assert str.eq(neg_amount.status, life.BILLING_DUE)
    assert str.contains(neg_amount.findings.get(0), "invalid_amount")

    let neg_now = life.mark_billing(make_billing(100, life.BILLING_DUE, 10), life.BILLING_PAID, -1)
    assert str.eq(neg_now.status, life.BILLING_DUE)
    assert str.contains(neg_now.findings.get(0), "invalid_time")
}

test "advance_journey progresses one SOP stage and step at a time" {
    var st = make_journey(life.STAGE_INTAKE, 0)
    st = life.advance_journey(st, life.STAGE_ASSESSMENT)
    assert str.eq(st.stage, life.STAGE_ASSESSMENT)
    assert st.sop_step == 1
    st = life.advance_journey(st, life.STAGE_PLANNING)
    st = life.advance_journey(st, life.STAGE_ACTIVE)
    st = life.advance_journey(st, life.STAGE_REVIEW)
    st = life.advance_journey(st, life.STAGE_COMPLETED)
    assert st.sop_step == 5
    assert st.findings.len() == 0

    st = expect_journey_reject(st, life.STAGE_COMPLETED, life.ERR_INVALID_TRANSITION)
    st = expect_journey_reject(st, life.STAGE_REVIEW, life.ERR_INVALID_TRANSITION)
    st = expect_journey_reject(st, life.STAGE_INTAKE, life.ERR_INVALID_TRANSITION)
    st = expect_journey_reject(st, "done", life.ERR_INVALID_JOURNEY)
    assert st.sop_step == 5

    let skip = expect_journey_reject(make_journey(life.STAGE_INTAKE, 0), life.STAGE_PLANNING, life.ERR_INVALID_TRANSITION)
    assert skip.sop_step == 0
    let bad_step = life.advance_journey(make_journey(life.STAGE_INTAKE, -1), life.STAGE_ASSESSMENT)
    assert str.eq(bad_step.stage, life.STAGE_INTAKE)
    assert str.contains(bad_step.findings.get(0), "invalid_sop_step")
}

test "record_fulfillment enforces crisis guardrails and JSON evidence" {
    var st = make_fulfillment(life.EVENT_CHECK_IN, "", false)
    st = life.record_fulfillment(st, life.EVENT_CHECK_IN, r#"{"streak":3}"#, false)
    assert str.eq(st.event_type, life.EVENT_CHECK_IN)
    assert str.eq(st.evidence_json, r#"{"streak":3}"#)
    assert !st.crisis_flag
    assert st.findings.len() == 0

    st = life.record_fulfillment(st, life.EVENT_CRISIS, r#"{"severity":"high","reviewer":"r1"}"#, true)
    assert str.eq(st.event_type, life.EVENT_CRISIS)
    assert st.crisis_flag
    assert st.findings.len() == 0

    st = expect_fulfillment_reject(st, life.EVENT_MOOD, "", true, "unexpected_crisis_flag")
    st = expect_fulfillment_reject(st, "journal", "", false, life.ERR_INVALID_EVENT)
    st = expect_fulfillment_reject(st, life.EVENT_CRISIS, "", true, "missing_evidence")
    st = expect_fulfillment_reject(st, life.EVENT_CRISIS, r#"{"a":}"#, true, "invalid_evidence_json")
    st = expect_fulfillment_reject(st, life.EVENT_MILESTONE, "not-json", false, "invalid_evidence_json")
    assert str.eq(st.event_type, life.EVENT_CRISIS)
    assert st.findings.len() == 5

    let missing_flag = life.record_fulfillment(
        make_fulfillment(life.EVENT_ASSESSMENT, "", false),
        life.EVENT_CRISIS,
        r#"{"severity":1}"#,
        false,
    )
    assert str.eq(missing_flag.event_type, life.EVENT_ASSESSMENT)
    assert str.contains(missing_flag.findings.get(0), "crisis_flag_required")
    // Evidence body is never leaked into findings.
    assert !str.contains(missing_flag.findings.get(0), "severity")
}

test "add_split_leg enforces ident rate bounds uniqueness and 10000 bps cap" {
    var st = make_attribution()
    st = life.add_split_leg(st, make_leg("advisor_li", 6000))
    st = life.add_split_leg(st, make_leg("platform", 2500))
    st = life.add_split_leg(st, make_leg("supervisor", 1500))
    assert st.legs.len() == 3
    assert st.findings.len() == 0
    assert str.eq(st.legs[0].beneficiary_id, "advisor_li")
    assert st.legs[2].rate_bps == 1500

    st = expect_leg_reject(st, make_leg("platform", 100), "duplicate_beneficiary")
    st = expect_leg_reject(st, make_leg("extra_leg", 1), "rate_overflow")
    st = expect_leg_reject(st, make_leg("1bad", 100), "invalid_beneficiary")
    st = expect_leg_reject(st, make_leg("bad-id", 100), "invalid_beneficiary")
    st = expect_leg_reject(st, make_leg("", 100), "invalid_beneficiary")
    st = expect_leg_reject(st, make_leg("negative", -1), "invalid_rate")
    st = expect_leg_reject(st, make_leg("too_big", 10001), "invalid_rate")
    assert st.legs.len() == 3
    assert st.findings.len() == 7

    let zero = life.add_split_leg(make_attribution(), make_leg("zero_bps", 0))
    assert zero.legs.len() == 1
    assert zero.legs[0].rate_bps == 0
    assert zero.findings.len() == 0
}

test "all primitives fail closed on invalid tenant without changing domain state" {
    let c = life.transition_contract(make_contract("c_1", "", life.CONTRACT_DRAFT, 0), life.CONTRACT_PENDING_SIGN)
    assert str.eq(c.status, life.CONTRACT_DRAFT)
    assert c.revision == 0
    assert str.contains(c.findings.get(0), life.ERR_INVALID_TENANT)

    var e = make_entitlement(10, 1, life.RESET_NONE)
    e.tenant = "bad tenant"
    let e2 = life.consume_entitlement(e, 1)
    assert e2.used_units == 1
    assert str.contains(e2.findings.get(0), life.ERR_INVALID_TENANT)

    var b = make_billing(100, life.BILLING_DUE, 10)
    b.tenant = "   "
    let b2 = life.mark_billing(b, life.BILLING_PAID, 20)
    assert str.eq(b2.status, life.BILLING_DUE)
    assert str.contains(b2.findings.get(0), life.ERR_INVALID_TENANT)

    var j = make_journey(life.STAGE_INTAKE, 0)
    j.tenant = ""
    let j2 = life.advance_journey(j, life.STAGE_ASSESSMENT)
    assert str.eq(j2.stage, life.STAGE_INTAKE)
    assert j2.sop_step == 0
    assert str.contains(j2.findings.get(0), life.ERR_INVALID_TENANT)

    var f = make_fulfillment(life.EVENT_CHECK_IN, "", false)
    f.tenant = "t1\n"
    let f2 = life.record_fulfillment(f, life.EVENT_MOOD, r#"{"mood":4}"#, false)
    assert str.eq(f2.event_type, life.EVENT_CHECK_IN)
    assert str.eq(f2.evidence_json, "")
    assert str.contains(f2.findings.get(0), life.ERR_INVALID_TENANT)

    var a = make_attribution()
    a.tenant = ""
    let a2 = life.add_split_leg(a, make_leg("advisor_li", 5000))
    assert a2.legs.len() == 0
    assert str.contains(a2.findings.get(0), life.ERR_INVALID_TENANT)
}

test "report_json emits validated contract summary without evidence payloads" {
    var st = make_contract("c_100", "t1", life.CONTRACT_DRAFT, 0)
    let r0 = life.report_json(st)
    assert json_valid(r0)
    let d0 = JsonDoc.parse(r0)
    assert str.eq(d0.get_str("id"), "c_100")
    assert str.eq(d0.get_str("tenant"), "t1")
    assert str.eq(d0.get_str("status"), "draft")
    assert d0.get_i64("revision") == 0
    assert d0.get_i64("findings_count") == 0
    assert d0.path_len("findings") == 0
    assert !str.contains(r0, "evidence")

    st = make_contract("c_100", "t1", life.CONTRACT_DRAFT, 0)
    st = life.transition_contract(st, "cancelled")
    st = life.transition_contract(st, life.CONTRACT_PENDING_SIGN)
    let r1 = life.report_json(st)
    var mirror = make_contract("c_100", "t1", life.CONTRACT_DRAFT, 0)
    mirror = life.transition_contract(mirror, "cancelled")
    mirror = life.transition_contract(mirror, life.CONTRACT_PENDING_SIGN)
    let r2 = life.report_json(mirror)
    assert str.eq(r1, r2)
    assert json_valid(r1)
    let d1 = JsonDoc.parse(r1)
    assert str.eq(d1.get_str("status"), life.CONTRACT_PENDING_SIGN)
    assert d1.get_i64("revision") == 1
    assert d1.get_i64("findings_count") == 1
    assert d1.path_len("findings") == 1
    assert str.contains(r1, "fatal|life_invalid_status|" + life.ERR_INVALID_STATE)
}

test "six primitives compose into one closed healing lifecycle" {
    var c = make_contract("hc_1", "t7", life.CONTRACT_DRAFT, 0)
    c = life.transition_contract(c, life.CONTRACT_PENDING_SIGN)
    c = life.transition_contract(c, life.CONTRACT_ACTIVE)

    var e = make_entitlement(12, 0, life.RESET_DAILY)
    e.tenant = "t7"
    e = life.consume_entitlement(e, 4)
    e = life.consume_entitlement(e, 8)
    assert e.used_units == 12

    var b = make_billing(29900, life.BILLING_DUE, 1700000000)
    b.tenant = "t7"
    b = life.mark_billing(b, life.BILLING_PAID, 1700000100)
    assert str.eq(b.status, life.BILLING_PAID)

    var j = make_journey(life.STAGE_INTAKE, 0)
    j.tenant = "t7"
    j = life.advance_journey(j, life.STAGE_ASSESSMENT)
    j = life.advance_journey(j, life.STAGE_PLANNING)
    assert j.sop_step == 2

    var f = make_fulfillment(life.EVENT_CHECK_IN, "", false)
    f.tenant = "t7"
    f = life.record_fulfillment(f, life.EVENT_MOOD, r#"{"score":4}"#, false)
    f = life.record_fulfillment(f, life.EVENT_CRISIS, r#"{"severity":"high"}"#, true)
    assert f.crisis_flag

    var a = make_attribution()
    a.tenant = "t7"
    a = life.add_split_leg(a, make_leg("advisor_li", 7000))
    a = life.add_split_leg(a, make_leg("platform", 3000))
    assert a.legs.len() == 2
    assert a.findings.len() == 0
    assert c.findings.len() == 0
    assert e.findings.len() == 0
    assert b.findings.len() == 0
    assert j.findings.len() == 0
    assert f.findings.len() == 0
    assert json_valid(life.report_json(c))
}

test "checked arithmetic bounds hold at revision sop step and split capacity" {
    let max_rev = expect_contract_reject(
        make_contract("c_1", "t1", life.CONTRACT_DRAFT, life.MAX_REVISION),
        life.CONTRACT_PENDING_SIGN,
        "revision_overflow",
    )
    assert max_rev.revision == life.MAX_REVISION

    let max_step = life.advance_journey(
        make_journey(life.STAGE_INTAKE, life.MAX_SOP_STEP),
        life.STAGE_ASSESSMENT,
    )
    assert str.eq(max_step.stage, life.STAGE_INTAKE)
    assert max_step.sop_step == life.MAX_SOP_STEP
    assert str.contains(max_step.findings.get(0), "invalid_sop_step")

    var a = make_attribution()
    var i: i64 = 0
    while i < life.MAX_LEGS {
        let name = "ben_" + str.from_i64(i)
        a = life.add_split_leg(a, make_leg(name, 0))
        assert a.legs.len() == i + 1
        i += 1
    }
    assert a.findings.len() == 0
    a = expect_leg_reject(a, make_leg("one_too_many", 0), "too_many_legs")
    assert a.legs.len() == life.MAX_LEGS
}
