//! Offline tests for `core.life_service` — pure-value end-to-end healing
//! orchestration over the six life primitives. Covers tenant isolation,
//! event-key idempotency, lead intake, crisis guardrails, contract activation,
//! entitlement consumption, billing settlement and safe JSON reporting.

use std.str
use std.json.{JsonDoc, validate as json_valid}
use core.life_primitives as life
use core.life_service as svc

fn mk_input(
    take tenant: str,
    take key: str,
    take actor: str,
    take payload: str,
) -> svc.ServiceInput {
    svc.ServiceInput {
        tenant: tenant,
        event_key: key,
        actor_id: actor,
        payload_json: payload,
    }
}

fn cp(s: str) -> str {
    str.concat(s, "")
}

fn clone_input(i: svc.ServiceInput) -> svc.ServiceInput {
    mk_input(cp(i.tenant), cp(i.event_key), cp(i.actor_id), cp(i.payload_json))
}

fn clone_state(s: svc.ServiceState) -> svc.ServiceState {
    svc.ServiceState {
        tenant: cp(s.tenant),
        contract: life.ContractState {
            id: cp(s.contract.id),
            tenant: cp(s.contract.tenant),
            status: cp(s.contract.status),
            revision: s.contract.revision,
            findings: s.contract.findings.clone(),
        },
        entitlement: life.EntitlementState {
            id: cp(s.entitlement.id),
            tenant: cp(s.entitlement.tenant),
            total_units: s.entitlement.total_units,
            used_units: s.entitlement.used_units,
            reset_cycle: cp(s.entitlement.reset_cycle),
            findings: s.entitlement.findings.clone(),
        },
        billing: life.BillingState {
            id: cp(s.billing.id),
            tenant: cp(s.billing.tenant),
            amount_cents: s.billing.amount_cents,
            status: cp(s.billing.status),
            due_at: s.billing.due_at,
            findings: s.billing.findings.clone(),
        },
        journey: life.JourneyState {
            id: cp(s.journey.id),
            tenant: cp(s.journey.tenant),
            stage: cp(s.journey.stage),
            sop_step: s.journey.sop_step,
            findings: s.journey.findings.clone(),
        },
        fulfillment: life.FulfillmentState {
            id: cp(s.fulfillment.id),
            tenant: cp(s.fulfillment.tenant),
            event_type: cp(s.fulfillment.event_type),
            evidence_json: cp(s.fulfillment.evidence_json),
            crisis_flag: s.fulfillment.crisis_flag,
            findings: s.fulfillment.findings.clone(),
        },
        attribution: life.AttributionState {
            id: cp(s.attribution.id),
            tenant: cp(s.attribution.tenant),
            legs: s.attribution.legs.clone(),
            findings: s.attribution.findings.clone(),
        },
        seen_keys: s.seen_keys.clone(),
        findings: s.findings.clone(),
        processed: s.processed,
    }
}

fn assert_reject(before: svc.ServiceState, after: svc.ServiceState, code: str) {
    assert after.findings.len() == before.findings.len() + 1
    assert after.processed == before.processed
    assert after.seen_keys.len() == before.seen_keys.len()
    assert str.eq(after.contract.status, before.contract.status)
    assert after.contract.revision == before.contract.revision
    assert after.entitlement.used_units == before.entitlement.used_units
    assert str.eq(after.billing.status, before.billing.status)
    assert str.eq(after.journey.stage, before.journey.stage)
    assert after.journey.sop_step == before.journey.sop_step
    assert str.eq(after.fulfillment.event_type, before.fulfillment.event_type)
    assert str.eq(after.fulfillment.evidence_json, before.fulfillment.evidence_json)
    assert after.fulfillment.crisis_flag == before.fulfillment.crisis_flag
    let f = after.findings.get(after.findings.len() - 1)
    assert str.starts_with(f, "fatal|life_service_")
    assert str.contains(f, code)
}

test "new_state initializes six primitives consistently and rejects illegal tenant" {
    let st = svc.new_state("t7")
    assert str.eq(st.tenant, "t7")
    assert str.eq(st.contract.id, "c_t7")
    assert str.eq(st.contract.tenant, "t7")
    assert str.eq(st.contract.status, life.CONTRACT_DRAFT)
    assert st.contract.revision == 0
    assert str.eq(st.entitlement.id, "ent_t7")
    assert str.eq(st.entitlement.tenant, "t7")
    assert st.entitlement.total_units == svc.INITIAL_UNITS
    assert st.entitlement.used_units == 0
    assert str.eq(st.entitlement.reset_cycle, life.RESET_DAILY)
    assert str.eq(st.billing.id, "bill_t7")
    assert str.eq(st.billing.tenant, "t7")
    assert st.billing.amount_cents >= 0
    assert st.billing.due_at > 0
    assert str.eq(st.billing.status, life.BILLING_DUE)
    assert str.eq(st.journey.id, "jour_t7")
    assert str.eq(st.journey.stage, life.STAGE_INTAKE)
    assert str.eq(st.fulfillment.id, "ful_t7")
    assert str.eq(st.fulfillment.event_type, life.EVENT_CHECK_IN)
    assert str.len(st.fulfillment.evidence_json) == 0
    assert !st.fulfillment.crisis_flag
    assert str.eq(st.attribution.id, "attr_t7")
    assert st.attribution.legs.len() == 0
    assert st.findings.len() == 0
    assert st.seen_keys.len() == 0
    assert st.processed == 0

    let bad = svc.new_state("bad tenant;DROP")
    assert bad.findings.len() == 1
    assert str.contains(bad.findings.get(0), "fatal|life_service_")
    assert str.contains(bad.findings.get(0), life.ERR_INVALID_TENANT)
    assert str.eq(bad.billing.status, life.BILLING_DUE)
    assert str.eq(bad.journey.stage, life.STAGE_INTAKE)
    assert bad.processed == 0
    let out = svc.apply_lead(
        bad,
        mk_input("bad tenant;DROP", "e1", "actor_1", "{}"),
    )
    assert out.processed == 0
    assert str.contains(out.findings.get(out.findings.len() - 1), life.ERR_INVALID_TENANT)
}

test "apply_lead advances intake to assessment and validates actor and payload" {
    let st = svc.new_state("t1")
    let out = svc.apply_lead(st, mk_input("t1", "lead_1", "actor_1", r#"{"src":"landing"}"#))
    assert str.eq(out.journey.stage, life.STAGE_ASSESSMENT)
    assert out.journey.sop_step == 1
    assert out.processed == 1
    assert out.seen_keys.len() == 1
    assert str.eq(out.seen_keys.get(0), "lead_1")
    assert out.findings.len() == 0

    // Second lead with a fresh key does not re-advance the journey.
    let out2 = svc.apply_lead(out, mk_input("t1", "lead_2", "actor_2", "{}"))
    assert str.eq(out2.journey.stage, life.STAGE_ASSESSMENT)
    assert out2.journey.sop_step == 1
    assert out2.processed == 2
    assert out2.seen_keys.len() == 2
    assert out2.findings.len() == 0

    let base = svc.new_state("t1")
    let no_actor = svc.apply_lead(clone_state(base), mk_input("t1", "lead_1", "", "{}"))
    assert_reject(base, no_actor, "invalid_actor")

    let base2 = svc.new_state("t1")
    let bad_json = svc.apply_lead(clone_state(base2), mk_input("t1", "lead_1", "actor_1", "{bad"))
    assert_reject(base2, bad_json, "invalid_payload")

    let dup = svc.apply_lead(clone_state(out2), mk_input("t1", "lead_1", "actor_1", "{}"))
    assert_reject(out2, dup, svc.ERR_DUPLICATE_EVENT)
}

test "full healing lifecycle composes all six primitives" {
    var st = svc.new_state("healing_1")
    st = svc.apply_lead(st, mk_input("healing_1", "lead_1", "a1", r#"{"utm":"s1"}"#))
    st = svc.apply_assessment(st, mk_input("healing_1", "assess_1", "a1", "{}"), 35, false)
    st = svc.activate_contract(st, mk_input("healing_1", "act_1", "a1", "{}"))
    st = svc.consume_session(st, mk_input("healing_1", "sess_1", "a1", "{}"), 3)
    st = svc.settle_billing(st, mk_input("healing_1", "bill_1", "a1", "{}"), 1700000100)

    assert str.eq(st.contract.status, life.CONTRACT_ACTIVE)
    assert st.contract.revision == 2
    assert str.eq(st.journey.stage, life.STAGE_ASSESSMENT)
    assert str.eq(st.fulfillment.event_type, life.EVENT_CHECK_IN)
    assert !st.fulfillment.crisis_flag
    assert json_valid(st.fulfillment.evidence_json)
    assert st.entitlement.used_units == 3
    assert str.eq(st.billing.status, life.BILLING_PAID)
    assert st.processed == 5
    assert st.seen_keys.len() == 5
    assert st.findings.len() == 0
    assert str.eq(st.contract.tenant, st.tenant)
    assert str.eq(st.entitlement.tenant, st.tenant)
    assert str.eq(st.billing.tenant, st.tenant)
    assert str.eq(st.journey.tenant, st.tenant)
    assert str.eq(st.fulfillment.tenant, st.tenant)
    assert str.eq(st.attribution.tenant, st.tenant)
}

test "apply_assessment bounds risk score and crisis flag blocks activation" {
    let st = svc.new_state("t2")
    let neg = svc.apply_assessment(clone_state(st), mk_input("t2", "a1", "actor", "{}"), -1, false)
    assert_reject(st, neg, "invalid_risk_score")

    let st2 = svc.new_state("t2")
    let over = svc.apply_assessment(clone_state(st2), mk_input("t2", "a1", "actor", "{}"), 101, false)
    assert_reject(st2, over, "invalid_risk_score")

    let st3 = svc.new_state("t2")
    let crisis = svc.apply_assessment(st3, mk_input("t2", "a1", "actor", "{}"), 20, true)
    assert str.eq(crisis.fulfillment.event_type, life.EVENT_CRISIS)
    assert crisis.fulfillment.crisis_flag
    assert str.len(crisis.fulfillment.evidence_json) > 0
    assert json_valid(crisis.fulfillment.evidence_json)
    assert crisis.processed == 1
    assert str.contains(crisis.findings.get(0), svc.ERR_CRISIS_BLOCK)

    let blocked = svc.activate_contract(clone_state(crisis), mk_input("t2", "act_1", "actor", "{}"))
    assert_reject(crisis, blocked, svc.ERR_CRISIS_BLOCK)
    assert str.eq(blocked.contract.status, life.CONTRACT_DRAFT)
}

test "apply_assessment high risk score records crisis event without crisis flag" {
    let st = svc.new_state("t3")
    let high = svc.apply_assessment(st, mk_input("t3", "assess_1", "actor", "{}"), 80, false)
    assert str.eq(high.fulfillment.event_type, life.EVENT_CRISIS)
    assert high.fulfillment.crisis_flag
    assert json_valid(high.fulfillment.evidence_json)
    assert str.contains(high.findings.get(0), svc.ERR_CRISIS_BLOCK)
    let denied = svc.activate_contract(clone_state(high), mk_input("t3", "act_1", "actor", "{}"))
    assert_reject(high, denied, svc.ERR_CRISIS_BLOCK)

    let st2 = svc.new_state("t3")
    let safe = svc.apply_assessment(st2, mk_input("t3", "assess_1", "actor", "{}"), 79, false)
    assert str.eq(safe.fulfillment.event_type, life.EVENT_ASSESSMENT)
    assert !safe.fulfillment.crisis_flag
    assert safe.findings.len() == 0
    let active = svc.activate_contract(safe, mk_input("t3", "act_1", "actor", "{}"))
    assert str.eq(active.contract.status, life.CONTRACT_ACTIVE)
    assert active.findings.len() == 0
}

test "activate_contract runs draft to pending_sign to active and rejects repeats" {
    let st = svc.new_state("t4")
    let active = svc.activate_contract(st, mk_input("t4", "act_1", "actor", "{}"))
    assert str.eq(active.contract.status, life.CONTRACT_ACTIVE)
    assert active.contract.revision == 2
    assert active.processed == 1
    assert active.findings.len() == 0

    let again = svc.activate_contract(clone_state(active), mk_input("t4", "act_2", "actor", "{}"))
    assert_reject(active, again, life.ERR_INVALID_TRANSITION)

    var pending = svc.new_state("t4")
    pending.contract.status = life.CONTRACT_PENDING_SIGN
    pending.contract.revision = 1
    let from_pending = svc.activate_contract(pending, mk_input("t4", "act_1", "actor", "{}"))
    assert str.eq(from_pending.contract.status, life.CONTRACT_ACTIVE)
    assert from_pending.contract.revision == 2
    assert from_pending.processed == 1
    assert from_pending.findings.len() == 0
}

test "consume_session deducts entitlement and rejects over limit or invalid units" {
    let st = svc.new_state("t5")
    let used = svc.consume_session(st, mk_input("t5", "s1", "actor", "{}"), 12)
    assert used.entitlement.used_units == 12
    assert str.eq(used.fulfillment.event_type, life.EVENT_CHECK_IN)
    assert !used.fulfillment.crisis_flag
    assert json_valid(used.fulfillment.evidence_json)
    assert used.processed == 1
    assert used.findings.len() == 0

    let over = svc.consume_session(clone_state(used), mk_input("t5", "s2", "actor", "{}"), 1)
    assert_reject(used, over, life.ERR_INVALID_UNITS)
    assert over.entitlement.used_units == 12

    let st2 = svc.new_state("t5")
    let zero = svc.consume_session(clone_state(st2), mk_input("t5", "s1", "actor", "{}"), 0)
    assert_reject(st2, zero, life.ERR_INVALID_UNITS)
    let neg = svc.consume_session(clone_state(st2), mk_input("t5", "s1", "actor", "{}"), -2)
    assert_reject(st2, neg, life.ERR_INVALID_UNITS)
}

test "settle_billing marks due to paid and rejects invalid time or repeat" {
    let st = svc.new_state("t6")
    let t0 = svc.settle_billing(clone_state(st), mk_input("t6", "b1", "actor", "{}"), 0)
    assert_reject(st, t0, life.ERR_INVALID_BILLING)
    let neg = svc.settle_billing(clone_state(st), mk_input("t6", "b1", "actor", "{}"), -5)
    assert_reject(st, neg, life.ERR_INVALID_BILLING)

    let paid = svc.settle_billing(st, mk_input("t6", "b1", "actor", "{}"), 1700000100)
    assert str.eq(paid.billing.status, life.BILLING_PAID)
    assert paid.processed == 1
    assert paid.findings.len() == 0

    let again = svc.settle_billing(clone_state(paid), mk_input("t6", "b2", "actor", "{}"), 1700000200)
    assert_reject(paid, again, life.ERR_INVALID_STATE)
}

test "tenant isolation and event key idempotency fail closed across all operations" {
    let st = svc.new_state("t8")
    let ok = svc.apply_lead(st, mk_input("t8", "k1", "actor", "{}"))
    assert ok.processed == 1

    let wrong = mk_input("t9", "k2", "actor", "{}")
    let r1 = svc.apply_lead(clone_state(ok), clone_input(wrong))
    assert_reject(ok, r1, svc.ERR_TENANT_MISMATCH)
    let r2 = svc.apply_assessment(clone_state(ok), clone_input(wrong), 10, false)
    assert_reject(ok, r2, svc.ERR_TENANT_MISMATCH)
    let r3 = svc.activate_contract(clone_state(ok), clone_input(wrong))
    assert_reject(ok, r3, svc.ERR_TENANT_MISMATCH)
    let r4 = svc.consume_session(clone_state(ok), clone_input(wrong), 1)
    assert_reject(ok, r4, svc.ERR_TENANT_MISMATCH)
    let r5 = svc.settle_billing(clone_state(ok), clone_input(wrong), 1700000100)
    assert_reject(ok, r5, svc.ERR_TENANT_MISMATCH)

    let empty = mk_input("t8", "", "actor", "{}")
    let e1 = svc.apply_lead(clone_state(ok), clone_input(empty))
    assert_reject(ok, e1, svc.ERR_DUPLICATE_EVENT)
    let e2 = svc.activate_contract(clone_state(ok), clone_input(empty))
    assert_reject(ok, e2, svc.ERR_DUPLICATE_EVENT)

    let dup = mk_input("t8", "k1", "actor", "{}")
    let d1 = svc.apply_lead(clone_state(ok), clone_input(dup))
    assert_reject(ok, d1, svc.ERR_DUPLICATE_EVENT)
    let d2 = svc.apply_assessment(clone_state(ok), clone_input(dup), 10, false)
    assert_reject(ok, d2, svc.ERR_DUPLICATE_EVENT)
    let d3 = svc.activate_contract(clone_state(ok), clone_input(dup))
    assert_reject(ok, d3, svc.ERR_DUPLICATE_EVENT)
    let d4 = svc.consume_session(clone_state(ok), clone_input(dup), 1)
    assert_reject(ok, d4, svc.ERR_DUPLICATE_EVENT)
    let d5 = svc.settle_billing(clone_state(ok), clone_input(dup), 1700000100)
    assert_reject(ok, d5, svc.ERR_DUPLICATE_EVENT)
}

test "report_json emits validated summary without leaking payload evidence or actor" {
    let st = svc.new_state("t10")
    let st = svc.apply_lead(st, mk_input("t10", "k1", "SECRET_ACTOR_XYZ", r#"{"secret":"SECRET_PAYLOAD_XYZ"}"#))
    let st = svc.apply_assessment(st, mk_input("t10", "k2", "SECRET_ACTOR_XYZ", "{}"), 90, false)
    let st = svc.activate_contract(st, mk_input("t10", "k3", "SECRET_ACTOR_XYZ", "{}"))
    let st = svc.consume_session(st, mk_input("t10", "k4", "SECRET_ACTOR_XYZ", "{}"), 4)

    assert !str.contains(st.fulfillment.evidence_json, "SECRET_PAYLOAD_XYZ")
    assert !str.contains(st.findings.get(0), "SECRET_PAYLOAD_XYZ")
    assert !str.contains(st.findings.get(0), "SECRET_ACTOR_XYZ")
    let report = svc.report_json(clone_state(st))
    assert json_valid(report)
    let doc = JsonDoc.parse(report)
    assert str.eq(doc.get_str("tenant"), "t10")
    assert doc.get_i64("processed") == 3
    assert str.eq(doc.get_str("contract_status"), life.CONTRACT_DRAFT)
    assert doc.get_i64("entitlement_used") == 4
    assert str.eq(doc.get_str("billing_status"), life.BILLING_DUE)
    assert doc.get_i64("findings_count") == 2
    assert !str.contains(report, "SECRET_ACTOR_XYZ")
    assert !str.contains(report, "SECRET_PAYLOAD_XYZ")
    assert !str.contains(report, "evidence_json")
    assert !str.contains(report, "payload_json")
    assert !str.contains(report, "actor_id")
    // The report is deterministic for equal states.
    assert str.eq(report, svc.report_json(st))
}
