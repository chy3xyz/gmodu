//! heyhai Life Contract OS — pure-value end-to-end healing service orchestration.
//!
//! Composes the six `core.life_primitives` (contract, entitlement, billing,
//! journey, fulfillment, attribution) into a tenant-isolated, idempotent,
//! fail-closed business service. Every operation first validates tenant
//! identity and event-key uniqueness, then delegates state transitions to the
//! primitives. Illegal input appends a `fatal|life_service_*` finding and leaves
//! domain state, `seen_keys` and `processed` unchanged (no panic, no mutable
//! globals, no SQL, no network I/O). Sensitive `payload_json`, `evidence_json`
//! and `actor_id` values are never echoed into findings or report summaries.

use std.str
use std.json.{JsonBuilder, validate as json_valid}
use core.life_primitives as life

pub const ERR_TENANT_MISMATCH: str = "tenant_mismatch"
pub const ERR_CRISIS_BLOCK: str = "crisis_block"
pub const ERR_DUPLICATE_EVENT: str = "duplicate_event"

pub const MAX_RISK_SCORE: i64 = 100
pub const CRISIS_RISK_THRESHOLD: i64 = 80
pub const MAX_SEEN_KEYS: i64 = 4096
pub const INITIAL_UNITS: i64 = 12
pub const INITIAL_AMOUNT_CENTS: i64 = 19900
pub const INITIAL_DUE_AT: i64 = 1700000000

pub struct ServiceInput {
    pub tenant: str,
    pub event_key: str,
    pub actor_id: str,
    pub payload_json: str,
}

pub struct ServiceState {
    pub tenant: str,
    pub contract: life.ContractState,
    pub entitlement: life.EntitlementState,
    pub billing: life.BillingState,
    pub journey: life.JourneyState,
    pub fulfillment: life.FulfillmentState,
    pub attribution: life.AttributionState,
    pub seen_keys: StrVec,
    pub findings: StrVec,
    pub processed: i64,
}

fn copy_str(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s))
    sb.push_str(s)
    sb.finish()
}

fn fatal(reason: str, code: str, detail: str) -> str {
    "fatal|life_service_" + reason + "|" + code + "|" + detail
}

fn copy_contract(st: life.ContractState) -> life.ContractState {
    life.ContractState {
        id: copy_str(st.id),
        tenant: copy_str(st.tenant),
        status: copy_str(st.status),
        revision: st.revision,
        findings: st.findings.clone(),
    }
}

fn copy_entitlement(st: life.EntitlementState) -> life.EntitlementState {
    life.EntitlementState {
        id: copy_str(st.id),
        tenant: copy_str(st.tenant),
        total_units: st.total_units,
        used_units: st.used_units,
        reset_cycle: copy_str(st.reset_cycle),
        findings: st.findings.clone(),
    }
}

fn copy_billing(st: life.BillingState) -> life.BillingState {
    life.BillingState {
        id: copy_str(st.id),
        tenant: copy_str(st.tenant),
        amount_cents: st.amount_cents,
        status: copy_str(st.status),
        due_at: st.due_at,
        findings: st.findings.clone(),
    }
}

fn copy_journey(st: life.JourneyState) -> life.JourneyState {
    life.JourneyState {
        id: copy_str(st.id),
        tenant: copy_str(st.tenant),
        stage: copy_str(st.stage),
        sop_step: st.sop_step,
        findings: st.findings.clone(),
    }
}

fn copy_fulfillment(st: life.FulfillmentState) -> life.FulfillmentState {
    life.FulfillmentState {
        id: copy_str(st.id),
        tenant: copy_str(st.tenant),
        event_type: copy_str(st.event_type),
        evidence_json: copy_str(st.evidence_json),
        crisis_flag: st.crisis_flag,
        findings: st.findings.clone(),
    }
}

fn copy_attribution(st: life.AttributionState) -> life.AttributionState {
    life.AttributionState {
        id: copy_str(st.id),
        tenant: copy_str(st.tenant),
        legs: st.legs.clone(),
        findings: st.findings.clone(),
    }
}

fn valid_stage(stage: str) -> bool {
    str.eq(stage, life.STAGE_INTAKE)
        || str.eq(stage, life.STAGE_ASSESSMENT)
        || str.eq(stage, life.STAGE_PLANNING)
        || str.eq(stage, life.STAGE_ACTIVE)
        || str.eq(stage, life.STAGE_REVIEW)
        || str.eq(stage, life.STAGE_COMPLETED)
}

/// Returns `""` when the input passes all common gates; otherwise a single
/// `fatal|life_service_*` finding carrying the corresponding ERR_* code.
/// Findings never contain payload, evidence or actor identifiers.
fn gate_finding(st: ServiceState, input: ServiceInput, op: str) -> str {
    if !str.eq(input.tenant, st.tenant) {
        return fatal(op, ERR_TENANT_MISMATCH, "tenant")
    }
    if !life.valid_tenant(input.tenant) {
        return fatal(op, life.ERR_INVALID_TENANT, "tenant")
    }
    if str.len(input.event_key) <= 0 {
        return fatal(op, ERR_DUPLICATE_EVENT, "empty_event_key")
    }
    if st.seen_keys.len() >= MAX_SEEN_KEYS {
        return fatal(op, ERR_DUPLICATE_EVENT, "seen_keys_full")
    }
    var i: i64 = 0
    while i < st.seen_keys.len() {
        if str.eq(st.seen_keys.get(i), input.event_key) {
            return fatal(op, ERR_DUPLICATE_EVENT, "seen_key")
        }
        i += 1
    }
    ""
}

/// A crisis assessment leaves a durable `crisis_block` marker in `findings`,
/// which is re-checked before every contract activation.
fn has_crisis_block(st: ServiceState) -> bool {
    var i: i64 = 0
    while i < st.findings.len() {
        if str.contains(st.findings.get(i), ERR_CRISIS_BLOCK) {
            return true
        }
        i += 1
    }
    false
}

fn reject(take st: ServiceState, op: str, code: str, detail: str) -> ServiceState {
    st.findings.push(fatal(op, code, detail))
    st
}

fn commit(take st: ServiceState, take input: ServiceInput) -> ServiceState {
    st.seen_keys.push(input.event_key)
    st.processed += 1
    st
}

/// Builds minimal structured JSON evidence without leaking the lead payload.
fn metric_evidence(key: str, value: i64, crisis: bool) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("metric", key)
    jb.kv_i64("value", value)
    jb.kv_bool("crisis", crisis)
    jb.end_obj()
    let out = jb.finish()
    if json_valid(out) { out } else { "{}" }
}

/// Constructs valid initial values for all six primitives. Illegal tenants
/// produce a fatal finding while keeping every sub-state internally valid.
pub fn new_state(tenant: str) -> ServiceState {
    let tid = copy_str(tenant)
    var findings = StrVec.new()
    if !life.valid_tenant(tid) {
        findings.push(fatal("new_state", life.ERR_INVALID_TENANT, str.from_i64(str.len(tid))))
    }
    ServiceState {
        tenant: tid,
        contract: life.ContractState {
            id: "c_" + tid,
            tenant: tid,
            status: life.CONTRACT_DRAFT,
            revision: 0,
            findings: StrVec.new(),
        },
        entitlement: life.EntitlementState {
            id: "ent_" + tid,
            tenant: tid,
            total_units: INITIAL_UNITS,
            used_units: 0,
            reset_cycle: life.RESET_DAILY,
            findings: StrVec.new(),
        },
        billing: life.BillingState {
            id: "bill_" + tid,
            tenant: tid,
            amount_cents: INITIAL_AMOUNT_CENTS,
            status: life.BILLING_DUE,
            due_at: INITIAL_DUE_AT,
            findings: StrVec.new(),
        },
        journey: life.JourneyState {
            id: "jour_" + tid,
            tenant: tid,
            stage: life.STAGE_INTAKE,
            sop_step: 0,
            findings: StrVec.new(),
        },
        fulfillment: life.FulfillmentState {
            id: "ful_" + tid,
            tenant: tid,
            event_type: life.EVENT_CHECK_IN,
            evidence_json: "",
            crisis_flag: false,
            findings: StrVec.new(),
        },
        attribution: life.AttributionState {
            id: "attr_" + tid,
            tenant: tid,
            legs: Vec[life.SplitLeg].new(),
            findings: StrVec.new(),
        },
        seen_keys: StrVec.new(),
        findings: findings,
        processed: 0,
    }
}

/// Records a lead intake: requires a non-empty actor and valid JSON payload,
/// and advances the journey `intake -> assessment` on first intake.
pub fn apply_lead(take st: ServiceState, take input: ServiceInput) -> ServiceState {
    let g = gate_finding(st, input, "lead")
    if str.len(g) > 0 {
        st.findings.push(g)
        return st
    }
    if str.len(input.actor_id) <= 0 {
        return reject(st, "lead", "invalid_actor", "empty")
    }
    if !json_valid(input.payload_json) {
        return reject(st, "lead", "invalid_payload", str.from_i64(str.len(input.payload_json)))
    }
    if str.eq(st.journey.stage, life.STAGE_INTAKE) {
        var j = copy_journey(st.journey)
        j = life.advance_journey(j, life.STAGE_ASSESSMENT)
        if j.findings.len() > st.journey.findings.len() {
            return reject(st, "lead", life.ERR_INVALID_JOURNEY, "intake")
        }
        st.journey = j
    } else if !valid_stage(st.journey.stage) {
        return reject(st, "lead", life.ERR_INVALID_JOURNEY, "stage")
    }
    commit(st, input)
}

/// Records an assessment in the fulfillment primitive. `risk_score` must be
/// within `0..100`; `crisis=true` or `risk_score >= 80` emits a crisis event
/// with non-empty evidence and plants a `crisis_block` finding that permanently
/// denies `activate_contract` on this service state.
pub fn apply_assessment(
    take st: ServiceState,
    take input: ServiceInput,
    risk_score: i64,
    crisis: bool,
) -> ServiceState {
    let g = gate_finding(st, input, "assessment")
    if str.len(g) > 0 {
        st.findings.push(g)
        return st
    }
    if risk_score < 0 || risk_score > MAX_RISK_SCORE {
        return reject(st, "assessment", "invalid_risk_score", str.from_i64(risk_score))
    }
    let blocked = crisis || risk_score >= CRISIS_RISK_THRESHOLD
    var f = copy_fulfillment(st.fulfillment)
    if blocked {
        f = life.record_fulfillment(f, life.EVENT_CRISIS, metric_evidence("risk_score", risk_score, true), true)
    } else {
        f = life.record_fulfillment(f, life.EVENT_ASSESSMENT, metric_evidence("risk_score", risk_score, false), false)
    }
    if f.findings.len() > st.fulfillment.findings.len() {
        return reject(st, "assessment", life.ERR_INVALID_EVENT, "evidence")
    }
    st.fulfillment = f
    if blocked {
        st.findings.push(fatal("assessment", ERR_CRISIS_BLOCK, "crisis"))
    }
    commit(st, input)
}

/// Activates the contract via `draft -> pending_sign -> active`, refusing any
/// state that carries a `crisis_block` finding.
pub fn activate_contract(take st: ServiceState, take input: ServiceInput) -> ServiceState {
    let g = gate_finding(st, input, "activate_contract")
    if str.len(g) > 0 {
        st.findings.push(g)
        return st
    }
    if has_crisis_block(st) {
        return reject(st, "activate_contract", ERR_CRISIS_BLOCK, "crisis_denied")
    }
    if !str.eq(st.contract.status, life.CONTRACT_DRAFT)
        && !str.eq(st.contract.status, life.CONTRACT_PENDING_SIGN)
    {
        return reject(st, "activate_contract", life.ERR_INVALID_TRANSITION, "status")
    }
    var c = copy_contract(st.contract)
    if str.eq(c.status, life.CONTRACT_DRAFT) {
        if c.revision >= life.MAX_REVISION - 1 {
            return reject(st, "activate_contract", life.ERR_INVALID_STATE, "revision")
        }
        c = life.transition_contract(c, life.CONTRACT_PENDING_SIGN)
        if c.findings.len() > st.contract.findings.len() {
            return reject(st, "activate_contract", life.ERR_INVALID_TRANSITION, "to_pending_sign")
        }
    }
    if str.eq(c.status, life.CONTRACT_PENDING_SIGN) {
        if c.revision >= life.MAX_REVISION {
            return reject(st, "activate_contract", life.ERR_INVALID_STATE, "revision")
        }
        c = life.transition_contract(c, life.CONTRACT_ACTIVE)
        if c.findings.len() > st.contract.findings.len() {
            return reject(st, "activate_contract", life.ERR_INVALID_TRANSITION, "to_active")
        }
    }
    if !str.eq(c.status, life.CONTRACT_ACTIVE) {
        return reject(st, "activate_contract", life.ERR_INVALID_TRANSITION, "status")
    }
    st.contract = c
    commit(st, input)
}

/// Deducts entitlement units and records a non-crisis check-in fulfillment
/// event; over-limit or non-positive units fail closed.
pub fn consume_session(take st: ServiceState, take input: ServiceInput, units: i64) -> ServiceState {
    let g = gate_finding(st, input, "consume_session")
    if str.len(g) > 0 {
        st.findings.push(g)
        return st
    }
    var e = copy_entitlement(st.entitlement)
    e = life.consume_entitlement(e, units)
    if e.findings.len() > st.entitlement.findings.len() {
        return reject(st, "consume_session", life.ERR_INVALID_UNITS, str.from_i64(units))
    }
    var f = copy_fulfillment(st.fulfillment)
    f = life.record_fulfillment(f, life.EVENT_CHECK_IN, metric_evidence("units", units, false), false)
    if f.findings.len() > st.fulfillment.findings.len() {
        return reject(st, "consume_session", life.ERR_INVALID_EVENT, "check_in")
    }
    st.entitlement = e
    st.fulfillment = f
    commit(st, input)
}

/// Settles a due billing schedule via `mark_billing(due -> paid, now_sec)`;
/// requires `now_sec > 0`.
pub fn settle_billing(take st: ServiceState, take input: ServiceInput, now_sec: i64) -> ServiceState {
    let g = gate_finding(st, input, "settle_billing")
    if str.len(g) > 0 {
        st.findings.push(g)
        return st
    }
    if now_sec <= 0 {
        return reject(st, "settle_billing", life.ERR_INVALID_BILLING, str.from_i64(now_sec))
    }
    if !str.eq(st.billing.status, life.BILLING_DUE) {
        return reject(st, "settle_billing", life.ERR_INVALID_STATE, "not_due")
    }
    var b = copy_billing(st.billing)
    b = life.mark_billing(b, life.BILLING_PAID, now_sec)
    if b.findings.len() > st.billing.findings.len() {
        return reject(st, "settle_billing", life.ERR_INVALID_BILLING, "mark_billing")
    }
    st.billing = b
    commit(st, input)
}

/// Emits a validated JSON summary containing only non-sensitive counters and
/// status fields; never `payload_json`, `evidence_json` or `actor_id`.
pub fn report_json(take st: ServiceState) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("tenant", st.tenant)
    jb.kv_i64("processed", st.processed)
    jb.kv_str("contract_status", st.contract.status)
    jb.kv_i64("entitlement_used", st.entitlement.used_units)
    jb.kv_str("billing_status", st.billing.status)
    jb.kv_i64("findings_count", st.findings.len())
    jb.end_obj()
    let out = jb.finish()
    if json_valid(out) { out } else { "{}" }
}
