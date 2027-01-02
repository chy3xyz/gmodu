//! heyhai Life Contract OS — six pure-value primitives and invariant gates.
//!
//! Primitives: Contract / Entitlement / Billing / Journey / Fulfillment /
//! Attribution & Split. Every state transition is a pure value function:
//! illegal tenants, illegal state transitions, over-deduction, duplicate
//! beneficiaries, negative or over-allocated `rate_bps` and malformed evidence
//! append a `fatal|life_*` finding and return the domain-state unchanged
//! (fail-closed, no panic/trap, no mutable globals, no SQL, no network I/O).

use std.str
use std.json.{JsonBuilder, validate as json_valid}

pub const CONTRACT_DRAFT: str = "draft"
pub const CONTRACT_PENDING_SIGN: str = "pending_sign"
pub const CONTRACT_ACTIVE: str = "active"
pub const CONTRACT_RENEWING: str = "renewing"
pub const CONTRACT_EXPIRED: str = "expired"

pub const RESET_NONE: str = "none"
pub const RESET_DAILY: str = "daily"
pub const RESET_MONTHLY: str = "monthly"

pub const BILLING_DUE: str = "due"
pub const BILLING_PAID: str = "paid"
pub const BILLING_OVERDUE: str = "overdue"
pub const BILLING_VOID: str = "void"

pub const STAGE_INTAKE: str = "intake"
pub const STAGE_ASSESSMENT: str = "assessment"
pub const STAGE_PLANNING: str = "planning"
pub const STAGE_ACTIVE: str = "active"
pub const STAGE_REVIEW: str = "review"
pub const STAGE_COMPLETED: str = "completed"

pub const EVENT_CHECK_IN: str = "check_in"
pub const EVENT_MOOD: str = "mood"
pub const EVENT_MILESTONE: str = "milestone"
pub const EVENT_ASSESSMENT: str = "assessment"
pub const EVENT_CRISIS: str = "crisis_intervention"

pub const ERR_INVALID_TENANT: str = "invalid_tenant"
pub const ERR_INVALID_STATE: str = "invalid_state"
pub const ERR_INVALID_TRANSITION: str = "invalid_transition"
pub const ERR_INVALID_UNITS: str = "invalid_units"
pub const ERR_INVALID_BILLING: str = "invalid_billing"
pub const ERR_INVALID_JOURNEY: str = "invalid_journey"
pub const ERR_INVALID_EVENT: str = "invalid_event"
pub const ERR_INVALID_LEG: str = "invalid_split_leg"

pub const MAX_TENANT_LEN: i64 = 64
pub const MAX_IDENT_LEN: i64 = 64
pub const MAX_RATE_BPS: i64 = 10000
pub const MAX_LEGS: i64 = 64
pub const MAX_SOP_STEP: i64 = 1000000
pub const MAX_REVISION: i64 = 1000000

pub struct ContractState {
    pub id: str,
    pub tenant: str,
    pub status: str,
    pub revision: i64,
    pub findings: StrVec,
}

pub struct EntitlementState {
    pub id: str,
    pub tenant: str,
    pub total_units: i64,
    pub used_units: i64,
    pub reset_cycle: str,
    pub findings: StrVec,
}

pub struct BillingState {
    pub id: str,
    pub tenant: str,
    pub amount_cents: i64,
    pub status: str,
    pub due_at: i64,
    pub findings: StrVec,
}

pub struct JourneyState {
    pub id: str,
    pub tenant: str,
    pub stage: str,
    pub sop_step: i64,
    pub findings: StrVec,
}

pub struct FulfillmentState {
    pub id: str,
    pub tenant: str,
    pub event_type: str,
    pub evidence_json: str,
    pub crisis_flag: bool,
    pub findings: StrVec,
}

pub struct SplitLeg {
    pub beneficiary_id: str,
    pub rate_bps: i64,
}

pub struct AttributionState {
    pub id: str,
    pub tenant: str,
    pub legs: Vec[SplitLeg],
    pub findings: StrVec,
}

fn copy_str(s: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(s))
    sb.push_str(s)
    sb.finish()
}

fn fatal(reason: str, code: str, detail: str) -> str {
    "fatal|life_" + reason + "|" + code + "|" + detail
}

/// Tenant is required, bounded and restricted to `[A-Za-z0-9_.-]`.
/// Blank, whitespace, control bytes and SQL metacharacters fail closed.
pub fn valid_tenant(tenant: str) -> bool {
    let n = str.len(tenant)
    if n <= 0 || n > MAX_TENANT_LEN { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(tenant, i)
        let ok = (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
            || (c >= 48 && c <= 57) || c == 95 || c == 45 || c == 46
        if !ok { return false }
        i += 1
    }
    true
}

/// `[a-zA-Z_][a-zA-Z0-9_]*` capped at 64 bytes, shared by identifiers and
/// split beneficiaries.
fn valid_ident(id: str) -> bool {
    let n = str.len(id)
    if n <= 0 || n > MAX_IDENT_LEN { return false }
    let first = str.byte_at(id, 0)
    if !((first >= 65 && first <= 90) || (first >= 97 && first <= 122) || first == 95) {
        return false
    }
    var i: i64 = 1
    while i < n {
        let c = str.byte_at(id, i)
        if !((c >= 65 && c <= 90) || (c >= 97 && c <= 122)
            || (c >= 48 && c <= 57) || c == 95)
        {
            return false
        }
        i += 1
    }
    true
}

fn valid_contract_status(status: str) -> bool {
    str.eq(status, CONTRACT_DRAFT)
        || str.eq(status, CONTRACT_PENDING_SIGN)
        || str.eq(status, CONTRACT_ACTIVE)
        || str.eq(status, CONTRACT_RENEWING)
        || str.eq(status, CONTRACT_EXPIRED)
}

/// Strict forward-only graph: draft->pending_sign, pending_sign->active,
/// active->renewing|expired, renewing->active|expired, expired->terminal.
/// Self-transitions, skips, cancelled and unknown statuses are all rejected.
fn valid_contract_transition(from: str, to: str) -> bool {
    if str.eq(from, CONTRACT_DRAFT) {
        return str.eq(to, CONTRACT_PENDING_SIGN)
    }
    if str.eq(from, CONTRACT_PENDING_SIGN) {
        return str.eq(to, CONTRACT_ACTIVE)
    }
    if str.eq(from, CONTRACT_ACTIVE) {
        return str.eq(to, CONTRACT_RENEWING) || str.eq(to, CONTRACT_EXPIRED)
    }
    if str.eq(from, CONTRACT_RENEWING) {
        return str.eq(to, CONTRACT_ACTIVE) || str.eq(to, CONTRACT_EXPIRED)
    }
    false
}

fn valid_reset_cycle(cycle: str) -> bool {
    str.eq(cycle, RESET_NONE) || str.eq(cycle, RESET_DAILY) || str.eq(cycle, RESET_MONTHLY)
}

fn valid_billing_status(status: str) -> bool {
    str.eq(status, BILLING_DUE)
        || str.eq(status, BILLING_PAID)
        || str.eq(status, BILLING_OVERDUE)
        || str.eq(status, BILLING_VOID)
}

fn stage_index(stage: str) -> i64 {
    if str.eq(stage, STAGE_INTAKE) { return 0 }
    if str.eq(stage, STAGE_ASSESSMENT) { return 1 }
    if str.eq(stage, STAGE_PLANNING) { return 2 }
    if str.eq(stage, STAGE_ACTIVE) { return 3 }
    if str.eq(stage, STAGE_REVIEW) { return 4 }
    if str.eq(stage, STAGE_COMPLETED) { return 5 }
    -1
}

fn valid_event_type(event_type: str) -> bool {
    str.eq(event_type, EVENT_CHECK_IN)
        || str.eq(event_type, EVENT_MOOD)
        || str.eq(event_type, EVENT_MILESTONE)
        || str.eq(event_type, EVENT_ASSESSMENT)
        || str.eq(event_type, EVENT_CRISIS)
}

fn fresh_contract(st: ContractState) -> ContractState {
    ContractState {
        id: copy_str(st.id),
        tenant: copy_str(st.tenant),
        status: copy_str(st.status),
        revision: st.revision,
        findings: st.findings.clone(),
    }
}

fn fresh_entitlement(st: EntitlementState) -> EntitlementState {
    EntitlementState {
        id: copy_str(st.id),
        tenant: copy_str(st.tenant),
        total_units: st.total_units,
        used_units: st.used_units,
        reset_cycle: copy_str(st.reset_cycle),
        findings: st.findings.clone(),
    }
}

fn fresh_billing(st: BillingState) -> BillingState {
    BillingState {
        id: copy_str(st.id),
        tenant: copy_str(st.tenant),
        amount_cents: st.amount_cents,
        status: copy_str(st.status),
        due_at: st.due_at,
        findings: st.findings.clone(),
    }
}

fn fresh_journey(st: JourneyState) -> JourneyState {
    JourneyState {
        id: copy_str(st.id),
        tenant: copy_str(st.tenant),
        stage: copy_str(st.stage),
        sop_step: st.sop_step,
        findings: st.findings.clone(),
    }
}

fn fresh_fulfillment(st: FulfillmentState) -> FulfillmentState {
    FulfillmentState {
        id: copy_str(st.id),
        tenant: copy_str(st.tenant),
        event_type: copy_str(st.event_type),
        evidence_json: copy_str(st.evidence_json),
        crisis_flag: st.crisis_flag,
        findings: st.findings.clone(),
    }
}

fn fresh_attribution(st: AttributionState) -> AttributionState {
    AttributionState {
        id: copy_str(st.id),
        tenant: copy_str(st.tenant),
        legs: st.legs.clone(),
        findings: st.findings.clone(),
    }
}

/// Contract lifecycle gate. Legal transitions increment `revision` by one;
/// any violation appends one `fatal|life_*` finding and leaves state intact.
pub fn transition_contract(mut st: ContractState, take next: str) -> ContractState {
    if !valid_tenant(st.tenant) {
        st.findings.push(fatal("invalid_tenant", ERR_INVALID_TENANT, st.tenant))
        return fresh_contract(st)
    }
    if !valid_contract_status(st.status) || !valid_contract_status(next) {
        st.findings.push(fatal("invalid_status", ERR_INVALID_STATE, st.status + "->" + next))
        return fresh_contract(st)
    }
    if !valid_contract_transition(st.status, next) {
        st.findings.push(fatal("invalid_transition", ERR_INVALID_TRANSITION, st.status + "->" + next))
        return fresh_contract(st)
    }
    if st.revision < 0 || st.revision >= MAX_REVISION {
        st.findings.push(fatal("revision_overflow", ERR_INVALID_STATE, str.from_i64(st.revision)))
        return fresh_contract(st)
    }
    st.status = next
    st.revision += 1
    fresh_contract(st)
}

/// Entitlement consumption gate: `units > 0`, `units <= total_units - used_units`,
/// and `reset_cycle` in `none/daily/monthly`.
pub fn consume_entitlement(mut st: EntitlementState, units: i64) -> EntitlementState {
    if !valid_tenant(st.tenant) {
        st.findings.push(fatal("invalid_tenant", ERR_INVALID_TENANT, st.tenant))
        return fresh_entitlement(st)
    }
    if !valid_reset_cycle(st.reset_cycle) {
        st.findings.push(fatal("invalid_reset_cycle", ERR_INVALID_STATE, st.reset_cycle))
        return fresh_entitlement(st)
    }
    if st.total_units < 0 || st.used_units < 0 || st.used_units > st.total_units {
        st.findings.push(fatal(
            "invalid_entitlement",
            ERR_INVALID_STATE,
            str.from_i64(st.used_units) + "/" + str.from_i64(st.total_units),
        ))
        return fresh_entitlement(st)
    }
    if units <= 0 {
        st.findings.push(fatal("invalid_units", ERR_INVALID_UNITS, str.from_i64(units)))
        return fresh_entitlement(st)
    }
    let remaining = st.total_units - st.used_units
    if units > remaining {
        st.findings.push(fatal(
            "over_limit",
            ERR_INVALID_UNITS,
            str.from_i64(units) + ">" + str.from_i64(remaining),
        ))
        return fresh_entitlement(st)
    }
    st.used_units += units
    fresh_entitlement(st)
}

/// Billing status gate: `status` in `due/paid/overdue/void`, `due_at > 0`,
/// non-negative amount and `now_sec >= 0`.
pub fn mark_billing(mut st: BillingState, take next: str, now_sec: i64) -> BillingState {
    if !valid_tenant(st.tenant) {
        st.findings.push(fatal("invalid_tenant", ERR_INVALID_TENANT, st.tenant))
        return fresh_billing(st)
    }
    if now_sec < 0 {
        st.findings.push(fatal("invalid_time", ERR_INVALID_BILLING, str.from_i64(now_sec)))
        return fresh_billing(st)
    }
    if st.due_at <= 0 {
        st.findings.push(fatal("invalid_due_at", ERR_INVALID_BILLING, str.from_i64(st.due_at)))
        return fresh_billing(st)
    }
    if st.amount_cents < 0 {
        st.findings.push(fatal("invalid_amount", ERR_INVALID_BILLING, str.from_i64(st.amount_cents)))
        return fresh_billing(st)
    }
    if !valid_billing_status(st.status) || !valid_billing_status(next) {
        st.findings.push(fatal("invalid_status", ERR_INVALID_STATE, st.status + "->" + next))
        return fresh_billing(st)
    }
    st.status = next
    fresh_billing(st)
}

/// Journey gate: stage advances strictly one whitelisted step at a time and
/// `sop_step` increments by one; rollback, skip and self-transition fail closed.
pub fn advance_journey(mut st: JourneyState, take next: str) -> JourneyState {
    if !valid_tenant(st.tenant) {
        st.findings.push(fatal("invalid_tenant", ERR_INVALID_TENANT, st.tenant))
        return fresh_journey(st)
    }
    let current_idx = stage_index(st.stage)
    let next_idx = stage_index(next)
    if current_idx < 0 || next_idx < 0 {
        st.findings.push(fatal("invalid_stage", ERR_INVALID_JOURNEY, st.stage + "->" + next))
        return fresh_journey(st)
    }
    if next_idx != current_idx + 1 {
        st.findings.push(fatal("invalid_transition", ERR_INVALID_TRANSITION, st.stage + "->" + next))
        return fresh_journey(st)
    }
    if st.sop_step < 0 || st.sop_step >= MAX_SOP_STEP {
        st.findings.push(fatal("invalid_sop_step", ERR_INVALID_JOURNEY, str.from_i64(st.sop_step)))
        return fresh_journey(st)
    }
    st.sop_step += 1
    st.stage = next
    fresh_journey(st)
}

/// Fulfillment event gate. Crisis events require `crisis_flag=true` and
/// non-empty JSON evidence; non-crisis events require `crisis_flag=false`.
/// Evidence contents are never echoed into findings.
pub fn record_fulfillment(
    mut st: FulfillmentState,
    take event_type: str,
    take evidence: str,
    crisis_flag: bool,
) -> FulfillmentState {
    if !valid_tenant(st.tenant) {
        st.findings.push(fatal("invalid_tenant", ERR_INVALID_TENANT, st.tenant))
        return fresh_fulfillment(st)
    }
    if !valid_event_type(event_type) {
        st.findings.push(fatal("invalid_event", ERR_INVALID_EVENT, event_type))
        return fresh_fulfillment(st)
    }
    let is_crisis = str.eq(event_type, EVENT_CRISIS)
    if is_crisis && !crisis_flag {
        st.findings.push(fatal("crisis_flag_required", ERR_INVALID_EVENT, event_type))
        return fresh_fulfillment(st)
    }
    if !is_crisis && crisis_flag {
        st.findings.push(fatal("unexpected_crisis_flag", ERR_INVALID_EVENT, event_type))
        return fresh_fulfillment(st)
    }
    if is_crisis && str.len(evidence) == 0 {
        st.findings.push(fatal("missing_evidence", ERR_INVALID_EVENT, event_type))
        return fresh_fulfillment(st)
    }
    if str.len(evidence) > 0 && !json_valid(evidence) {
        st.findings.push(fatal(
            "invalid_evidence_json",
            ERR_INVALID_EVENT,
            str.from_i64(str.len(evidence)),
        ))
        return fresh_fulfillment(st)
    }
    st.event_type = event_type
    st.evidence_json = evidence
    st.crisis_flag = crisis_flag
    fresh_fulfillment(st)
}

/// Attribution / split gate: legal ident beneficiary, `rate_bps` in 0..=10000,
/// no duplicate beneficiary and total `rate_bps <= 10000`.
pub fn add_split_leg(mut st: AttributionState, take leg: SplitLeg) -> AttributionState {
    if !valid_tenant(st.tenant) {
        st.findings.push(fatal("invalid_tenant", ERR_INVALID_TENANT, st.tenant))
        return fresh_attribution(st)
    }
    if !valid_ident(leg.beneficiary_id) {
        st.findings.push(fatal("invalid_beneficiary", ERR_INVALID_LEG, leg.beneficiary_id))
        return fresh_attribution(st)
    }
    if leg.rate_bps < 0 || leg.rate_bps > MAX_RATE_BPS {
        st.findings.push(fatal("invalid_rate", ERR_INVALID_LEG, str.from_i64(leg.rate_bps)))
        return fresh_attribution(st)
    }
    if st.legs.len() >= MAX_LEGS {
        st.findings.push(fatal("too_many_legs", ERR_INVALID_LEG, str.from_i64(st.legs.len())))
        return fresh_attribution(st)
    }
    var total: i64 = 0
    var i: i64 = 0
    while i < st.legs.len() {
        let existing = st.legs[i]
        if !valid_ident(existing.beneficiary_id)
            || existing.rate_bps < 0 || existing.rate_bps > MAX_RATE_BPS
        {
            st.findings.push(fatal("corrupt_leg", ERR_INVALID_LEG, str.from_i64(i)))
            return fresh_attribution(st)
        }
        if str.eq(existing.beneficiary_id, leg.beneficiary_id) {
            st.findings.push(fatal("duplicate_beneficiary", ERR_INVALID_LEG, leg.beneficiary_id))
            return fresh_attribution(st)
        }
        total += existing.rate_bps
        i += 1
    }
    if total + leg.rate_bps > MAX_RATE_BPS {
        st.findings.push(fatal(
            "rate_overflow",
            ERR_INVALID_LEG,
            str.from_i64(total + leg.rate_bps),
        ))
        return fresh_attribution(st)
    }
    st.legs.push(leg)
    fresh_attribution(st)
}

/// Validated JSON summary of a contract. Contains no evidence payloads.
pub fn report_json(take st: ContractState) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("id", st.id)
    jb.kv_str("tenant", st.tenant)
    jb.kv_str("status", st.status)
    jb.kv_i64("revision", st.revision)
    jb.kv_i64("findings_count", st.findings.len())
    jb.key("findings")
    jb.begin_arr()
    var i: i64 = 0
    while i < st.findings.len() {
        jb.push_str(st.findings.get(i))
        i += 1
    }
    jb.end_arr()
    jb.end_obj()
    let out = jb.finish()
    if json_valid(out) { out } else { "{}" }
}
