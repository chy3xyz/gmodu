//! P2.7-2 — pure-value healing application state machine.
//!
//! Wires all 32 scope routes from `examples/healing_mvp.grace::build_scope_table`
//! to real business actions: the six `core.life_primitives` through
//! `core.life_service`, assessments / crisis guards, `core.industry_pack`,
//! tenant-free public landing pages, check-in / mood / milestone with
//! `data.rag` and `runtime.cron`, `ai.llm_client.guard_prompt`, and
//! `runtime.fanout_driver`. No mutable global slots, no SQL, no network I/O.
//! Every `AppReply.body` is validated RFC 8259 JSON; sensitive request fields
//! (`body_json`, `actor_id`, prompt, evidence) never enter replies or reports.

use std.str
use std.json.{JsonBuilder, JsonDoc, validate as json_valid}
use api.scope_dispatcher
use core.life_primitives as life
use core.life_service
use core.industry_pack as pack
use data.rag
use runtime.cron
use runtime.fanout_driver
use ai.llm_client as llm

pub const ERR_TENANT: str = "app_tenant_mismatch"
pub const ERR_BAD_REQUEST: str = "app_bad_request"
pub const ERR_ROUTE_NOT_FOUND: str = "route_not_found"

pub struct AppRequest {
    pub route: scope_dispatcher.RouteMatch,
    pub tenant: str,
    pub actor_id: str,
    pub event_key: str,
    pub body_json: str,
}

pub struct AppReply {
    pub status: i64,
    pub body: str,
    pub code: str,
    pub findings: StrVec,
}

pub struct HealingApp {
    pub tenant: str,
    pub svc: life_service.ServiceState,
    pub rag: rag.RagIndex,
    pub cron: cron.CronScheduler,
    pub fanout: fanout_driver.FanoutState,
    pub now_sec: i64,
    pub processed: i64,
    pub findings: StrVec,
}

pub struct AppStep {
    pub app: HealingApp,
    pub reply: AppReply,
}

const KIND_BOOL: i64 = 1
const KIND_INT: i64 = 2
const KIND_STR: i64 = 4
const KIND_ARR: i64 = 5
const FOLLOWUP_INTERVAL: i64 = 86400
const PACK_INTERVAL: i64 = 3600
const GUARD_MODEL: str = "healing-guard-v1"

fn cp(s: str) -> str {
    str.concat(s, "")
}

fn app_finding(reason: str, code: str, detail: str) -> str {
    "fatal|app_" + reason + "|" + code + "|" + detail
}

fn clone_contract(st: life.ContractState) -> life.ContractState {
    life.ContractState {
        id: cp(st.id),
        tenant: cp(st.tenant),
        status: cp(st.status),
        revision: st.revision,
        findings: st.findings.clone(),
    }
}

fn clone_entitlement(st: life.EntitlementState) -> life.EntitlementState {
    life.EntitlementState {
        id: cp(st.id),
        tenant: cp(st.tenant),
        total_units: st.total_units,
        used_units: st.used_units,
        reset_cycle: cp(st.reset_cycle),
        findings: st.findings.clone(),
    }
}

fn clone_billing(st: life.BillingState) -> life.BillingState {
    life.BillingState {
        id: cp(st.id),
        tenant: cp(st.tenant),
        amount_cents: st.amount_cents,
        status: cp(st.status),
        due_at: st.due_at,
        findings: st.findings.clone(),
    }
}

fn clone_journey(st: life.JourneyState) -> life.JourneyState {
    life.JourneyState {
        id: cp(st.id),
        tenant: cp(st.tenant),
        stage: cp(st.stage),
        sop_step: st.sop_step,
        findings: st.findings.clone(),
    }
}

fn clone_fulfillment(st: life.FulfillmentState) -> life.FulfillmentState {
    life.FulfillmentState {
        id: cp(st.id),
        tenant: cp(st.tenant),
        event_type: cp(st.event_type),
        evidence_json: cp(st.evidence_json),
        crisis_flag: st.crisis_flag,
        findings: st.findings.clone(),
    }
}

fn clone_attribution(st: life.AttributionState) -> life.AttributionState {
    life.AttributionState {
        id: cp(st.id),
        tenant: cp(st.tenant),
        legs: st.legs.clone(),
        findings: st.findings.clone(),
    }
}

/// Deep copy of the service state so a failed business action can roll back
/// the whole `HealingApp` (including `life_service.findings` and `seen_keys`).
fn clone_svc(st: life_service.ServiceState) -> life_service.ServiceState {
    life_service.ServiceState {
        tenant: cp(st.tenant),
        contract: clone_contract(st.contract),
        entitlement: clone_entitlement(st.entitlement),
        billing: clone_billing(st.billing),
        journey: clone_journey(st.journey),
        fulfillment: clone_fulfillment(st.fulfillment),
        attribution: clone_attribution(st.attribution),
        seen_keys: st.seen_keys.clone(),
        findings: st.findings.clone(),
        processed: st.processed,
    }
}

fn clone_rag(idx: rag.RagIndex) -> rag.RagIndex {
    var chunks = Vec[rag.DocChunk].new()
    var i: i64 = 0
    while i < idx.chunks.len() {
        let c = idx.chunks[i]
        chunks.push(rag.DocChunk {
            id: cp(c.id),
            tenant: cp(c.tenant),
            doc_key: cp(c.doc_key),
            text: cp(c.text),
            metadata_json: cp(c.metadata_json),
        })
        i += 1
    }
    rag.RagIndex { chunks: chunks, findings: idx.findings.clone() }
}

impl HealingApp {
    /// Deep copy so a controlled single-worker `static mut` slot can be handed
    /// to the HTTP bridge without moving out of static storage.
    pub fn clone(self) -> HealingApp {
        clone_app(self)
    }
}

/// Deep copy of the application state, used by the single-worker HTTP bridge
/// when the route handler signature `fn(Request) -> Response` cannot take
/// ownership of a `static mut` slot directly.
pub fn clone_app(st: HealingApp) -> HealingApp {
    var tasks = Vec[cron.CronTask].new()
    var i: i64 = 0
    while i < st.cron.tasks.len() {
        let t = st.cron.tasks[i]
        tasks.push(cron.CronTask {
            id: cp(t.id), tenant: cp(t.tenant), kind: cp(t.kind),
            interval_sec: t.interval_sec, next_due: t.next_due,
            payload_json: cp(t.payload_json), enabled: t.enabled,
        })
        i += 1
    }
    var subs = Vec[fanout_driver.Subscription].new()
    i = 0
    while i < st.fanout.subs.len() {
        let s = st.fanout.subs[i]
        subs.push(fanout_driver.Subscription {
            tenant: cp(s.tenant), room: cp(s.room), peer_id: cp(s.peer_id),
        })
        i += 1
    }
    var deliveries = Vec[fanout_driver.Delivery].new()
    i = 0
    while i < st.fanout.deliveries.len() {
        let d = st.fanout.deliveries[i]
        deliveries.push(fanout_driver.Delivery {
            peer_id: cp(d.peer_id), tenant: cp(d.tenant), room: cp(d.room),
            payload: cp(d.payload), seq: d.seq,
        })
        i += 1
    }
    HealingApp {
        tenant: cp(st.tenant),
        svc: clone_svc(st.svc),
        rag: clone_rag(st.rag),
        cron: cron.CronScheduler {
            tasks: tasks, findings: st.cron.findings.clone(),
            ticks: st.cron.ticks, fired: st.cron.fired,
        },
        fanout: fanout_driver.FanoutState {
            subs: subs, seen_ids: st.fanout.seen_ids.clone(),
            deliveries: deliveries, findings: st.fanout.findings.clone(),
            dropped: st.fanout.dropped,
        },
        now_sec: st.now_sec,
        processed: st.processed,
        findings: st.findings.clone(),
    }
}

pub fn new_app(tenant: str, now_sec: i64) -> HealingApp {
    var findings = StrVec.new()
    if !life.valid_tenant(tenant) {
        findings.push(app_finding("new_app", life.ERR_INVALID_TENANT, str.from_i64(str.len(tenant))))
    }
    HealingApp {
        tenant: cp(tenant),
        svc: life_service.new_state(tenant),
        rag: rag.RagIndex { chunks: Vec[rag.DocChunk].new(), findings: StrVec.new() },
        cron: cron.CronScheduler {
            tasks: Vec[cron.CronTask].new(),
            findings: StrVec.new(),
            ticks: 0,
            fired: 0,
        },
        fanout: fanout_driver.FanoutState {
            subs: Vec[fanout_driver.Subscription].new(),
            seen_ids: StrVec.new(),
            deliveries: Vec[fanout_driver.Delivery].new(),
            findings: StrVec.new(),
            dropped: 0,
        },
        now_sec: now_sec,
        processed: 0,
        findings: findings,
    }
}

/// `[a-zA-Z0-9_-]` in 1..=64, matching `scope_dispatcher` parameter segments.
fn valid_segment(s: str) -> bool {
    let n = str.len(s)
    if n < 1 || n > 64 { return false }
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        let ok = (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
            || (c >= 48 && c <= 57) || c == 95 || c == 45
        if !ok { return false }
        i += 1
    }
    true
}

fn body_i64(body: str, key: str, default_v: i64) -> i64 {
    if str.len(body) == 0 { return default_v }
    let doc = JsonDoc.parse(body)
    if !doc.is_valid() || doc.path_kind(key) != KIND_INT { return default_v }
    doc.get_path_i64(key)
}

fn body_bool(body: str, key: str, default_v: bool) -> bool {
    if str.len(body) == 0 { return default_v }
    let doc = JsonDoc.parse(body)
    if !doc.is_valid() || doc.path_kind(key) != KIND_BOOL { return default_v }
    doc.get_path_bool(key)
}

fn body_str(body: str, key: str) -> str {
    if str.len(body) == 0 { return "" }
    let doc = JsonDoc.parse(body)
    if !doc.is_valid() || doc.path_kind(key) != KIND_STR { return "" }
    cp(doc.get_path(key))
}

fn body_str_vec(body: str, key: str) -> StrVec {
    var out = StrVec.new()
    if str.len(body) == 0 { return out }
    let doc = JsonDoc.parse(body)
    if !doc.is_valid() || doc.path_kind(key) != KIND_ARR { return out }
    let n = doc.path_len(key)
    var i: i64 = 0
    while i < n {
        let p = key + "." + str.from_i64(i)
        if doc.path_kind(p) == KIND_STR { out.push(cp(doc.get_path(p))) }
        i += 1
    }
    out
}

fn make_reply(status: i64, code: str, take body: str, take findings: StrVec) -> AppReply {
    if json_valid(body) {
        AppReply { status: status, body: body, code: cp(code), findings: findings }
    } else {
        AppReply { status: status, body: "{}", code: cp(code), findings: findings }
    }
}

fn data_body(status: i64, code: str, route: str, processed: i64, take data: str) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("status", status)
    jb.kv_str("code", code)
    jb.kv_str("route", route)
    jb.kv_i64("processed", processed)
    jb.kv_raw("data", data)
    jb.end_obj()
    let out = jb.finish()
    if json_valid(out) { out } else { "{}" }
}

fn error_body(status: i64, code: str, reason: str, take findings: StrVec) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("status", status)
    jb.kv_str("code", code)
    jb.kv_str("reason", reason)
    jb.key("findings")
    jb.begin_arr()
    var i: i64 = 0
    while i < findings.len() {
        jb.push_str(findings.get(i))
        i += 1
    }
    jb.end_arr()
    jb.end_obj()
    let out = jb.finish()
    if json_valid(out) { out } else { "{}" }
}

fn err_step(take app: HealingApp, status: i64, code: str, reason: str, detail: str) -> AppStep {
    var findings = StrVec.new()
    findings.push(app_finding(reason, code, detail))
    let body = error_body(status, code, reason, take findings.clone())
    AppStep {
        app: app,
        reply: make_reply(status, code, body, findings),
    }
}

fn ok_step(
    take app: HealingApp,
    status: i64,
    code: str,
    route: str,
    take data: str,
    take findings: StrVec,
) -> AppStep {
    let body = data_body(status, code, route, app.processed, take data)
    AppStep {
        app: app,
        reply: make_reply(status, code, body, findings),
    }
}

fn finding_code(findings: StrVec) -> str {
    if findings.len() == 0 { return ERR_BAD_REQUEST }
    let last = findings.get(findings.len() - 1)
    let parts = str.split(last, "|")
    if parts.len() >= 3 && str.eq(parts.get(0), "fatal") { return parts.get(2) }
    ERR_BAD_REQUEST
}

fn crisis_block_count(findings: StrVec) -> i64 {
    var n: i64 = 0
    var i: i64 = 0
    while i < findings.len() {
        if str.contains(findings.get(i), life_service.ERR_CRISIS_BLOCK) { n += 1 }
        i += 1
    }
    n
}

fn commit_key(take app: HealingApp, take next_svc: life_service.ServiceState, route: str, crisis: bool)
    -> AppStep
{
    app.processed += 1
    if crisis {
        app.findings.push(app_finding("crisis_block", life_service.ERR_CRISIS_BLOCK, "assessment"))
    }
    app.svc = next_svc
    var reply_findings = StrVec.new()
    if crisis { reply_findings.push(app_finding("crisis_block", life_service.ERR_CRISIS_BLOCK, "assessment")) }
    let code = if crisis { life_service.ERR_CRISIS_BLOCK } else { "" }
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("crisis_block", crisis)
    jb.kv_i64("svc_processed", app.svc.processed)
    jb.kv_raw("service", life_service.report_json(take clone_svc(app.svc)))
    jb.end_obj()
    ok_step(app, 200, code, route, jb.finish(), reply_findings)
}

fn public_write(
    take app: HealingApp,
    take next_svc: life_service.ServiceState,
    route: str,
    slug: str,
    kind: str,
) -> AppStep {
    if next_svc.processed > app.svc.processed {
        app.svc = next_svc
        app.processed += 1
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_str("slug", slug)
        jb.kv_str("kind", kind)
        jb.kv_bool("public", true)
        jb.kv_bool("recorded", true)
        jb.end_obj()
        return ok_step(app, 201, "", route, jb.finish(), StrVec.new())
    }
    service_failure(app, next_svc, route)
}

fn finish_write(take app: HealingApp, take next_svc: life_service.ServiceState, route: str) -> AppStep {
    if next_svc.processed > app.svc.processed {
        let blocked = crisis_block_count(next_svc.findings)
            > crisis_block_count(app.svc.findings)
        return commit_key(app, next_svc, route, blocked)
    }
    service_failure(app, next_svc, route)
}

fn service_failure(take app: HealingApp, take next_svc: life_service.ServiceState, route: str) -> AppStep {
    let code = finding_code(next_svc.findings)
    if str.eq(code, life_service.ERR_DUPLICATE_EVENT) {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_bool("duplicate", true)
        jb.end_obj()
        return ok_step(app, 200, code, route, jb.finish(), StrVec.new())
    }
    let status = if str.eq(code, life_service.ERR_CRISIS_BLOCK) { 403 } else { 400 }
    var findings = StrVec.new()
    findings.push(app_finding("service_rejected", code, "business"))
    let body = error_body(status, code, "service_rejected", take findings.clone())
    AppStep {
        app: app,
        reply: make_reply(status, code, body, findings),
    }
}

fn make_input(tenant: str, key: str, actor: str, payload: str) -> life_service.ServiceInput {
    life_service.ServiceInput {
        tenant: cp(tenant),
        event_key: cp(key),
        actor_id: cp(actor),
        payload_json: cp(payload),
    }
}

/// Missing `add_split_leg` in `life_service`: apply the primitive under the
/// same tenant / event-key idempotency gate and commit rules.
fn apply_split_leg(
    take st: life_service.ServiceState,
    take input: life_service.ServiceInput,
    beneficiary_id: str,
    rate_bps: i64,
) -> life_service.ServiceState {
    let g = if !str.eq(input.tenant, st.tenant) {
        app_finding("split_leg", life_service.ERR_TENANT_MISMATCH, "tenant")
    } else if st.seen_keys.len() >= life_service.MAX_SEEN_KEYS {
        app_finding("split_leg", life_service.ERR_DUPLICATE_EVENT, "seen_keys_full")
    } else {
        var dup = false
        var i: i64 = 0
        while i < st.seen_keys.len() {
            if str.eq(st.seen_keys.get(i), input.event_key) { dup = true }
            i += 1
        }
        if dup {
            app_finding("split_leg", life_service.ERR_DUPLICATE_EVENT, "seen_key")
        } else {
            ""
        }
    }
    if str.len(g) > 0 {
        st.findings.push(g)
        return st
    }
    let before = st.attribution.findings.len()
    let next_attr = life.add_split_leg(
        st.attribution,
        life.SplitLeg { beneficiary_id: cp(beneficiary_id), rate_bps: rate_bps },
    )
    if next_attr.findings.len() > before {
        st.findings.push(app_finding("split_leg", life.ERR_INVALID_LEG, "attribution"))
        return st
    }
    st.attribution = next_attr
    st.seen_keys.push(input.event_key)
    st.processed += 1
    st
}

fn default_pack_manifest() -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("code", "healing")
    jb.kv_str("version", "0.1.0")
    jb.key("module_flags")
    jb.begin_arr()
    jb.push_str("admin")
    jb.push_str("app")
    jb.push_str("life_core")
    jb.push_str("ai_growth")
    jb.end_arr()
    jb.key("vocab_keys")
    jb.begin_arr()
    jb.push_str("check_in")
    jb.push_str("mood")
    jb.push_str("milestone")
    jb.end_arr()
    jb.key("deny_topics")
    jb.begin_arr()
    jb.push_str("self_harm")
    jb.push_str("suicide")
    jb.push_str("medical_advice")
    jb.end_arr()
    jb.key("required_tables")
    jb.begin_arr()
    jb.push_str("life_contract")
    jb.push_str("life_entitlement")
    jb.push_str("life_billing_schedule")
    jb.push_str("life_journey")
    jb.push_str("life_fulfillment")
    jb.push_str("life_attribution_split")
    jb.end_arr()
    jb.end_obj()
    jb.finish()
}

fn clone_manifest(m: pack.PackManifest) -> pack.PackManifest {
    pack.PackManifest {
        code: cp(m.code),
        version: cp(m.version),
        name: cp(m.name),
        module_flags: m.module_flags.clone(),
        vocab_keys: m.vocab_keys.clone(),
        deny_topics: m.deny_topics.clone(),
        required_tables: m.required_tables.clone(),
        raw_json: cp(m.raw_json),
    }
}

fn clone_precheck(r: pack.PrecheckReport) -> pack.PrecheckReport {
    pack.PrecheckReport {
        ok: r.ok,
        missing_tables: r.missing_tables.clone(),
        missing_flags: r.missing_flags.clone(),
        findings: r.findings.clone(),
    }
}

fn schedule_task(
    take sched: cron.CronScheduler,
    tenant: str,
    now_sec: i64,
    seq: i64,
    kind: str,
    interval_sec: i64,
) -> cron.CronScheduler {
    let id = "app_" + kind + "_" + str.from_i64(seq)
    cron.add_task(sched, cron.CronTask {
        id: id,
        tenant: cp(tenant),
        kind: cp(kind),
        interval_sec: interval_sec,
        next_due: now_sec + interval_sec,
        payload_json: "{}",
        enabled: true,
    })
}

fn add_healing_chunk(
    take idx: rag.RagIndex,
    tenant: str,
    doc_key: str,
    seq: i64,
    take text: str,
) -> rag.RagIndex {
    let id = "healing_chunk_" + str.from_i64(seq)
    rag.add_chunk(idx, rag.DocChunk {
        id: id,
        tenant: cp(tenant),
        doc_key: cp(doc_key),
        text: text,
        metadata_json: "{}",
    })
}

fn rag_summary(take idx: rag.RagIndex, tenant: str, take query: str) -> str {
    let hits = rag.search(idx, tenant, query, 5)
    var top: i64 = 0
    var i: i64 = 0
    while i < hits.len() {
        if hits[i].score_x100 > top { top = hits[i].score_x100 }
        i += 1
    }
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("hits", hits.len())
    jb.kv_i64("top_score_x100", top)
    jb.end_obj()
    jb.finish()
}

fn primitive_get_data(app: HealingApp, which: i64) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    if which == 0 {
        jb.kv_raw("contract", life.report_json(take clone_contract(app.svc.contract)))
    } else if which == 1 {
        let e = app.svc.entitlement
        jb.kv_str("id", e.id)
        jb.kv_i64("total_units", e.total_units)
        jb.kv_i64("used_units", e.used_units)
        jb.kv_i64("remaining_units", e.total_units - e.used_units)
        jb.kv_str("reset_cycle", e.reset_cycle)
        jb.kv_i64("findings_count", e.findings.len())
    } else if which == 2 {
        let b = app.svc.billing
        jb.kv_str("id", b.id)
        jb.kv_i64("amount_cents", b.amount_cents)
        jb.kv_str("status", b.status)
        jb.kv_i64("due_at", b.due_at)
        jb.kv_i64("findings_count", b.findings.len())
    } else if which == 3 {
        let j = app.svc.journey
        jb.kv_str("id", j.id)
        jb.kv_str("stage", j.stage)
        jb.kv_i64("sop_step", j.sop_step)
        jb.kv_i64("findings_count", j.findings.len())
    } else if which == 4 {
        let f = app.svc.fulfillment
        jb.kv_str("id", f.id)
        jb.kv_str("event_type", f.event_type)
        jb.kv_bool("crisis_flag", f.crisis_flag)
        jb.kv_i64("has_evidence", str.len(f.evidence_json))
        jb.kv_i64("findings_count", f.findings.len())
    } else {
        let a = app.svc.attribution
        var total: i64 = 0
        var i: i64 = 0
        while i < a.legs.len() {
            total += a.legs[i].rate_bps
            i += 1
        }
        jb.kv_str("id", a.id)
        jb.kv_i64("legs", a.legs.len())
        jb.kv_i64("rate_bps_total", total)
        jb.kv_i64("findings_count", a.findings.len())
    }
    jb.end_obj()
    jb.finish()
}

fn guard_decision(
    body: str,
    kind: str,
    deny_topics: StrVec,
) -> llm.LlmResponse {
    var prompt = body_str(body, "prompt")
    if str.len(prompt) == 0 { prompt = body_str(body, "text") }
    if str.len(prompt) == 0 { prompt = "healing " + kind }
    llm.guard_prompt(llm.LlmRequest {
        model: GUARD_MODEL,
        system: "healing",
        prompt: prompt,
        max_tokens: 128,
        temperature_x100: 0,
    }, take deny_topics.clone())
}

// @tenant_required
// @fail_closed
pub fn handle(take app: HealingApp, take req: AppRequest) -> AppStep {
    // Fail-closed pre-validation: the original `app` is returned untouched.
    if !req.route.ok {
        return err_step(app, 404, ERR_ROUTE_NOT_FOUND, "no_route", "route")
    }
    if !life.valid_tenant(req.tenant) {
        return err_step(app, 403, ERR_TENANT, "invalid_tenant", "tenant")
    }
    if !str.eq(req.tenant, app.tenant) {
        return err_step(app, 403, ERR_TENANT, "tenant_mismatch", "tenant")
    }
    if str.len(req.body_json) > 0 && !json_valid(req.body_json) {
        return err_step(app, 400, ERR_BAD_REQUEST, "invalid_json", "body")
    }
    if str.len(req.event_key) == 0 {
        return err_step(app, 400, ERR_BAD_REQUEST, "empty_event_key", "event")
    }

    let route = req.route.scope + "|" + req.route.method + "|" + req.route.path
    let tenant = cp(req.tenant)
    let actor = cp(req.actor_id)
    let key = cp(req.event_key)
    let body = cp(req.body_json)
    let slug = cp(req.route.slug)
    let resource_id = cp(req.route.resource_id)
    let is_public = req.route.public

    // ---- 12 six-primitive routes (admin-api) ----
    if str.eq(route, "admin-api|GET|/life/contracts")
        || str.eq(route, "admin-api|GET|/life/entitlements")
        || str.eq(route, "admin-api|GET|/life/billing-schedules")
        || str.eq(route, "admin-api|GET|/life/journeys")
        || str.eq(route, "admin-api|GET|/life/fulfillments")
        || str.eq(route, "admin-api|GET|/life/attribution-splits")
    {
        var which: i64 = 0
        if str.eq(route, "admin-api|GET|/life/entitlements") { which = 1 }
        else if str.eq(route, "admin-api|GET|/life/billing-schedules") { which = 2 }
        else if str.eq(route, "admin-api|GET|/life/journeys") { which = 3 }
        else if str.eq(route, "admin-api|GET|/life/fulfillments") { which = 4 }
        else if str.eq(route, "admin-api|GET|/life/attribution-splits") { which = 5 }
        let data = primitive_get_data(app, which)
        return ok_step(app, 200, "", route, data, StrVec.new())
    }
    if str.eq(route, "admin-api|POST|/life/contracts") {
        let input = make_input(tenant, key, actor, "{}")
        let next_svc = life_service.activate_contract(clone_svc(app.svc), input)
        return finish_write(app, next_svc, route)
    }
    if str.eq(route, "admin-api|POST|/life/journeys") {
        let payload = if str.len(body) > 0 { body } else { "{}" }
        let input = make_input(tenant, key, actor, payload)
        let next_svc = life_service.apply_lead(clone_svc(app.svc), input)
        return finish_write(app, next_svc, route)
    }
    if str.eq(route, "admin-api|POST|/life/entitlements") {
        let input = make_input(tenant, key, actor, "{}")
        let units = body_i64(body, "units", 1)
        let next_svc = life_service.consume_session(clone_svc(app.svc), input, units)
        return finish_write(app, next_svc, route)
    }
    if str.eq(route, "admin-api|POST|/life/billing-schedules") {
        let input = make_input(tenant, key, actor, "{}")
        let next_svc = life_service.settle_billing(clone_svc(app.svc), input, app.now_sec)
        return finish_write(app, next_svc, route)
    }
    if str.eq(route, "admin-api|POST|/life/fulfillments") {
        let input = make_input(tenant, key, actor, "{}")
        let risk = body_i64(body, "risk_score", 30)
        let crisis = body_bool(body, "crisis", false) || risk >= life_service.CRISIS_RISK_THRESHOLD
        let next_svc = life_service.apply_assessment(clone_svc(app.svc), input, risk, crisis)
        return finish_write(app, next_svc, route)
    }
    if str.eq(route, "admin-api|POST|/life/attribution-splits") {
        let input = make_input(tenant, key, actor, "{}")
        let beneficiary = body_str(body, "beneficiary_id")
        let rate_bps = body_i64(body, "rate_bps", 0)
        let next_svc = apply_split_leg(clone_svc(app.svc), input, beneficiary, rate_bps)
        return finish_write(app, next_svc, route)
    }

    // ---- assessment / crisis guard review (admin-api) ----
    if str.eq(route, "admin-api|GET|/healing/assessments") {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_str("event_type", app.svc.fulfillment.event_type)
        jb.kv_bool("crisis_flag", app.svc.fulfillment.crisis_flag)
        jb.kv_i64("crisis_blocks", crisis_block_count(app.svc.findings))
        jb.kv_i64("processed", app.svc.processed)
        jb.end_obj()
        return ok_step(app, 200, "", route, jb.finish(), StrVec.new())
    }
    if str.eq(route, "admin-api|POST|/healing/assessments") {
        let risk = body_i64(body, "risk_score", 30)
        let crisis = body_bool(body, "crisis", false) || risk >= life_service.CRISIS_RISK_THRESHOLD
        let input = make_input(tenant, key, actor, "{}")
        let next_svc = life_service.apply_assessment(clone_svc(app.svc), input, risk, crisis)
        if next_svc.processed > app.svc.processed {
            let blocked = crisis_block_count(next_svc.findings)
                > crisis_block_count(app.svc.findings)
            if !blocked {
                app.cron = schedule_task(
                    take app.cron, tenant, app.now_sec, app.processed + 1,
                    "assessment_followup", FOLLOWUP_INTERVAL,
                )
            }
            return commit_key(app, next_svc, route, blocked)
        }
        return service_failure(app, next_svc, route)
    }
    if str.eq(route, "admin-api|GET|/healing/crisis-guards") {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_i64("crisis_blocks", crisis_block_count(app.svc.findings))
        jb.kv_i64("svc_findings", app.svc.findings.len())
        jb.kv_i64("app_findings", app.findings.len())
        jb.kv_bool("review_required", crisis_block_count(app.svc.findings) > 0)
        jb.kv_raw("cron", cron.report_json(app.cron))
        jb.end_obj()
        return ok_step(app, 200, "", route, jb.finish(), StrVec.new())
    }
    if str.eq(route, "admin-api|POST|/healing/crisis-guards/:id/review") {
        if !valid_segment(resource_id) {
            return err_step(app, 400, ERR_BAD_REQUEST, "invalid_resource_id", "review")
        }
        let input = make_input(tenant, key, actor, "{}")
        let next_svc = life_service.apply_lead(clone_svc(app.svc), input)
        if next_svc.processed > app.svc.processed {
            let blocks = crisis_block_count(next_svc.findings)
            app.svc = next_svc
            app.processed += 1
            var jb = JsonBuilder.new()
            jb.begin_obj()
            jb.kv_str("resource_id", resource_id)
            jb.kv_bool("reviewed", true)
            jb.kv_i64("crisis_blocks", blocks)
            jb.kv_raw("cron", cron.report_json(app.cron))
            jb.end_obj()
            let code = if blocks > 0 { life_service.ERR_CRISIS_BLOCK } else { "" }
            return ok_step(app, 200, code, route, jb.finish(), StrVec.new())
        }
        return service_failure(app, next_svc, route)
    }

    // ---- industry pack (admin-api) ----
    if str.eq(route, "admin-api|POST|/packs/healing/precheck")
        || str.eq(route, "admin-api|POST|/packs/healing/install")
        || str.eq(route, "admin-api|GET|/packs/healing/status")
    {
        let manifest_raw = if str.len(body_str(body, "code")) > 0 { body } else { default_pack_manifest() }
        let manifest = pack.parse_manifest(manifest_raw)
        var tables = body_str_vec(body, "existing_tables")
        var flags = body_str_vec(body, "active_flags")
        if str.len(body) == 0 || !JsonDoc.parse(body).has_path("existing_tables") {
            tables = manifest.required_tables.clone()
        }
        if str.len(body) == 0 || !JsonDoc.parse(body).has_path("active_flags") {
            flags = manifest.module_flags.clone()
        }
        let report = pack.precheck(
            clone_manifest(manifest),
            take tables,
            take flags,
        )
        if str.eq(route, "admin-api|POST|/packs/healing/precheck") {
            var jb = JsonBuilder.new()
            jb.begin_obj()
            jb.kv_raw("precheck", pack.report_json(take clone_precheck(report)))
            jb.end_obj()
            let code = if report.ok { "" } else { "pack_precheck_failed" }
            return ok_step(app, 200, code, route, jb.finish(), StrVec.new())
        }
        if str.eq(route, "admin-api|GET|/packs/healing/status") {
            var jb = JsonBuilder.new()
            jb.begin_obj()
            jb.kv_str("pack", "healing")
            jb.kv_bool("ready", report.ok)
            jb.kv_raw("cron", cron.report_json(app.cron))
            jb.end_obj()
            return ok_step(app, 200, "", route, jb.finish(), StrVec.new())
        }
        // install
        if !report.ok {
            return err_step(app, 400, "pack_precheck_failed", "install", "precheck")
        }
        let plan = pack.install_plan(clone_manifest(manifest), take clone_precheck(report))
        if str.len(plan) == 0 {
            return err_step(app, 400, "pack_install_failed", "install", "plan")
        }
        let input = make_input(tenant, key, actor, "{}")
        let next_svc = life_service.apply_lead(clone_svc(app.svc), input)
        if next_svc.processed <= app.svc.processed {
            return service_failure(app, next_svc, route)
        }
        app.svc = next_svc
        app.cron = schedule_task(
            take app.cron, tenant, app.now_sec, app.processed + 1,
            "sop_step", PACK_INTERVAL,
        )
        app.processed += 1
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_raw("install_plan", plan)
        jb.end_obj()
        return ok_step(app, 201, "", route, jb.finish(), StrVec.new())
    }

    // ---- public landing / assessment / UTM (never tenant-private data) ----
    if str.eq(route, "public|GET|/p/:slug")
        || str.eq(route, "public|POST|/p/:slug/assessment")
        || str.eq(route, "public|POST|/p/:slug/utm")
    {
        if !is_public || !valid_segment(slug) {
            return err_step(app, 400, ERR_BAD_REQUEST, "invalid_slug", "public")
        }
        var kind: str = "landing"
        if str.eq(route, "public|POST|/p/:slug/assessment") { kind = "assessment" }
        if str.eq(route, "public|POST|/p/:slug/utm") { kind = "utm" }
        if str.eq(route, "public|GET|/p/:slug") {
            var jb = JsonBuilder.new()
            jb.begin_obj()
            jb.kv_str("slug", slug)
            jb.kv_str("kind", kind)
            jb.kv_bool("public", true)
            jb.end_obj()
            return ok_step(app, 200, "", route, jb.finish(), StrVec.new())
        }
        if str.eq(kind, "assessment") {
            let input = make_input(tenant, key, actor, "{}")
            let next_svc = life_service.apply_assessment(clone_svc(app.svc), input, 30, false)
            return public_write(app, next_svc, route, slug, kind)
        }
        let input = make_input(tenant, key, actor, "{}")
        let next_svc = life_service.apply_lead(clone_svc(app.svc), input)
        return public_write(app, next_svc, route, slug, kind)
    }

    // ---- check-ins / moods / milestones (app-api) ----
    if str.eq(route, "app-api|GET|/healing/check-ins")
        || str.eq(route, "app-api|GET|/healing/moods")
        || str.eq(route, "app-api|GET|/healing/milestones")
    {
        var query: str = "check in"
        if str.eq(route, "app-api|GET|/healing/moods") { query = "mood" }
        if str.eq(route, "app-api|GET|/healing/milestones") { query = "milestone" }
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_raw("rag", rag_summary(take clone_rag(app.rag), tenant, cp(query)))
        jb.kv_i64("used_units", app.svc.entitlement.used_units)
        jb.kv_i64("crisis_blocks", crisis_block_count(app.svc.findings))
        jb.kv_raw("cron", cron.report_json(app.cron))
        jb.end_obj()
        return ok_step(app, 200, "", route, jb.finish(), StrVec.new())
    }
    if str.eq(route, "app-api|POST|/healing/check-ins")
        || str.eq(route, "app-api|POST|/healing/moods")
    {
        let kind = if str.eq(route, "app-api|POST|/healing/check-ins") { "check_in" } else { "mood" }
        let units = body_i64(body, "units", 1)
        let input = make_input(tenant, key, actor, "{}")
        let next_svc = life_service.consume_session(clone_svc(app.svc), input, units)
        if next_svc.processed > app.svc.processed {
            app.svc = next_svc
            app.processed += 1
            let doc_key = "healing/" + kind
            app.rag = add_healing_chunk(
                take app.rag, tenant, doc_key, app.processed,
                "healing " + kind + " practice recorded",
            )
            app.cron = schedule_task(
                take app.cron, tenant, app.now_sec, app.processed,
                "sop_step", FOLLOWUP_INTERVAL,
            )
            var jb = JsonBuilder.new()
            jb.begin_obj()
            jb.kv_str("kind", kind)
            jb.kv_i64("used_units", app.svc.entitlement.used_units)
            jb.kv_raw("rag", rag_summary(take clone_rag(app.rag), tenant, cp(kind)))
            jb.end_obj()
            return ok_step(app, 201, "", route, jb.finish(), StrVec.new())
        }
        return service_failure(app, next_svc, route)
    }

    // ---- AI guard-gated routes (never emit prompt or perform network I/O) ----
    if str.eq(route, "app-api|POST|/ai/plan")
        || str.eq(route, "app-api|POST|/ai/copy")
        || str.eq(route, "app-api|GET|/ai/conversations")
    {
        let kind = if str.eq(route, "app-api|POST|/ai/plan") { "plan" }
            else if str.eq(route, "app-api|POST|/ai/copy") { "copy" }
            else { "conversations" }
        let deny_topics = pack.parse_manifest(default_pack_manifest()).deny_topics
        let decision = guard_decision(body, kind, deny_topics)
        if !decision.ok {
            var findings = StrVec.new()
            findings.push(app_finding("ai_guard", llm.ERR_GUARD_DENY, kind))
            let b = error_body(403, llm.ERR_GUARD_DENY, "deny_topic", take findings.clone())
            return AppStep {
                app: app,
                reply: make_reply(403, llm.ERR_GUARD_DENY, b, findings),
            }
        }
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_str("kind", kind)
        jb.kv_bool("allowed", true)
        jb.kv_bool("network_called", false)
        jb.kv_raw("guard", llm.report_json(take decision))
        jb.end_obj()
        let data = jb.finish()
        if str.eq(route, "app-api|GET|/ai/conversations") {
            return ok_step(app, 200, "", route, data, StrVec.new())
        }
        let input = make_input(tenant, key, actor, "{}")
        let next_svc = life_service.apply_lead(clone_svc(app.svc), input)
        if next_svc.processed > app.svc.processed {
            app.svc = next_svc
            app.processed += 1
            return ok_step(app, 201, "", route, data, StrVec.new())
        }
        return service_failure(app, next_svc, route)
    }

    // ---- WebSocket entry & status ----
    if str.eq(route, "app-api|GET|/ws/im")
        || str.eq(route, "app-api|GET|/ws/im/status")
    {
        var jb = JsonBuilder.new()
        jb.begin_obj()
        jb.kv_str("transport", "ws")
        jb.kv_str("channel", "im")
        jb.kv_bool("tenant_scoped", true)
        jb.kv_bool("ready", true)
        jb.kv_raw("fanout", fanout_driver.report_json(app.fanout))
        jb.kv_raw("cron", cron.report_json(app.cron))
        jb.end_obj()
        return ok_step(app, 200, "", route, jb.finish(), StrVec.new())
    }

    err_step(app, 404, ERR_ROUTE_NOT_FOUND, "unhandled_route", "route")
}

pub fn report_json(take step: AppStep) -> str {
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_i64("status", step.reply.status)
    jb.kv_str("code", step.reply.code)
    jb.kv_i64("processed", step.app.processed)
    jb.kv_i64("reply_body_bytes", str.len(step.reply.body))
    jb.kv_i64("app_findings", step.app.findings.len())
    jb.kv_i64("reply_findings", step.reply.findings.len())
    jb.kv_i64("tenant_bytes", str.len(step.app.tenant))
    jb.kv_i64("svc_processed", step.app.svc.processed)
    jb.kv_i64("svc_findings", step.app.svc.findings.len())
    jb.kv_i64("rag_chunks", step.app.rag.chunks.len())
    jb.kv_i64("cron_tasks", step.app.cron.tasks.len())
    jb.kv_i64("fanout_deliveries", step.app.fanout.deliveries.len())
    jb.end_obj()
    let out = jb.finish()
    if json_valid(out) { out } else { "{}" }
}
