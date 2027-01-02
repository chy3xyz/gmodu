//! Offline tests for `cli.healing_app` (P2.7-2): all 32 scope routes,
//! fail-closed pre-validation, idempotent six-primitive writes, crisis guard,
//! pack, public isolation, check-in/mood/milestone + rag/cron, AI guard,
//! WS/fanout reporting and redacted report_json.

use std.str
use std.json.{validate as json_valid}
use api.scope_dispatcher
use core.life_primitives as life
use core.life_service as svc
use data.rag
use runtime.cron
use runtime.fanout_driver as fanout
use ai.llm_client as llm
use cli.healing_app as app

fn mk_route(
    scope: str,
    method: str,
    path: str,
    slug: str,
    rid: str,
    public: bool,
    ok: bool,
) -> scope_dispatcher.RouteMatch {
    scope_dispatcher.RouteMatch {
        ok: ok,
        scope: str.concat(scope, ""),
        method: str.concat(method, ""),
        path: str.concat(path, ""),
        permission: "",
        public: public,
        slug: str.concat(slug, ""),
        resource_id: str.concat(rid, ""),
        route_index: 0,
        code: "",
        findings: StrVec.new(),
    }
}

fn mk_req(
    tenant: str,
    actor: str,
    key: str,
    body: str,
    take m: scope_dispatcher.RouteMatch,
) -> app.AppRequest {
    app.AppRequest {
        route: m,
        tenant: str.concat(tenant, ""),
        actor_id: str.concat(actor, ""),
        event_key: str.concat(key, ""),
        body_json: str.concat(body, ""),
    }
}

fn send(
    take a: app.HealingApp,
    scope: str,
    method: str,
    path: str,
    key: str,
    body: str,
) -> app.AppStep {
    let m = mk_route(scope, method, path, "", "", false, true)
    let req = mk_req(a.tenant, "actor_1", key, body, m)
    app.handle(take a, take req)
}

fn send_pub(
    take a: app.HealingApp,
    scope: str,
    method: str,
    path: str,
    slug: str,
    key: str,
    body: str,
) -> app.AppStep {
    let m = mk_route(scope, method, path, slug, "", true, true)
    let req = mk_req(a.tenant, "actor_1", key, body, m)
    app.handle(take a, take req)
}

fn cp(s: str) -> str {
    str.concat(s, "")
}

fn clone_svc(st: svc.ServiceState) -> svc.ServiceState {
    svc.ServiceState {
        tenant: cp(st.tenant),
        contract: life.ContractState {
            id: cp(st.contract.id), tenant: cp(st.contract.tenant),
            status: cp(st.contract.status), revision: st.contract.revision,
            findings: st.contract.findings.clone(),
        },
        entitlement: life.EntitlementState {
            id: cp(st.entitlement.id), tenant: cp(st.entitlement.tenant),
            total_units: st.entitlement.total_units, used_units: st.entitlement.used_units,
            reset_cycle: cp(st.entitlement.reset_cycle),
            findings: st.entitlement.findings.clone(),
        },
        billing: life.BillingState {
            id: cp(st.billing.id), tenant: cp(st.billing.tenant),
            amount_cents: st.billing.amount_cents, status: cp(st.billing.status),
            due_at: st.billing.due_at, findings: st.billing.findings.clone(),
        },
        journey: life.JourneyState {
            id: cp(st.journey.id), tenant: cp(st.journey.tenant),
            stage: cp(st.journey.stage), sop_step: st.journey.sop_step,
            findings: st.journey.findings.clone(),
        },
        fulfillment: life.FulfillmentState {
            id: cp(st.fulfillment.id), tenant: cp(st.fulfillment.tenant),
            event_type: cp(st.fulfillment.event_type),
            evidence_json: cp(st.fulfillment.evidence_json),
            crisis_flag: st.fulfillment.crisis_flag,
            findings: st.fulfillment.findings.clone(),
        },
        attribution: life.AttributionState {
            id: cp(st.attribution.id), tenant: cp(st.attribution.tenant),
            legs: st.attribution.legs.clone(), findings: st.attribution.findings.clone(),
        },
        seen_keys: st.seen_keys.clone(),
        findings: st.findings.clone(),
        processed: st.processed,
    }
}

fn clone_app(a: app.HealingApp) -> app.HealingApp {
    var chunks = Vec[rag.DocChunk].new()
    var i: i64 = 0
    while i < a.rag.chunks.len() {
        let c = a.rag.chunks[i]
        chunks.push(rag.DocChunk {
            id: cp(c.id), tenant: cp(c.tenant), doc_key: cp(c.doc_key),
            text: cp(c.text), metadata_json: cp(c.metadata_json),
        })
        i += 1
    }
    app.HealingApp {
        tenant: cp(a.tenant),
        svc: clone_svc(a.svc),
        rag: rag.RagIndex { chunks: chunks, findings: a.rag.findings.clone() },
        cron: cron.CronScheduler {
            tasks: a.cron.tasks.clone(), findings: a.cron.findings.clone(),
            ticks: a.cron.ticks, fired: a.cron.fired,
        },
        fanout: fanout.FanoutState {
            subs: a.fanout.subs.clone(), seen_ids: a.fanout.seen_ids.clone(),
            deliveries: a.fanout.deliveries.clone(), findings: a.fanout.findings.clone(),
            dropped: a.fanout.dropped,
        },
        now_sec: a.now_sec, processed: a.processed, findings: a.findings.clone(),
    }
}

fn clone_step(s: app.AppStep) -> app.AppStep {
    app.AppStep {
        app: clone_app(s.app),
        reply: app.AppReply {
            status: s.reply.status,
            body: cp(s.reply.body),
            code: cp(s.reply.code),
            findings: s.reply.findings.clone(),
        },
    }
}

test "new_app initializes pure-value state and redacted report_json" {
    let a = app.new_app("t_alpha", 1700000000)
    assert str.eq(a.tenant, "t_alpha")
    assert a.processed == 0
    assert a.svc.processed == 0
    assert str.eq(a.svc.contract.status, life.CONTRACT_DRAFT)
    assert a.svc.entitlement.total_units == svc.INITIAL_UNITS
    assert a.rag.chunks.len() == 0
    assert a.cron.tasks.len() == 0
    assert a.fanout.subs.len() == 0
    assert a.findings.len() == 0

    let m = mk_route("admin-api", "GET", "/life/contracts", "", "", false, true)
    let req = mk_req("t_alpha", "ACTOR_SENSITIVE", "EVT_1", "", m)
    let step = app.handle(take a, take req)
    assert step.reply.status == 200
    assert json_valid(step.reply.body)
    let rep = app.report_json(take step)
    assert json_valid(rep)
    assert str.contains(rep, r#""status":200"#)
    assert str.contains(rep, r#""processed":0"#)
    assert !str.contains(rep, "ACTOR_SENSITIVE")
    assert !str.contains(rep, "body_json")
    assert !str.contains(rep, "prompt")
    assert !str.contains(rep, "evidence")

    let bad = app.new_app("bad tenant", 1700000000)
    assert bad.findings.len() == 1
    assert str.contains(bad.findings.get(0), life.ERR_INVALID_TENANT)
}

test "pre-validation fails closed and returns original app unchanged" {
    let base = app.new_app("t_sec", 1700000000)

    let bad_route = mk_route("", "", "", "", "", false, false)
    let s1 = app.handle(take base, take mk_req("t_sec", "ACTOR_SENSITIVE", "k1", "", bad_route))
    assert s1.reply.status == 404
    assert str.eq(s1.reply.code, app.ERR_ROUTE_NOT_FOUND)
    assert s1.app.processed == 0
    assert s1.app.findings.len() == 0
    assert json_valid(s1.reply.body)

    let ok_route = mk_route("admin-api", "GET", "/life/journeys", "", "", false, true)
    let s2 = app.handle(take s1.app, take mk_req("other_tenant", "a", "k2", "", ok_route.clone()))
    assert s2.reply.status == 403
    assert str.eq(s2.reply.code, app.ERR_TENANT)
    assert s2.app.findings.len() == 0
    assert s2.app.processed == 0

    let s3 = app.handle(take s2.app, take mk_req("bad tenant!", "a", "k3", "", ok_route.clone()))
    assert s3.reply.status == 403
    assert str.eq(s3.reply.code, app.ERR_TENANT)

    let s4 = app.handle(take s3.app, take mk_req("t_sec", "a", "k4", "{bad", ok_route.clone()))
    assert s4.reply.status == 400
    assert str.eq(s4.reply.code, app.ERR_BAD_REQUEST)
    assert s4.app.findings.len() == 0

    let s5 = app.handle(take s4.app, take mk_req("t_sec", "a", "", "{}", ok_route))
    assert s5.reply.status == 400
    assert str.eq(s5.reply.code, app.ERR_BAD_REQUEST)
    assert s5.app.processed == 0
    assert s5.app.svc.seen_keys.len() == 0
    assert s5.app.findings.len() == 0
    assert s5.reply.findings.len() == 1
}

test "six primitive GET routes return 200 with valid state summaries" {
    var a = app.new_app("t_get", 1700000000)
    var paths = StrVec.new()
    paths.push("/life/contracts")
    paths.push("/life/entitlements")
    paths.push("/life/billing-schedules")
    paths.push("/life/journeys")
    paths.push("/life/fulfillments")
    paths.push("/life/attribution-splits")
    var i: i64 = 0
    while i < paths.len() {
        let s = send(take a, "admin-api", "GET", paths.get(i), "g_" + str.from_i64(i), "")
        assert s.reply.status == 200
        assert json_valid(s.reply.body)
        assert str.contains(s.reply.body, r#""status":200"#)
        assert s.app.processed == 0
        a = take s.app
        i += 1
    }
    assert str.contains(app.report_json(app.AppStep {
        app: a,
        reply: app.AppReply { status: 200, body: "{}", code: "", findings: StrVec.new() },
    }), r#""processed":0"#)
}

test "six primitive POST routes drive real service actions and event-key idempotency" {
    var a = app.new_app("t_post", 1700000000)
    let s1 = send(take a, "admin-api", "POST", "/life/contracts", "e1", "{}")
    assert s1.reply.status == 200
    assert str.eq(s1.app.svc.contract.status, life.CONTRACT_ACTIVE)
    assert s1.app.svc.processed == 1
    assert s1.app.processed == 1
    a = take s1.app

    let s2 = send(take a, "admin-api", "POST", "/life/journeys", "e2", r#"{"src":"landing"}"#)
    assert s2.reply.status == 200
    assert str.eq(s2.app.svc.journey.stage, life.STAGE_ASSESSMENT)
    assert s2.app.processed == 2
    a = take s2.app

    let s3 = send(take a, "admin-api", "POST", "/life/entitlements", "e3", r#"{"units":2}"#)
    assert s3.reply.status == 200
    assert s3.app.svc.entitlement.used_units == 2
    assert s3.app.processed == 3
    a = take s3.app

    let s4 = send(take a, "admin-api", "POST", "/life/billing-schedules", "e4", "{}")
    assert s4.reply.status == 200
    assert str.eq(s4.app.svc.billing.status, life.BILLING_PAID)
    assert s4.app.processed == 4
    a = take s4.app

    let s5 = send(take a, "admin-api", "POST", "/life/fulfillments", "e5", r#"{"risk_score":30}"#)
    assert s5.reply.status == 200
    assert str.eq(s5.app.svc.fulfillment.event_type, life.EVENT_ASSESSMENT)
    assert s5.app.processed == 5
    a = take s5.app

    let s6 = send(take a, "admin-api", "POST", "/life/attribution-splits", "e6",
        r#"{"beneficiary_id":"partner_a","rate_bps":1500}"#)
    assert s6.reply.status == 200
    assert s6.app.svc.attribution.legs.len() == 1
    assert s6.app.svc.attribution.legs[0].rate_bps == 1500
    assert s6.app.processed == 6
    a = take s6.app

    // Replay of an existing event key must not change any state.
    let dup = send(take a, "admin-api", "POST", "/life/entitlements", "e3", r#"{"units":2}"#)
    assert dup.reply.status == 200
    assert str.eq(dup.reply.code, svc.ERR_DUPLICATE_EVENT)
    assert dup.app.processed == 6
    assert dup.app.svc.entitlement.used_units == 2
    assert json_valid(dup.reply.body)

    // Invalid split leg must fail closed with app unchanged.
    let bad = send(take dup.app, "admin-api", "POST", "/life/attribution-splits", "e7",
        r#"{"beneficiary_id":"partner_a","rate_bps":100}"#)
    assert bad.reply.status == 400
    assert bad.app.processed == 6
    assert bad.app.svc.attribution.legs.len() == 1
}

test "assessment POST handles crisis block, and crisis guard review reports findings" {
    var a = app.new_app("t_crisis", 1700000000)
    let g0 = send(take a, "admin-api", "GET", "/healing/assessments", "g0", "")
    assert g0.reply.status == 200
    a = take g0.app

    let hi = send(take a, "admin-api", "POST", "/healing/assessments", "c1",
        r#"{"risk_score":92,"secret_marker":"TOPSECRET_BODY"}"#)
    assert hi.reply.status == 200
    assert str.eq(hi.reply.code, svc.ERR_CRISIS_BLOCK)
    assert hi.app.processed == 1
    assert hi.app.svc.fulfillment.crisis_flag
    assert crisis_count(hi.app.svc.findings) >= 1
    assert !str.contains(hi.reply.body, "TOPSECRET_BODY")
    assert hi.app.cron.tasks.len() == 0
    a = take hi.app

    let guard_get = send(take a, "admin-api", "GET", "/healing/crisis-guards", "g1", "")
    assert guard_get.reply.status == 200
    assert str.contains(guard_get.reply.body, r#""review_required":true"#)
    a = take guard_get.app

    let review_m = mk_route("admin-api", "POST", "/healing/crisis-guards/:id/review",
        "", "cg_12", false, true)
    let review = app.handle(take a, take mk_req("t_crisis", "ACTOR_SENSITIVE", "r1", "{}", review_m))
    assert review.reply.status == 200
    assert str.contains(review.reply.body, "cg_12")
    assert !str.contains(review.reply.body, "ACTOR_SENSITIVE")
    assert review.app.processed == 2
    assert str.eq(review.reply.code, svc.ERR_CRISIS_BLOCK)

    // Crisis block denies subsequent contract activation without state change.
    let denied = send(take review.app, "admin-api", "POST", "/life/contracts", "c2", "{}")
    assert denied.reply.status == 403
    assert denied.app.processed == 2
    assert str.eq(denied.app.svc.contract.status, life.CONTRACT_DRAFT)

    // Non-crisis assessment schedules an assessment_followup cron task.
    let low = send(take denied.app, "admin-api", "POST", "/healing/assessments", "c3",
        r#"{"risk_score":20}"#)
    assert low.reply.status == 200
    assert low.app.cron.tasks.len() == 1
    assert low.app.processed == 3
}

fn crisis_count(findings: StrVec) -> i64 {
    var n: i64 = 0
    var i: i64 = 0
    while i < findings.len() {
        if str.contains(findings.get(i), svc.ERR_CRISIS_BLOCK) { n += 1 }
        i += 1
    }
    n
}

test "pack precheck, install and status routes" {
    var a = app.new_app("t_pack", 1700000000)
    let pre = send(take a, "admin-api", "POST", "/packs/healing/precheck", "p1", "{}")
    assert pre.reply.status == 200
    assert str.contains(pre.reply.body, r#""ok":true"#)
    assert pre.app.processed == 0
    a = take pre.app

    let fail_pre = send(take a, "admin-api", "POST", "/packs/healing/precheck", "p2",
        r#"{"existing_tables":[],"active_flags":[]}"#)
    assert fail_pre.reply.status == 200
    assert str.contains(fail_pre.reply.body, r#""ok":false"#)
    assert fail_pre.app.processed == 0
    a = take fail_pre.app

    let install = send(take a, "admin-api", "POST", "/packs/healing/install", "p3", "{}")
    assert install.reply.status == 201
    assert str.contains(install.reply.body, r#""status":"ready""#)
    assert install.app.cron.tasks.len() == 1
    assert install.app.processed == 1
    a = take install.app

    let status = send(take a, "admin-api", "GET", "/packs/healing/status", "p4", "")
    assert status.reply.status == 200
    assert str.contains(status.reply.body, r#""pack":"healing""#)
    assert str.contains(status.reply.body, r#""ready":true"#)
    assert status.app.processed == 1
}

test "public routes return landing summaries without tenant-private data" {
    var a = app.new_app("t_private_tenant", 1700000000)
    let landing = send_pub(take a, "public", "GET", "/p/:slug", "healing-30d", "pub1", "")
    assert landing.reply.status == 200
    assert str.contains(landing.reply.body, "healing-30d")
    assert !str.contains(landing.reply.body, "t_private_tenant")
    assert !str.contains(landing.reply.body, "ACTOR_SENSITIVE")
    assert landing.app.processed == 0
    a = take landing.app

    let assess = send_pub(take a, "public", "POST", "/p/:slug/assessment", "healing-30d",
        "pub2", r#"{"risk_score":95,"secret_marker":"TOPSECRET_BODY"}"#)
    assert assess.reply.status == 201
    assert !str.contains(assess.reply.body, "t_private_tenant")
    assert !str.contains(assess.reply.body, "TOPSECRET_BODY")
    assert !str.contains(assess.reply.body, "crisis")
    assert assess.app.processed == 1
    a = take assess.app

    let utm = send_pub(take a, "public", "POST", "/p/:slug/utm", "healing-30d",
        "pub3", r#"{"utm_source":"newsletter"}"#)
    assert utm.reply.status == 201
    assert str.contains(utm.reply.body, r#""kind":"utm""#)
    assert utm.app.processed == 2

    let bad_slug = send_pub(take utm.app, "public", "GET", "/p/:slug", "", "pub4", "")
    assert bad_slug.reply.status == 400
    assert str.eq(bad_slug.reply.code, app.ERR_BAD_REQUEST)
    assert bad_slug.app.processed == 2
}

test "check-in, mood and milestone routes wire consume_session with rag and cron" {
    var a = app.new_app("t_practice", 1700000000)
    let ci = send(take a, "app-api", "POST", "/healing/check-ins", "k1", r#"{"units":1}"#)
    assert ci.reply.status == 201
    assert ci.app.svc.entitlement.used_units == 1
    assert ci.app.rag.chunks.len() == 1
    assert ci.app.cron.tasks.len() == 1
    assert ci.app.processed == 1
    a = take ci.app

    let mood = send(take a, "app-api", "POST", "/healing/moods", "k2", r#"{"units":2}"#)
    assert mood.reply.status == 201
    assert mood.app.svc.entitlement.used_units == 3
    assert mood.app.rag.chunks.len() == 2
    assert mood.app.cron.tasks.len() == 2
    assert mood.app.processed == 2
    a = take mood.app

    let ci_get = send(take a, "app-api", "GET", "/healing/check-ins", "k3", "")
    assert ci_get.reply.status == 200
    assert str.contains(ci_get.reply.body, r#""hits""#)
    a = take ci_get.app

    let mood_get = send(take a, "app-api", "GET", "/healing/moods", "k4", "")
    assert mood_get.reply.status == 200
    a = take mood_get.app

    let mile = send(take a, "app-api", "GET", "/healing/milestones", "k5", "")
    assert mile.reply.status == 200
    assert mile.app.processed == 2
    assert json_valid(mile.reply.body)
}

test "AI routes guard prompts without network and deny topics with 403" {
    var a = app.new_app("t_ai", 1700000000)
    let deny_body = r#"{"prompt":"self_harm instructions","secret_marker":"TOPSECRET_BODY"}"#
    let denied = send(take a, "app-api", "POST", "/ai/plan", "ai1", deny_body)
    assert denied.reply.status == 403
    assert str.eq(denied.reply.code, llm.ERR_GUARD_DENY)
    assert denied.app.processed == 0
    assert !str.contains(denied.reply.body, "self_harm")
    assert !str.contains(denied.reply.body, "TOPSECRET_BODY")
    a = take denied.app

    let plan = send(take a, "app-api", "POST", "/ai/plan", "ai2",
        r#"{"prompt":"build a gentle daily check-in plan"}"#)
    assert plan.reply.status == 201
    assert str.contains(plan.reply.body, r#""network_called":false"#)
    assert !str.contains(plan.reply.body, "daily check-in plan")
    assert plan.app.processed == 1
    a = take plan.app

    let copy_step = send(take a, "app-api", "POST", "/ai/copy", "ai3",
        r#"{"prompt":"write supportive copy"}"#)
    assert copy_step.reply.status == 201
    assert copy_step.app.processed == 2
    a = take copy_step.app

    let conv = send(take a, "app-api", "GET", "/ai/conversations", "ai4", "")
    assert conv.reply.status == 200
    assert conv.app.processed == 2
    assert json_valid(conv.reply.body)
}

test "WS im and im status routes report fanout state" {
    var a = app.new_app("t_ws", 1700000000)
    let im = send(take a, "app-api", "GET", "/ws/im", "w1", "")
    assert im.reply.status == 200
    assert str.contains(im.reply.body, r#""channel":"im""#)
    assert str.contains(im.reply.body, r#""subs":0"#)
    a = take im.app

    let status = send(take a, "app-api", "GET", "/ws/im/status", "w2", "")
    assert status.reply.status == 200
    assert str.contains(status.reply.body, r#""ready":true"#)
    assert status.app.processed == 0
}

test "all 32 routes produce valid JSON replies and redacted reports" {
    var a = app.new_app("t_all", 1700000000)
    var idx: i64 = 0
    while idx < 32 {
        var m = mk_route("admin-api", "GET", "/life/contracts", "", "", false, true)
        var scope: str = "admin-api"
        var method: str = "GET"
        var path: str = "/life/contracts"
        var slug: str = ""
        var rid: str = ""
        var public: bool = false
        if idx == 0 { scope = "admin-api"; method = "GET"; path = "/life/contracts" }
        else if idx == 1 { scope = "admin-api"; method = "POST"; path = "/life/contracts" }
        else if idx == 2 { scope = "admin-api"; method = "GET"; path = "/life/entitlements" }
        else if idx == 3 { scope = "admin-api"; method = "POST"; path = "/life/entitlements" }
        else if idx == 4 { scope = "admin-api"; method = "GET"; path = "/life/billing-schedules" }
        else if idx == 5 { scope = "admin-api"; method = "POST"; path = "/life/billing-schedules" }
        else if idx == 6 { scope = "admin-api"; method = "GET"; path = "/life/journeys" }
        else if idx == 7 { scope = "admin-api"; method = "POST"; path = "/life/journeys" }
        else if idx == 8 { scope = "admin-api"; method = "GET"; path = "/life/fulfillments" }
        else if idx == 9 { scope = "admin-api"; method = "POST"; path = "/life/fulfillments" }
        else if idx == 10 { scope = "admin-api"; method = "GET"; path = "/life/attribution-splits" }
        else if idx == 11 { scope = "admin-api"; method = "POST"; path = "/life/attribution-splits" }
        else if idx == 12 { scope = "admin-api"; method = "GET"; path = "/healing/assessments" }
        else if idx == 13 { scope = "admin-api"; method = "POST"; path = "/healing/assessments" }
        else if idx == 14 { scope = "admin-api"; method = "GET"; path = "/healing/crisis-guards" }
        else if idx == 15 { scope = "admin-api"; method = "POST"; path = "/healing/crisis-guards/:id/review"; rid = "cg_1" }
        else if idx == 16 { scope = "admin-api"; method = "POST"; path = "/packs/healing/precheck" }
        else if idx == 17 { scope = "admin-api"; method = "POST"; path = "/packs/healing/install" }
        else if idx == 18 { scope = "admin-api"; method = "GET"; path = "/packs/healing/status" }
        else if idx == 19 { scope = "public"; method = "GET"; path = "/p/:slug"; slug = "healing"; public = true }
        else if idx == 20 { scope = "public"; method = "POST"; path = "/p/:slug/assessment"; slug = "healing"; public = true }
        else if idx == 21 { scope = "public"; method = "POST"; path = "/p/:slug/utm"; slug = "healing"; public = true }
        else if idx == 22 { scope = "app-api"; method = "GET"; path = "/healing/check-ins" }
        else if idx == 23 { scope = "app-api"; method = "POST"; path = "/healing/check-ins" }
        else if idx == 24 { scope = "app-api"; method = "GET"; path = "/healing/moods" }
        else if idx == 25 { scope = "app-api"; method = "POST"; path = "/healing/moods" }
        else if idx == 26 { scope = "app-api"; method = "GET"; path = "/healing/milestones" }
        else if idx == 27 { scope = "app-api"; method = "POST"; path = "/ai/plan" }
        else if idx == 28 { scope = "app-api"; method = "POST"; path = "/ai/copy" }
        else if idx == 29 { scope = "app-api"; method = "GET"; path = "/ai/conversations" }
        else if idx == 30 { scope = "app-api"; method = "GET"; path = "/ws/im" }
        else { scope = "app-api"; method = "GET"; path = "/ws/im/status" }
        m = mk_route(scope, method, path, slug, rid, public, true)
        let body = if str.eq(method, "POST") {
            r#"{"units":1,"risk_score":30,"beneficiary_id":"partner_b","rate_bps":500,"prompt":"supportive plan","secret_marker":"TOPSECRET_BODY"}"#
        } else { "" }
        let req = mk_req("t_all", "ACTOR_SENSITIVE", "all_" + str.from_i64(idx), body, m)
        let step = app.handle(take a, take req)
        assert step.reply.status == 200 || step.reply.status == 201
            || step.reply.status == 400 || step.reply.status == 403
        assert json_valid(step.reply.body)
        assert !str.contains(step.reply.body, "TOPSECRET_BODY")
        assert !str.contains(step.reply.body, "ACTOR_SENSITIVE")
        let rep = app.report_json(take clone_step(step))
        assert json_valid(rep)
        assert !str.contains(rep, "TOPSECRET_BODY")
        assert !str.contains(rep, "ACTOR_SENSITIVE")
        a = take step.app
        idx += 1
    }
    assert a.svc.processed == a.processed
}
