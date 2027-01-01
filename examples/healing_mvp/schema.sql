-- gmodu x heyhai Life Contract OS - healing Industry Pack MVP schema
-- Matches docs/MVP_HEALING.md section 2 (18 numbered groups / 20 tables).
-- Tenant isolation is mandatory: every table has `tenant_id BIGINT NOT NULL`,
-- a leading `(tenant_id, ...)` composite index, and NO default tenant fallback.
-- All queries must bind the verified JWT tenant claim explicitly (b32 gate).

-- 001 system_tenant: tenant principal
CREATE TABLE IF NOT EXISTS system_tenant (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    code VARCHAR(64) NOT NULL,
    name VARCHAR(128) NOT NULL,
    status VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_system_tenant_code UNIQUE (tenant_id, code)
);
CREATE INDEX IF NOT EXISTS idx_system_tenant_tenant_status ON system_tenant (tenant_id, status);

-- 002 system_user: users and consultants (password_hash excluded by FDE)
CREATE TABLE IF NOT EXISTS system_user (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    username VARCHAR(64) NOT NULL,
    display_name VARCHAR(128) NOT NULL,
    password_hash TEXT NOT NULL,
    role_code VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_system_user_username UNIQUE (tenant_id, username)
);
CREATE INDEX IF NOT EXISTS idx_system_user_tenant_status ON system_user (tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_system_user_tenant_role ON system_user (tenant_id, role_code);

-- 003 system_role / system_permission: RBAC permission codes
CREATE TABLE IF NOT EXISTS system_role (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    role_code VARCHAR(64) NOT NULL,
    name VARCHAR(128) NOT NULL,
    status VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_system_role_code UNIQUE (tenant_id, role_code)
);
CREATE INDEX IF NOT EXISTS idx_system_role_tenant_status ON system_role (tenant_id, status);

CREATE TABLE IF NOT EXISTS system_permission (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    perm_code VARCHAR(128) NOT NULL,
    role_code VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_system_permission_code UNIQUE (tenant_id, perm_code)
);
CREATE INDEX IF NOT EXISTS idx_system_permission_tenant_role ON system_permission (tenant_id, role_code);

-- 004 life_industry_pack: industry pack manifest
CREATE TABLE IF NOT EXISTS life_industry_pack (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    pack_code VARCHAR(64) NOT NULL,
    name VARCHAR(128) NOT NULL,
    manifest_json JSONB NOT NULL,
    status VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_life_industry_pack_code UNIQUE (tenant_id, pack_code)
);
CREATE INDEX IF NOT EXISTS idx_life_industry_pack_tenant_status ON life_industry_pack (tenant_id, status);

-- 005 crm_customer: customer principal
CREATE TABLE IF NOT EXISTS crm_customer (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    name VARCHAR(128) NOT NULL,
    phone VARCHAR(32),
    email VARCHAR(192),
    owner_id BIGINT,
    status VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_crm_customer_tenant_status ON crm_customer (tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_crm_customer_tenant_owner ON crm_customer (tenant_id, owner_id);

-- 006 marketing_lead: unified lead pool
CREATE TABLE IF NOT EXISTS marketing_lead (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    customer_id BIGINT,
    utm_source VARCHAR(64),
    utm_campaign VARCHAR(128),
    score INT NOT NULL DEFAULT 0,
    stage VARCHAR(32) NOT NULL,
    landing_slug VARCHAR(128),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_marketing_lead_tenant_stage ON marketing_lead (tenant_id, stage);
CREATE INDEX IF NOT EXISTS idx_marketing_lead_tenant_utm ON marketing_lead (tenant_id, utm_source);

-- 007 marketing_landing_page: login-free assessment landing page
CREATE TABLE IF NOT EXISTS marketing_landing_page (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    slug VARCHAR(128) NOT NULL UNIQUE,
    title VARCHAR(192) NOT NULL,
    pack_code VARCHAR(64) NOT NULL,
    config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    status VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_marketing_landing_page_tenant_status ON marketing_landing_page (tenant_id, status);

-- 008 life_contract: contract master with state machine
CREATE TABLE IF NOT EXISTS life_contract (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    contract_no VARCHAR(64) NOT NULL,
    customer_id BIGINT NOT NULL,
    pack_code VARCHAR(64) NOT NULL,
    amount_cents BIGINT NOT NULL DEFAULT 0,
    status VARCHAR(32) NOT NULL,
    started_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_life_contract_status CHECK (status IN ('draft', 'pending_sign', 'active', 'renewing', 'expired'))
);
CREATE INDEX IF NOT EXISTS idx_life_contract_tenant_status ON life_contract (tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_life_contract_tenant_customer ON life_contract (tenant_id, customer_id);

-- 009 life_entitlement: entitlement units and reset cycle
CREATE TABLE IF NOT EXISTS life_entitlement (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    contract_id BIGINT NOT NULL,
    entitlement_code VARCHAR(64) NOT NULL,
    total_units INT NOT NULL,
    used_units INT NOT NULL DEFAULT 0,
    reset_cycle VARCHAR(32) NOT NULL,
    status VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_life_entitlement_tenant_contract ON life_entitlement (tenant_id, contract_id);
CREATE INDEX IF NOT EXISTS idx_life_entitlement_tenant_status ON life_entitlement (tenant_id, status);

-- 010 life_billing_schedule: periodic billing
CREATE TABLE IF NOT EXISTS life_billing_schedule (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    contract_id BIGINT NOT NULL,
    seq_no INT NOT NULL,
    amount_cents BIGINT NOT NULL,
    due_at TIMESTAMPTZ NOT NULL,
    paid_at TIMESTAMPTZ,
    status VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_life_billing_schedule_tenant_status ON life_billing_schedule (tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_life_billing_schedule_tenant_due ON life_billing_schedule (tenant_id, due_at);

-- 011 life_journey_instance: journey instance and SOP tasks
CREATE TABLE IF NOT EXISTS life_journey_instance (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    contract_id BIGINT NOT NULL,
    customer_id BIGINT,
    stage VARCHAR(32) NOT NULL,
    sop_task_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    status VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_life_journey_instance_tenant_stage ON life_journey_instance (tenant_id, stage);
CREATE INDEX IF NOT EXISTS idx_life_journey_instance_tenant_contract ON life_journey_instance (tenant_id, contract_id);

-- 012 life_fulfillment_event: fulfillment, check-in and mood tracking
CREATE TABLE IF NOT EXISTS life_fulfillment_event (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    contract_id BIGINT,
    customer_id BIGINT,
    event_type VARCHAR(64) NOT NULL,
    event_date DATE,
    mood_score INT,
    evidence_json JSONB,
    status VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_life_fulfillment_event_tenant_type ON life_fulfillment_event (tenant_id, event_type);
CREATE INDEX IF NOT EXISTS idx_life_fulfillment_event_tenant_created ON life_fulfillment_event (tenant_id, created_at);

-- 013 life_attribution_split: attribution and split
CREATE TABLE IF NOT EXISTS life_attribution_split (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    contract_id BIGINT,
    lead_id BIGINT,
    beneficiary_id BIGINT NOT NULL,
    rate_bps INT NOT NULL,
    amount_cents BIGINT NOT NULL DEFAULT 0,
    status VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_life_attribution_split_tenant_beneficiary ON life_attribution_split (tenant_id, beneficiary_id);
CREATE INDEX IF NOT EXISTS idx_life_attribution_split_tenant_contract ON life_attribution_split (tenant_id, contract_id);

-- 014 healing_assessment: physical/mental scale assessment
CREATE TABLE IF NOT EXISTS healing_assessment (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    customer_id BIGINT NOT NULL,
    lead_id BIGINT,
    pack_code VARCHAR(64) NOT NULL,
    scale_code VARCHAR(64) NOT NULL,
    risk_score INT NOT NULL DEFAULT 0,
    crisis_flag BOOLEAN NOT NULL DEFAULT FALSE,
    answers_json JSONB,
    status VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_healing_assessment_tenant_customer ON healing_assessment (tenant_id, customer_id);
CREATE INDEX IF NOT EXISTS idx_healing_assessment_tenant_crisis ON healing_assessment (tenant_id, crisis_flag);

-- 015 healing_crisis_guard: crisis intervention audit trail
CREATE TABLE IF NOT EXISTS healing_crisis_guard (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    assessment_id BIGINT NOT NULL,
    customer_id BIGINT,
    severity VARCHAR(32) NOT NULL,
    decision VARCHAR(32) NOT NULL,
    reviewer_id BIGINT,
    note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_healing_crisis_guard_tenant_severity ON healing_crisis_guard (tenant_id, severity);
CREATE INDEX IF NOT EXISTS idx_healing_crisis_guard_tenant_assessment ON healing_crisis_guard (tenant_id, assessment_id);

-- 016 ai_prompt_contract: industry compliance prompt contract
CREATE TABLE IF NOT EXISTS ai_prompt_contract (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    pack_code VARCHAR(64) NOT NULL,
    prompt_code VARCHAR(64) NOT NULL,
    system_prompt TEXT NOT NULL,
    deny_topics_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    status VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_ai_prompt_contract_code UNIQUE (tenant_id, prompt_code)
);
CREATE INDEX IF NOT EXISTS idx_ai_prompt_contract_tenant_pack ON ai_prompt_contract (tenant_id, pack_code);

-- 017 ai_conversation: AI conversation session
CREATE TABLE IF NOT EXISTS ai_conversation (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    lead_id BIGINT,
    customer_id BIGINT,
    contract_id BIGINT,
    prompt_code VARCHAR(64),
    title VARCHAR(192),
    status VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ai_conversation_tenant_lead ON ai_conversation (tenant_id, lead_id);
CREATE INDEX IF NOT EXISTS idx_ai_conversation_tenant_customer ON ai_conversation (tenant_id, customer_id);

-- 018 gmodu_dead_letter / gmodu_outbox: framework transactional events
CREATE TABLE IF NOT EXISTS gmodu_dead_letter (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    topic VARCHAR(128) NOT NULL,
    payload_json JSONB NOT NULL,
    error_code VARCHAR(64),
    attempts INT NOT NULL DEFAULT 0,
    status VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_gmodu_dead_letter_tenant_status ON gmodu_dead_letter (tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_gmodu_dead_letter_tenant_topic ON gmodu_dead_letter (tenant_id, topic);

CREATE TABLE IF NOT EXISTS gmodu_outbox (
    id BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL,
    aggregate_type VARCHAR(64) NOT NULL,
    aggregate_id BIGINT NOT NULL,
    event_type VARCHAR(128) NOT NULL,
    payload_json JSONB NOT NULL,
    status VARCHAR(32) NOT NULL,
    published_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_gmodu_outbox_tenant_status ON gmodu_outbox (tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_gmodu_outbox_tenant_aggregate ON gmodu_outbox (tenant_id, aggregate_type, aggregate_id);
