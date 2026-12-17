-- Enable pgvector extension for semantic runbook search
CREATE EXTENSION IF NOT EXISTS vector;

-- 1. Analysts & RBAC Roles
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('tier1_analyst', 'tier2_responder', 'admin')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Ingested Security Alerts / Incidents (with idempotency protection)
CREATE TABLE IF NOT EXISTS incidents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    idempotency_key TEXT UNIQUE NOT NULL,
    source TEXT NOT NULL,
    title TEXT NOT NULL,
    raw_payload JSONB NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'TRIAGING', 'AWAITING_APPROVAL', 'RESOLVED', 'CLOSED')),
    triage_summary JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Permission-Tagged SOC Runbooks (Pre-Retrieval RBAC RAG)
CREATE TABLE IF NOT EXISTS runbook_chunks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    runbook_name TEXT NOT NULL,
    section TEXT NOT NULL,
    classification TEXT NOT NULL CHECK (classification IN ('INTERNAL', 'CONFIDENTIAL', 'RESTRICTED')),
    allowed_roles TEXT[] NOT NULL,
    content TEXT NOT NULL,
    embedding vector(1536),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Index for fast role filtering before vector search
CREATE INDEX IF NOT EXISTS idx_runbook_roles ON runbook_chunks USING GIN (allowed_roles);

-- 4. Human-in-the-Loop Pending Approvals (Write Actions)
CREATE TABLE IF NOT EXISTS pending_approvals (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    action_type TEXT NOT NULL, -- e.g. block_ip, disable_user, create_jira_ticket, close_alert
    action_payload JSONB NOT NULL,
    justification TEXT NOT NULL,
    cited_chunk_ids UUID[] NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'AWAITING_APPROVAL' CHECK (status IN ('AWAITING_APPROVAL', 'APPROVED', 'REJECTED', 'EXECUTED', 'FAILED')),
    reviewed_by UUID REFERENCES users(id),
    review_note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reviewed_at TIMESTAMPTZ
);

-- 5. Immutable Append-Only Audit Log
CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    incident_id UUID REFERENCES incidents(id),
    actor TEXT NOT NULL, -- 'system_agent' or user UUID/email
    actor_role TEXT NOT NULL,
    event_type TEXT NOT NULL, -- ALERT_INGESTED, RAG_RETRIEVED, TOOL_CALLED, ACTION_PROPOSED, ACTION_APPROVED, ACTION_REJECTED, ACTION_EXECUTED
    retrieved_chunk_ids UUID[] NOT NULL DEFAULT '{}',
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Prevent accidental or malicious UPDATE/DELETE on audit_logs
CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only and cannot be modified or deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_log_mutation();