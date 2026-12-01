-- SuperPower initial schema (PostgreSQL 15+)
-- See docs/26-database-schema.md for the annotated overview.

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ─── Tenancy ──────────────────────────────────────────────────────────────
CREATE TABLE customer (
    customer_id  TEXT PRIMARY KEY,                 -- e.g. CUSTOMER-ACME
    name         TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'active',   -- active | suspended | archived
    metadata     JSONB NOT NULL DEFAULT '{}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE site (
    site_id      TEXT PRIMARY KEY,                 -- e.g. SITE-ACME-DELHI
    customer_id  TEXT NOT NULL REFERENCES customer(customer_id),
    name         TEXT NOT NULL,
    region       TEXT,
    status       TEXT NOT NULL DEFAULT 'active',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_site_customer ON site(customer_id);

-- ─── Agents ───────────────────────────────────────────────────────────────
CREATE TABLE agent (
    agent_id         TEXT PRIMARY KEY,             -- e.g. AGT-ACME-001
    site_id          TEXT NOT NULL REFERENCES site(site_id),
    customer_id      TEXT NOT NULL REFERENCES customer(customer_id),
    hostname         TEXT NOT NULL,
    os               TEXT NOT NULL,                -- Linux | Windows
    agent_version    TEXT NOT NULL,
    capabilities     JSONB NOT NULL DEFAULT '[]',
    cert_fingerprint TEXT,
    status           TEXT NOT NULL DEFAULT 'enrolled', -- enrolled|online|offline|reconnecting|revoked
    connection_state TEXT NOT NULL DEFAULT 'disconnected',
    last_seen_at     TIMESTAMPTZ,
    health           JSONB NOT NULL DEFAULT '{}',
    enrolled_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_agent_site ON agent(site_id);
CREATE INDEX idx_agent_customer_status ON agent(customer_id, status);

-- ─── Infrastructure inventory ─────────────────────────────────────────────
CREATE TABLE infrastructure (
    infra_id          TEXT PRIMARY KEY,
    site_id           TEXT NOT NULL REFERENCES site(site_id),
    customer_id       TEXT NOT NULL REFERENCES customer(customer_id),
    name              TEXT NOT NULL,               -- FortiSOAR-01
    type              TEXT NOT NULL,               -- FortiSIEM|FortiSOAR|FortiGate|...
    access_method     TEXT NOT NULL,               -- ssh|winrm|api|tcp
    host              TEXT NOT NULL,
    port              INT  NOT NULL,
    credential_ref    TEXT,                        -- vault:... ONLY, never a secret
    preferred_agent_id TEXT REFERENCES agent(agent_id),
    tags              JSONB NOT NULL DEFAULT '{}',
    status            TEXT NOT NULL DEFAULT 'active',
    last_checked_at   TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT credential_ref_is_reference
        CHECK (credential_ref IS NULL OR credential_ref LIKE 'vault:%')
);
CREATE INDEX idx_infra_site ON infrastructure(site_id);

-- ─── RBAC ─────────────────────────────────────────────────────────────────
CREATE TABLE app_user (
    user_id      TEXT PRIMARY KEY,
    email        TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    oidc_sub     TEXT UNIQUE,
    status       TEXT NOT NULL DEFAULT 'active',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE role (
    role_id TEXT PRIMARY KEY,
    name    TEXT NOT NULL UNIQUE
);

CREATE TABLE permission (
    permission_id TEXT PRIMARY KEY,                -- e.g. approval.approve.destructive
    description   TEXT
);

CREATE TABLE role_permission (
    role_id       TEXT NOT NULL REFERENCES role(role_id),
    permission_id TEXT NOT NULL REFERENCES permission(permission_id),
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE user_role (
    binding_id  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     TEXT NOT NULL REFERENCES app_user(user_id),
    role_id     TEXT NOT NULL REFERENCES role(role_id),
    scope_type  TEXT NOT NULL,                     -- global | customer | site
    scope_id    TEXT,                              -- null for global
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_user_role_user ON user_role(user_id);

-- ─── Enrollment & secrets ─────────────────────────────────────────────────
CREATE TABLE enrollment_token (
    token_id    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash  TEXT NOT NULL,                     -- argon2id(token); cleared on use
    customer_id TEXT NOT NULL REFERENCES customer(customer_id),
    site_id     TEXT NOT NULL REFERENCES site(site_id),
    expires_at  TIMESTAMPTZ NOT NULL,
    used        BOOLEAN NOT NULL DEFAULT false,
    created_by  TEXT NOT NULL REFERENCES app_user(user_id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_enroll_open ON enrollment_token(used, expires_at);

CREATE TABLE secret_ref (
    ref_id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    logical_name TEXT NOT NULL,
    vault_path   TEXT NOT NULL,                    -- vault:...
    customer_id  TEXT REFERENCES customer(customer_id),
    site_id      TEXT REFERENCES site(site_id),
    scope        TEXT NOT NULL DEFAULT 'target'
);

-- ─── Jobs & approvals ─────────────────────────────────────────────────────
CREATE TABLE approval (
    approval_id        TEXT PRIMARY KEY,
    job_id             TEXT,                        -- set once job row exists
    classification     TEXT NOT NULL,
    requested_by       TEXT NOT NULL,               -- user_id or 'claude'
    reason             TEXT,
    required_approvers INT NOT NULL DEFAULT 1,
    dual_control       BOOLEAN NOT NULL DEFAULT false,
    state              TEXT NOT NULL DEFAULT 'pending', -- pending|approved|rejected|expired
    expires_at         TIMESTAMPTZ NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE job (
    job_id         TEXT PRIMARY KEY,                -- ULID
    correlation_id TEXT,
    customer_id    TEXT NOT NULL REFERENCES customer(customer_id),
    site_id        TEXT NOT NULL REFERENCES site(site_id),
    agent_id       TEXT REFERENCES agent(agent_id),
    infra_id       TEXT REFERENCES infrastructure(infra_id),
    tool           TEXT NOT NULL,
    command        TEXT,
    args           JSONB NOT NULL DEFAULT '{}',
    classification TEXT NOT NULL,
    requested_by   TEXT NOT NULL,
    reason         TEXT,
    approval_id    TEXT REFERENCES approval(approval_id),
    status         TEXT NOT NULL DEFAULT 'created',
    expires_at     TIMESTAMPTZ,
    started_at     TIMESTAMPTZ,
    ended_at       TIMESTAMPTZ,
    exit_code      INT,
    stdout_ref     TEXT,                            -- object-store pointer
    stderr_ref     TEXT,
    metrics        JSONB NOT NULL DEFAULT '{}',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_job_cust_status ON job(customer_id, status, created_at);
CREATE INDEX idx_job_agent ON job(agent_id);
CREATE INDEX idx_job_corr ON job(correlation_id);

ALTER TABLE approval
    ADD CONSTRAINT approval_job_fk FOREIGN KEY (job_id) REFERENCES job(job_id);

CREATE TABLE approval_decision (
    decision_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    approval_id TEXT NOT NULL REFERENCES approval(approval_id),
    approver    TEXT NOT NULL REFERENCES app_user(user_id),
    decision    TEXT NOT NULL,                      -- approve | reject
    comment     TEXT,
    decided_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (approval_id, approver)                  -- one decision per approver
);

-- ─── Audit (append-only, hash-chained) ────────────────────────────────────
CREATE TABLE audit_event (
    event_id       TEXT PRIMARY KEY,                -- ULID
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor          JSONB NOT NULL,                  -- {type,id,on_behalf_of,ip,session_id}
    action         TEXT NOT NULL,                   -- verb.object
    object_type    TEXT NOT NULL,
    object_id      TEXT,
    customer_id    TEXT,
    reason         TEXT,
    classification TEXT,
    approval       JSONB,
    result         JSONB,
    prev_hash      TEXT,
    hash           TEXT NOT NULL
);
CREATE INDEX idx_audit_cust_ts ON audit_event(customer_id, ts);
CREATE INDEX idx_audit_object ON audit_event(object_type, object_id);
-- NOTE: grant only INSERT/SELECT on audit_event to the app role (no UPDATE/DELETE).

-- ─── Workflow engine ──────────────────────────────────────────────────────
CREATE TABLE workflow (
    workflow_id TEXT PRIMARY KEY,                   -- fortisoar.health_check
    name        TEXT NOT NULL,
    version     TEXT NOT NULL,
    applies_to  JSONB NOT NULL DEFAULT '[]',
    spec        JSONB NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE workflow_run (
    run_id      TEXT PRIMARY KEY,
    workflow_id TEXT NOT NULL REFERENCES workflow(workflow_id),
    customer_id TEXT NOT NULL REFERENCES customer(customer_id),
    site_id     TEXT REFERENCES site(site_id),
    infra_id    TEXT REFERENCES infrastructure(infra_id),
    status      TEXT NOT NULL DEFAULT 'running',
    findings    JSONB NOT NULL DEFAULT '{}',
    started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at    TIMESTAMPTZ
);

CREATE TABLE workflow_step_run (
    step_run_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id      TEXT NOT NULL REFERENCES workflow_run(run_id),
    step_id     TEXT NOT NULL,
    job_id      TEXT REFERENCES job(job_id),
    status      TEXT NOT NULL DEFAULT 'pending',
    severity    TEXT,
    result      JSONB NOT NULL DEFAULT '{}'
);

COMMIT;
