-- 0001: Core schema for Vorqara Code foundation.
-- Portable PostgreSQL. Tenant isolation is enforced with Row Level Security.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS app;

-- Tenants
CREATE TABLE app.tenants (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Platform users (authentication is handled by the API, not by a proprietary runtime)
CREATE TABLE app.users (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES app.tenants(id) ON DELETE CASCADE,
    email       TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role        TEXT NOT NULL DEFAULT 'member'
                CHECK (role IN ('owner', 'admin', 'member', 'viewer')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_users_tenant ON app.users (tenant_id);

-- Repositories connected for scanning
CREATE TABLE app.repositories (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES app.tenants(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    remote_url  TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, remote_url)
);

-- Scan runs
CREATE TABLE app.scans (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES app.tenants(id) ON DELETE CASCADE,
    repository_id   UUID NOT NULL REFERENCES app.repositories(id) ON DELETE CASCADE,
    tool            TEXT NOT NULL
                    CHECK (tool IN ('semgrep', 'osv-scanner', 'gitleaks')),
    status          TEXT NOT NULL DEFAULT 'queued'
                    CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    started_at      TIMESTAMPTZ,
    finished_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_scans_tenant ON app.scans (tenant_id);
CREATE INDEX idx_scans_repo ON app.scans (repository_id);

-- Vulnerability findings (populated only by real scan results)
CREATE TABLE app.findings (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES app.tenants(id) ON DELETE CASCADE,
    scan_id         UUID NOT NULL REFERENCES app.scans(id) ON DELETE CASCADE,
    tool            TEXT NOT NULL,
    external_id     TEXT NOT NULL,
    title           TEXT NOT NULL,
    description     TEXT,
    severity        TEXT NOT NULL
                    CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    state           TEXT NOT NULL DEFAULT 'open'
                    CHECK (state IN ('open', 'triaged', 'in_progress', 'resolved', 'false_positive')),
    file_path       TEXT,
    detected_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at     TIMESTAMPTZ,
    UNIQUE (scan_id, external_id)
);

CREATE INDEX idx_findings_tenant ON app.findings (tenant_id);
CREATE INDEX idx_findings_scan ON app.findings (scan_id);

-- Audit log (append-only)
CREATE TABLE app.audit_log (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES app.tenants(id) ON DELETE CASCADE,
    actor_id    UUID REFERENCES app.users(id) ON DELETE SET NULL,
    action      TEXT NOT NULL,
    detail      JSONB NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_tenant ON app.audit_log (tenant_id);

-- Helper: tenant id for RLS, set per transaction by the API
-- (set_config('app.current_tenant_id', ...)).
CREATE OR REPLACE FUNCTION app.current_tenant_id() RETURNS UUID
LANGUAGE sql STABLE AS $$
    SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::UUID;
$$;

-- -------------------------------------------------------------------------
-- Row Level Security: tenant isolation enforced at the database layer.
-- -------------------------------------------------------------------------

ALTER TABLE app.tenants      ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.users        ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.repositories ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.scans        ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.findings     ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.audit_log    ENABLE ROW LEVEL SECURITY;

-- No default policies are created: until the API sets app.current_tenant_id
-- per transaction, every tenant-scoped table returns zero rows (deny by default).

CREATE POLICY tenants_isolation ON app.tenants
    USING (id = app.current_tenant_id());

CREATE POLICY users_tenant_isolation ON app.users
    USING (tenant_id = app.current_tenant_id());

CREATE POLICY repositories_tenant_isolation ON app.repositories
    USING (tenant_id = app.current_tenant_id())
    WITH CHECK (tenant_id = app.current_tenant_id());

CREATE POLICY scans_tenant_isolation ON app.scans
    USING (tenant_id = app.current_tenant_id())
    WITH CHECK (tenant_id = app.current_tenant_id());

CREATE POLICY findings_tenant_isolation ON app.findings
    USING (tenant_id = app.current_tenant_id())
    WITH CHECK (tenant_id = app.current_tenant_id());

CREATE POLICY audit_tenant_isolation ON app.audit_log
    USING (tenant_id = app.current_tenant_id())
    WITH CHECK (tenant_id = app.current_tenant_id());

-- Least privilege: the application role can only touch what it needs.
-- The role is created if absent so the migration is portable across environments.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'vorqara_app') THEN
        CREATE ROLE vorqara_app NOLOGIN;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA app TO vorqara_app;
GRANT SELECT, INSERT, UPDATE ON app.tenants, app.users, app.repositories,
    app.scans, app.findings TO vorqara_app;
-- audit_log is append-only for the application role
GRANT SELECT, INSERT ON app.audit_log TO vorqara_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA app TO vorqara_app;
