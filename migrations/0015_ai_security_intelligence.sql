-- 0015: Tenant-scoped, auditable AI Security Intelligence analyses.
BEGIN;

ALTER TABLE app.findings
    ADD CONSTRAINT findings_tenant_id_id_uq UNIQUE (tenant_id, id);

CREATE TABLE app.ai_security_analyses (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    finding_id UUID NOT NULL,
    scan_id UUID NOT NULL,
    actor_identity_id UUID NOT NULL,
    provider TEXT NOT NULL CHECK (length(provider) BETWEEN 1 AND 255),
    model TEXT NOT NULL CHECK (length(model) BETWEEN 1 AND 255),
    context_sha256 CHAR(64) NOT NULL CHECK (context_sha256 ~ '^[0-9a-f]{64}$'),
    result JSONB NOT NULL CHECK (jsonb_typeof(result) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, finding_id)
      REFERENCES app.findings (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, scan_id)
      REFERENCES app.scans (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, actor_identity_id)
      REFERENCES app.tenant_memberships (tenant_id, identity_id) ON DELETE RESTRICT,
    UNIQUE (tenant_id, id)
);

CREATE INDEX ai_security_analyses_finding_idx
    ON app.ai_security_analyses (tenant_id, finding_id, created_at DESC);

ALTER TABLE app.ai_security_analyses ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.ai_security_analyses FORCE ROW LEVEL SECURITY;

CREATE POLICY ai_security_analyses_tenant_access
    ON app.ai_security_analyses
    USING (tenant_id = app.current_tenant_id())
    WITH CHECK (tenant_id = app.current_tenant_id());

GRANT SELECT, INSERT ON app.ai_security_analyses TO vorqara_app;

COMMIT;
