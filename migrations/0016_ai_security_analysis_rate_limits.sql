-- 0016: Per-identity, per-workspace AI analysis rate limits.
BEGIN;

CREATE TABLE app.ai_security_analysis_rate_limits (
    tenant_id UUID NOT NULL,
    identity_id UUID NOT NULL,
    window_start TIMESTAMPTZ NOT NULL,
    request_count INTEGER NOT NULL DEFAULT 0 CHECK (request_count BETWEEN 0 AND 5),
    PRIMARY KEY (tenant_id, identity_id, window_start),
    FOREIGN KEY (tenant_id, identity_id)
      REFERENCES app.tenant_memberships (tenant_id, identity_id) ON DELETE CASCADE
);

ALTER TABLE app.ai_security_analysis_rate_limits ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.ai_security_analysis_rate_limits FORCE ROW LEVEL SECURITY;

CREATE POLICY ai_security_analysis_rate_limits_tenant_access
    ON app.ai_security_analysis_rate_limits
    USING (tenant_id = app.current_tenant_id())
    WITH CHECK (tenant_id = app.current_tenant_id());

GRANT SELECT, INSERT, UPDATE ON app.ai_security_analysis_rate_limits TO vorqara_app;

COMMIT;
