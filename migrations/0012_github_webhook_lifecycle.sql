-- 0012: signed GitHub App lifecycle webhook delivery ledger.
BEGIN;

CREATE TABLE app.github_webhook_deliveries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES app.tenants(id) ON DELETE RESTRICT,
    delivery_id TEXT NOT NULL CHECK (length(delivery_id) BETWEEN 1 AND 200),
    event_name TEXT NOT NULL CHECK (length(event_name) BETWEEN 1 AND 100),
    action TEXT NOT NULL CHECK (length(action) BETWEEN 1 AND 100),
    installation_id BIGINT NOT NULL CHECK (installation_id > 0),
    sender_login TEXT,
    payload_sha256 BYTEA NOT NULL CHECK (octet_length(payload_sha256) = 32),
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, delivery_id)
);

CREATE INDEX github_webhook_deliveries_received_idx
    ON app.github_webhook_deliveries (tenant_id, received_at DESC);

ALTER TABLE app.github_webhook_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.github_webhook_deliveries FORCE ROW LEVEL SECURITY;

CREATE POLICY github_webhook_deliveries_tenant_access
    ON app.github_webhook_deliveries
    USING (tenant_id = app.current_tenant_id())
    WITH CHECK (tenant_id = app.current_tenant_id());

GRANT SELECT, INSERT ON app.github_webhook_deliveries TO vorqara_app;

CREATE OR REPLACE FUNCTION app.resolve_github_installation_tenant(p_installation_id BIGINT)
RETURNS UUID
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, app
AS $$
    SELECT tenant_id
    FROM app.github_installations
    WHERE installation_id = p_installation_id
    LIMIT 1
$$;

REVOKE ALL ON FUNCTION app.resolve_github_installation_tenant(BIGINT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.resolve_github_installation_tenant(BIGINT) TO vorqara_app;

-- The API may update an installation, but cross-tenant lookup is available only through the narrow resolver.
REVOKE SELECT ON app.github_installations FROM vorqara_app;

COMMIT;
