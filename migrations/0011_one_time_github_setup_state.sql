-- 0011: one-time, tenant-bound GitHub installation callback state.
BEGIN;

CREATE TABLE app.github_setup_states (
    tenant_id UUID NOT NULL,
    identity_id UUID NOT NULL,
    nonce_hash BYTEA NOT NULL CHECK (octet_length(nonce_hash) = 32),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, nonce_hash),
    FOREIGN KEY (tenant_id, identity_id)
      REFERENCES app.tenant_memberships (tenant_id, identity_id)
      ON DELETE CASCADE,
    CHECK (expires_at > created_at)
);

CREATE INDEX github_setup_states_expiry_idx
    ON app.github_setup_states (expires_at)
    WHERE consumed_at IS NULL;

ALTER TABLE app.github_setup_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.github_setup_states FORCE ROW LEVEL SECURITY;

CREATE POLICY github_setup_states_tenant_access ON app.github_setup_states
    USING (tenant_id = app.current_tenant_id())
    WITH CHECK (tenant_id = app.current_tenant_id());

GRANT SELECT, INSERT, UPDATE, DELETE ON app.github_setup_states TO vorqara_app;

COMMIT;
