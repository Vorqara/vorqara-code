-- 0008: Persist a membership-validated active workspace per authenticated session.
-- A workspace ID is only a selector: this SECURITY DEFINER function verifies
-- the live session, identity and active membership before changing context.

BEGIN;

ALTER TABLE app.auth_sessions
    ADD COLUMN active_tenant_id UUID,
    ADD CONSTRAINT auth_sessions_active_tenant_fk
        FOREIGN KEY (active_tenant_id) REFERENCES app.tenants(id) ON DELETE SET NULL;

CREATE INDEX auth_sessions_active_tenant_idx
    ON app.auth_sessions (identity_id, active_tenant_id)
    WHERE revoked_at IS NULL;

CREATE OR REPLACE FUNCTION app.set_auth_session_workspace(
    p_refresh_token_hash BYTEA,
    p_tenant_id UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = app, pg_temp
AS $$
DECLARE
    affected INTEGER;
BEGIN
    IF p_refresh_token_hash IS NULL OR octet_length(p_refresh_token_hash) <> 32
       OR p_tenant_id IS NULL THEN
        RETURN false;
    END IF;

    UPDATE app.auth_sessions AS s
       SET active_tenant_id = p_tenant_id,
           last_used_at = clock_timestamp()
      FROM app.identities AS i
     WHERE s.identity_id = i.id
       AND s.refresh_token_hash = p_refresh_token_hash
       AND s.revoked_at IS NULL
       AND s.expires_at > clock_timestamp()
       AND i.status = 'active'
       AND i.email_verified_at IS NOT NULL
       AND EXISTS (
           SELECT 1
             FROM app.tenant_memberships AS m
             JOIN app.tenants AS t ON t.id = m.tenant_id
            WHERE m.identity_id = i.id
              AND m.tenant_id = p_tenant_id
              AND m.status = 'active'
              AND t.deleted_at IS NULL
       );

    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected = 1;
END;
$$;

CREATE OR REPLACE FUNCTION app.get_auth_session_workspace(
    p_refresh_token_hash BYTEA
) RETURNS TABLE (
    workspace_id UUID,
    workspace_name TEXT,
    account_type TEXT,
    role TEXT
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = app, pg_temp
AS $$
    SELECT t.id, t.name, t.account_type, m.role
      FROM app.auth_sessions AS s
      JOIN app.identities AS i ON i.id = s.identity_id
      JOIN app.tenant_memberships AS m
        ON m.identity_id = i.id AND m.tenant_id = s.active_tenant_id
      JOIN app.tenants AS t ON t.id = m.tenant_id
     WHERE s.refresh_token_hash = p_refresh_token_hash
       AND octet_length(p_refresh_token_hash) = 32
       AND s.revoked_at IS NULL
       AND s.expires_at > clock_timestamp()
       AND i.status = 'active'
       AND i.email_verified_at IS NOT NULL
       AND m.status = 'active'
       AND t.deleted_at IS NULL;
$$;

REVOKE ALL ON FUNCTION app.set_auth_session_workspace(BYTEA, UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.get_auth_session_workspace(BYTEA) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.set_auth_session_workspace(BYTEA, UUID) TO vorqara_app;
GRANT EXECUTE ON FUNCTION app.get_auth_session_workspace(BYTEA) TO vorqara_app;

ALTER FUNCTION app.set_auth_session_workspace(BYTEA, UUID) OWNER TO vorqara_auth_executor;
ALTER FUNCTION app.get_auth_session_workspace(BYTEA) OWNER TO vorqara_auth_executor;

COMMIT;
