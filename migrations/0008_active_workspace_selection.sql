-- 0008: Persist a membership-validated active workspace per authenticated session.
-- A workspace ID is only a selector: these SECURITY DEFINER routines verify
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
    p_refresh_token_hash BYTEA, p_tenant_id UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = app, pg_temp
AS $$
DECLARE affected INTEGER;
BEGIN
    IF p_refresh_token_hash IS NULL OR octet_length(p_refresh_token_hash) <> 32 OR p_tenant_id IS NULL THEN
        RETURN false;
    END IF;
    UPDATE app.auth_sessions AS s
       SET active_tenant_id = p_tenant_id, last_used_at = clock_timestamp()
      FROM app.identities AS i
     WHERE s.identity_id = i.id
       AND s.refresh_token_hash = p_refresh_token_hash
       AND s.revoked_at IS NULL AND s.expires_at > clock_timestamp()
       AND i.status = 'active' AND i.email_verified_at IS NOT NULL
       AND EXISTS (
           SELECT 1 FROM app.tenant_memberships AS m
           JOIN app.tenants AS t ON t.id = m.tenant_id
           WHERE m.identity_id = i.id AND m.tenant_id = p_tenant_id
             AND m.status = 'active' AND t.deleted_at IS NULL
       );
    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected = 1;
END;
$$;

CREATE OR REPLACE FUNCTION app.get_auth_session_workspace(
    p_refresh_token_hash BYTEA
) RETURNS TABLE (workspace_id UUID, workspace_name TEXT, account_type TEXT, role TEXT)
LANGUAGE sql SECURITY DEFINER
SET search_path = app, pg_temp
AS $$
    SELECT t.id, t.name, t.account_type, m.role
      FROM app.auth_sessions AS s
      JOIN app.identities AS i ON i.id = s.identity_id
      JOIN app.tenant_memberships AS m ON m.identity_id = i.id AND m.tenant_id = s.active_tenant_id
      JOIN app.tenants AS t ON t.id = m.tenant_id
     WHERE s.refresh_token_hash = p_refresh_token_hash
       AND octet_length(p_refresh_token_hash) = 32
       AND s.revoked_at IS NULL AND s.expires_at > clock_timestamp()
       AND i.status = 'active' AND i.email_verified_at IS NOT NULL
       AND m.status = 'active' AND t.deleted_at IS NULL;
$$;

-- Session rotation must preserve the selected workspace. Reusing the previous
-- token still revokes all sessions for the identity, as established in 0007.
CREATE OR REPLACE FUNCTION app.rotate_auth_session(
    p_old_refresh_token_hash BYTEA,
    p_new_refresh_token_hash BYTEA,
    p_new_expires_at TIMESTAMPTZ
) RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = app, pg_temp
AS $$
DECLARE
    old_session app.auth_sessions%ROWTYPE;
    new_session UUID;
    v_now TIMESTAMPTZ := clock_timestamp();
BEGIN
    IF p_old_refresh_token_hash IS NULL OR octet_length(p_old_refresh_token_hash) <> 32
       OR p_new_refresh_token_hash IS NULL OR octet_length(p_new_refresh_token_hash) <> 32
       OR p_new_expires_at <= v_now OR p_new_expires_at > v_now + interval '30 days' THEN
        RAISE EXCEPTION 'Invalid session rotation request' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO old_session FROM app.auth_sessions
     WHERE refresh_token_hash = p_old_refresh_token_hash FOR UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF old_session.revoked_at IS NOT NULL THEN
        UPDATE app.auth_sessions SET revoked_at = COALESCE(revoked_at, v_now)
         WHERE identity_id = old_session.identity_id;
        RETURN NULL;
    END IF;
    IF old_session.expires_at <= v_now OR NOT EXISTS (
        SELECT 1 FROM app.identities
         WHERE id = old_session.identity_id AND status = 'active' AND email_verified_at IS NOT NULL
    ) THEN
        UPDATE app.auth_sessions SET revoked_at = v_now WHERE id = old_session.id;
        RETURN NULL;
    END IF;
    UPDATE app.auth_sessions SET revoked_at = v_now, last_used_at = v_now WHERE id = old_session.id;
    INSERT INTO app.auth_sessions
        (identity_id, refresh_token_hash, expires_at, user_agent, ip_address, active_tenant_id)
    VALUES
        (old_session.identity_id, p_new_refresh_token_hash, p_new_expires_at,
         old_session.user_agent, old_session.ip_address, old_session.active_tenant_id)
    RETURNING id INTO new_session;
    RETURN new_session;
END;
$$;

REVOKE ALL ON FUNCTION app.set_auth_session_workspace(BYTEA, UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.get_auth_session_workspace(BYTEA) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.set_auth_session_workspace(BYTEA, UUID) TO vorqara_app;
GRANT EXECUTE ON FUNCTION app.get_auth_session_workspace(BYTEA) TO vorqara_app;
ALTER FUNCTION app.set_auth_session_workspace(BYTEA, UUID) OWNER TO vorqara_auth_executor;
ALTER FUNCTION app.get_auth_session_workspace(BYTEA) OWNER TO vorqara_auth_executor;
ALTER FUNCTION app.rotate_auth_session(BYTEA, BYTEA, TIMESTAMPTZ) OWNER TO vorqara_auth_executor;

COMMIT;
