-- 0007: Complete verified email authentication and opaque session lifecycle.
-- All privileged identity/workspace/session writes are performed by narrowly
-- scoped SECURITY DEFINER functions. The API runtime never receives table-owner
-- credentials or direct access to authentication challenge records.

BEGIN;

-- Authentication functions execute under a dedicated, non-login database
-- principal. BYPASSRLS is necessary only for these tightly scoped functions
-- to look up an identity before its ID is known and atomically provision it.
-- The API runtime cannot SET ROLE to this principal.
DO $role$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vorqara_auth_executor') THEN
        CREATE ROLE vorqara_auth_executor NOLOGIN BYPASSRLS;
    ELSE
        ALTER ROLE vorqara_auth_executor NOLOGIN BYPASSRLS;
    END IF;
END
$role$;

-- CREATE is temporarily required to transfer SECURITY DEFINER function ownership.
GRANT USAGE, CREATE ON SCHEMA app TO vorqara_auth_executor;
GRANT SELECT, INSERT, UPDATE ON app.auth_challenges TO vorqara_auth_executor;
GRANT SELECT, INSERT, UPDATE ON app.identities, app.tenants,
    app.tenant_memberships, app.auth_sessions TO vorqara_auth_executor;
GRANT EXECUTE ON FUNCTION app.consume_auth_challenge(UUID, TEXT, TEXT, BYTEA)
    TO vorqara_auth_executor;

CREATE OR REPLACE FUNCTION app.complete_email_auth(
    p_challenge_id UUID,
    p_email TEXT,
    p_code_hash BYTEA,
    p_refresh_token_hash BYTEA,
    p_session_expires_at TIMESTAMPTZ
) RETURNS TABLE (
    identity_id UUID,
    session_id UUID,
    created_identity BOOLEAN
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = app, pg_temp
AS $$
DECLARE
    normalized_email TEXT := lower(btrim(p_email));
    resolved_identity UUID;
    resolved_session UUID;
    was_created BOOLEAN := false;
    personal_workspace UUID;
    identity_status TEXT;
    v_now TIMESTAMPTZ := clock_timestamp();
BEGIN
    IF normalized_email IS NULL OR normalized_email = '' OR length(normalized_email) > 320
       OR position('@' IN normalized_email) < 2
       OR p_refresh_token_hash IS NULL
       OR octet_length(p_refresh_token_hash) <> 32
       OR p_session_expires_at <= v_now
       OR p_session_expires_at > v_now + interval '30 days' THEN
        RAISE EXCEPTION 'Invalid email authentication completion request'
            USING ERRCODE = '22023';
    END IF;

    IF NOT app.consume_auth_challenge(
        p_challenge_id, normalized_email, 'login', p_code_hash
    ) THEN
        RAISE EXCEPTION 'Invalid or expired authentication challenge'
            USING ERRCODE = '28000';
    END IF;

    -- Serialize account creation for the same normalized email address.
    PERFORM pg_advisory_xact_lock(hashtextextended(normalized_email, 0));

    SELECT i.id, i.status
      INTO resolved_identity, identity_status
      FROM app.identities AS i
     WHERE lower(i.email) = normalized_email
     FOR UPDATE;

    IF resolved_identity IS NULL THEN
        resolved_identity := gen_random_uuid();
        INSERT INTO app.identities
            (id, email, status, email_verified_at, created_at, updated_at)
        VALUES
            (resolved_identity, normalized_email, 'active', v_now, v_now, v_now);
        was_created := true;
    ELSE
        IF identity_status = 'disabled' THEN
            RAISE EXCEPTION 'This account is unavailable'
                USING ERRCODE = '28000';
        END IF;

        UPDATE app.identities
           SET status = 'active',
               email_verified_at = COALESCE(email_verified_at, v_now),
               updated_at = v_now
         WHERE id = resolved_identity;
    END IF;

    -- Every identity receives a personal workspace, even if it later joins
    -- one or more team/client workspaces. Workspace boundaries stay separate.
    SELECT t.id INTO personal_workspace
      FROM app.tenant_memberships AS m
      JOIN app.tenants AS t ON t.id = m.tenant_id
     WHERE m.identity_id = resolved_identity
       AND m.status = 'active'
       AND m.role = 'owner'
       AND t.account_type = 'personal'
       AND t.deleted_at IS NULL
     ORDER BY t.created_at
     LIMIT 1;

    IF personal_workspace IS NULL THEN
        personal_workspace := gen_random_uuid();
        INSERT INTO app.tenants (id, name, account_type, billing_email)
        VALUES (personal_workspace, 'Personal workspace', 'personal', normalized_email);

        INSERT INTO app.tenant_memberships
            (tenant_id, identity_id, role, status)
        VALUES
            (personal_workspace, resolved_identity, 'owner', 'active');
    END IF;

    INSERT INTO app.auth_sessions
        (identity_id, refresh_token_hash, expires_at)
    VALUES
        (resolved_identity, p_refresh_token_hash, p_session_expires_at)
    RETURNING id INTO resolved_session;

    RETURN QUERY SELECT resolved_identity, resolved_session, was_created;
END;
$$;

CREATE OR REPLACE FUNCTION app.resolve_auth_session(
    p_refresh_token_hash BYTEA
) RETURNS TABLE (
    identity_id UUID,
    session_id UUID,
    expires_at TIMESTAMPTZ
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = app, pg_temp
AS $$
    SELECT s.identity_id, s.id, s.expires_at
      FROM app.auth_sessions AS s
      JOIN app.identities AS i ON i.id = s.identity_id
     WHERE s.refresh_token_hash = p_refresh_token_hash
       AND octet_length(p_refresh_token_hash) = 32
       AND s.revoked_at IS NULL
       AND s.expires_at > clock_timestamp()
       AND i.status = 'active'
       AND i.email_verified_at IS NOT NULL;
$$;

CREATE OR REPLACE FUNCTION app.list_identity_workspaces(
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
      JOIN app.tenant_memberships AS m ON m.identity_id = i.id
      JOIN app.tenants AS t ON t.id = m.tenant_id
     WHERE s.refresh_token_hash = p_refresh_token_hash
       AND octet_length(p_refresh_token_hash) = 32
       AND s.revoked_at IS NULL
       AND s.expires_at > clock_timestamp()
       AND i.status = 'active'
       AND i.email_verified_at IS NOT NULL
       AND m.status = 'active'
       AND t.deleted_at IS NULL
     ORDER BY CASE WHEN t.account_type = 'personal' THEN 0 ELSE 1 END, t.name;
$$;

CREATE OR REPLACE FUNCTION app.rotate_auth_session(
    p_old_refresh_token_hash BYTEA,
    p_new_refresh_token_hash BYTEA,
    p_new_expires_at TIMESTAMPTZ
) RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = app, pg_temp
AS $$
DECLARE
    old_session app.auth_sessions%ROWTYPE;
    new_session UUID;
    v_now TIMESTAMPTZ := clock_timestamp();
BEGIN
    IF p_old_refresh_token_hash IS NULL
       OR octet_length(p_old_refresh_token_hash) <> 32
       OR p_new_refresh_token_hash IS NULL
       OR octet_length(p_new_refresh_token_hash) <> 32
       OR p_new_expires_at <= v_now
       OR p_new_expires_at > v_now + interval '30 days' THEN
        RAISE EXCEPTION 'Invalid session rotation request'
            USING ERRCODE = '22023';
    END IF;

    SELECT * INTO old_session
      FROM app.auth_sessions
     WHERE refresh_token_hash = p_old_refresh_token_hash
     FOR UPDATE;

    IF NOT FOUND THEN
        RETURN NULL;
    END IF;

    IF old_session.revoked_at IS NOT NULL THEN
        -- Reuse of a rotated token is treated as possible theft. Revoke every
        -- session for the identity, forcing a fresh email verification.
        UPDATE app.auth_sessions
           SET revoked_at = COALESCE(revoked_at, v_now)
         WHERE identity_id = old_session.identity_id;
        RETURN NULL;
    END IF;

    IF old_session.expires_at <= v_now THEN
        UPDATE app.auth_sessions SET revoked_at = v_now WHERE id = old_session.id;
        RETURN NULL;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM app.identities
        WHERE id = old_session.identity_id
          AND status = 'active'
          AND email_verified_at IS NOT NULL
    ) THEN
        UPDATE app.auth_sessions SET revoked_at = v_now WHERE id = old_session.id;
        RETURN NULL;
    END IF;

    UPDATE app.auth_sessions
       SET revoked_at = v_now, last_used_at = v_now
     WHERE id = old_session.id;

    INSERT INTO app.auth_sessions
        (identity_id, refresh_token_hash, expires_at, user_agent, ip_address)
    VALUES
        (old_session.identity_id, p_new_refresh_token_hash, p_new_expires_at,
         old_session.user_agent, old_session.ip_address)
    RETURNING id INTO new_session;

    RETURN new_session;
END;
$$;

CREATE OR REPLACE FUNCTION app.revoke_auth_session(
    p_refresh_token_hash BYTEA
) RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = app, pg_temp
AS $$
DECLARE
    affected INTEGER;
BEGIN
    UPDATE app.auth_sessions
       SET revoked_at = COALESCE(revoked_at, clock_timestamp())
     WHERE refresh_token_hash = p_refresh_token_hash
       AND revoked_at IS NULL;
    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected = 1;
END;
$$;

REVOKE ALL ON FUNCTION app.complete_email_auth(UUID, TEXT, BYTEA, BYTEA, TIMESTAMPTZ) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.resolve_auth_session(BYTEA) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.list_identity_workspaces(BYTEA) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.rotate_auth_session(BYTEA, BYTEA, TIMESTAMPTZ) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.revoke_auth_session(BYTEA) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION app.complete_email_auth(UUID, TEXT, BYTEA, BYTEA, TIMESTAMPTZ) TO vorqara_app;
GRANT EXECUTE ON FUNCTION app.resolve_auth_session(BYTEA) TO vorqara_app;
GRANT EXECUTE ON FUNCTION app.list_identity_workspaces(BYTEA) TO vorqara_app;
GRANT EXECUTE ON FUNCTION app.rotate_auth_session(BYTEA, BYTEA, TIMESTAMPTZ) TO vorqara_app;
GRANT EXECUTE ON FUNCTION app.revoke_auth_session(BYTEA) TO vorqara_app;

-- Transfer SECURITY DEFINER ownership away from the migration superuser.
-- The dedicated NOLOGIN executor has only the table privileges required by
-- these routines; no application connection may authenticate as this role.
ALTER FUNCTION app.issue_auth_challenge(TEXT, TEXT, BYTEA, BYTEA, TIMESTAMPTZ)
    OWNER TO vorqara_auth_executor;
ALTER FUNCTION app.consume_auth_challenge(UUID, TEXT, TEXT, BYTEA)
    OWNER TO vorqara_auth_executor;
ALTER FUNCTION app.invalidate_auth_challenge(UUID, TEXT)
    OWNER TO vorqara_auth_executor;
ALTER FUNCTION app.complete_email_auth(UUID, TEXT, BYTEA, BYTEA, TIMESTAMPTZ)
    OWNER TO vorqara_auth_executor;
ALTER FUNCTION app.resolve_auth_session(BYTEA)
    OWNER TO vorqara_auth_executor;
ALTER FUNCTION app.list_identity_workspaces(BYTEA)
    OWNER TO vorqara_auth_executor;
ALTER FUNCTION app.rotate_auth_session(BYTEA, BYTEA, TIMESTAMPTZ)
    OWNER TO vorqara_auth_executor;
ALTER FUNCTION app.revoke_auth_session(BYTEA)
    OWNER TO vorqara_auth_executor;

-- The function owner needs only schema USAGE at runtime.
REVOKE CREATE ON SCHEMA app FROM vorqara_auth_executor;

COMMIT;
