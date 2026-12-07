-- Membership checks for active workspace selection and session rotation.
BEGIN;
INSERT INTO app.identities (id, email, status, email_verified_at)
VALUES ('31000000-0000-4000-8000-000000000001', 'workspace-test@example.invalid', 'active', now());
INSERT INTO app.tenants (id, name, account_type)
VALUES ('32000000-0000-4000-8000-000000000001', 'Workspace selection test', 'team');
INSERT INTO app.tenant_memberships (tenant_id, identity_id, role, status)
VALUES ('32000000-0000-4000-8000-000000000001', '31000000-0000-4000-8000-000000000001', 'owner', 'active');
INSERT INTO app.auth_sessions (id, identity_id, refresh_token_hash, expires_at)
VALUES ('33000000-0000-4000-8000-000000000001', '31000000-0000-4000-8000-000000000001',
        digest('workspace-selection-session-token', 'sha256'), now() + interval '1 day');

DO $$
DECLARE selected BOOLEAN;
DECLARE actual_workspace UUID;
DECLARE rotated_session UUID;
BEGIN
    selected := app.set_auth_session_workspace(
        digest('workspace-selection-session-token', 'sha256'),
        '32000000-0000-4000-8000-000000000001'
    );
    IF NOT selected THEN RAISE EXCEPTION 'Valid active membership was not selected'; END IF;

    selected := app.set_auth_session_workspace(
        digest('workspace-selection-session-token', 'sha256'),
        '32000000-0000-4000-8000-000000000099'
    );
    IF selected THEN RAISE EXCEPTION 'Non-member workspace selection was accepted'; END IF;

    SELECT workspace_id INTO actual_workspace
      FROM app.get_auth_session_workspace(digest('workspace-selection-session-token', 'sha256'));
    IF actual_workspace IS DISTINCT FROM '32000000-0000-4000-8000-000000000001'::uuid THEN
        RAISE EXCEPTION 'Active workspace context was not returned';
    END IF;

    rotated_session := app.rotate_auth_session(
        digest('workspace-selection-session-token', 'sha256'),
        digest('workspace-selection-rotated-token', 'sha256'),
        now() + interval '1 day'
    );
    IF rotated_session IS NULL THEN RAISE EXCEPTION 'Session rotation failed'; END IF;
    SELECT active_tenant_id INTO actual_workspace FROM app.auth_sessions WHERE id = rotated_session;
    IF actual_workspace IS DISTINCT FROM '32000000-0000-4000-8000-000000000001'::uuid THEN
        RAISE EXCEPTION 'Session rotation did not preserve active workspace';
    END IF;
END;
$$;
ROLLBACK;
