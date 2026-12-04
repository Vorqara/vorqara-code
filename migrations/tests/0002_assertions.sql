-- Verify legacy identity migration preserves IDs and does not assert email verification.
DO $$
DECLARE
    identity_count INTEGER;
    membership_count INTEGER;
BEGIN
    SELECT count(*) INTO identity_count
    FROM app.identities
    WHERE id IN (
      '20000000-0000-4000-8000-000000000001',
      '20000000-0000-4000-8000-000000000002'
    );
    SELECT count(*) INTO membership_count
    FROM app.tenant_memberships
    WHERE identity_id IN (
      '20000000-0000-4000-8000-000000000001',
      '20000000-0000-4000-8000-000000000002'
    );
    IF identity_count <> 2 OR membership_count <> 2 THEN
      RAISE EXCEPTION 'Legacy users were not completely migrated';
    END IF;
    IF EXISTS (
      SELECT 1 FROM app.identities
      WHERE email_verified_at IS NOT NULL
        AND id IN (
          '20000000-0000-4000-8000-000000000001',
          '20000000-0000-4000-8000-000000000002'
        )
    ) THEN
      RAISE EXCEPTION 'Migration incorrectly marked legacy emails verified';
    END IF;
END
$$;

-- A repository from another tenant must not satisfy a scan's composite FK.
DO $$
BEGIN
    BEGIN
        INSERT INTO app.scans (tenant_id, repository_id, tool)
        VALUES (
          '10000000-0000-4000-8000-000000000001',
          '30000000-0000-4000-8000-000000000002',
          'semgrep'
        );
        RAISE EXCEPTION 'Cross-tenant scan/repository reference unexpectedly succeeded';
    EXCEPTION
        WHEN foreign_key_violation THEN NULL;
    END;
END
$$;

-- The restricted application role sees only its own identity and workspace.
SET ROLE vorqara_app;
SELECT set_config('app.current_identity_id',
  '20000000-0000-4000-8000-000000000001', false);
SELECT set_config('app.current_tenant_id',
  '10000000-0000-4000-8000-000000000001', false);

DO $$
DECLARE
    visible_identities INTEGER;
    visible_memberships INTEGER;
    visible_users INTEGER;
BEGIN
    SELECT count(*) INTO visible_identities FROM app.identities;
    SELECT count(*) INTO visible_memberships FROM app.tenant_memberships;
    SELECT count(*) INTO visible_users FROM app.users;
    IF visible_identities <> 1 THEN
      RAISE EXCEPTION 'Identity RLS exposed another identity: % rows', visible_identities;
    END IF;
    IF visible_memberships <> 1 THEN
      RAISE EXCEPTION 'Tenant RLS exposed another organisation membership: % rows', visible_memberships;
    END IF;
    IF visible_users <> 1 THEN
      RAISE EXCEPTION 'Legacy user RLS exposed another tenant: % rows', visible_users;
    END IF;
END
$$;

-- A standalone developer can provision a personal workspace and become its
-- owner in one transaction using only the restricted application role.
SELECT set_config('app.current_identity_id',
  '20000000-0000-4000-8000-000000000003', false);
SELECT set_config('app.current_tenant_id',
  '10000000-0000-4000-8000-000000000003', false);

BEGIN;
INSERT INTO app.identities (id, email, status, email_verified_at)
VALUES (
  '20000000-0000-4000-8000-000000000003',
  'solo-developer@example.test',
  'active',
  now()
);

INSERT INTO app.tenants (id, name, account_type, billing_email)
VALUES (
  '10000000-0000-4000-8000-000000000003',
  'Solo Developer Workspace',
  'personal',
  'solo-developer@example.test'
);

INSERT INTO app.tenant_memberships (tenant_id, identity_id, role, status)
VALUES (
  '10000000-0000-4000-8000-000000000003',
  '20000000-0000-4000-8000-000000000003',
  'owner',
  'active'
);
COMMIT;

RESET ROLE;

DO $$
DECLARE
    workspace_type TEXT;
    owner_count INTEGER;
BEGIN
    SELECT account_type INTO workspace_type
    FROM app.tenants
    WHERE id = '10000000-0000-4000-8000-000000000003';
    SELECT count(*) INTO owner_count
    FROM app.tenant_memberships
    WHERE tenant_id = '10000000-0000-4000-8000-000000000003'
      AND role = 'owner' AND status = 'active';
    IF workspace_type <> 'personal' OR owner_count <> 1 THEN
      RAISE EXCEPTION 'Personal workspace provisioning did not create exactly one active owner';
    END IF;

    BEGIN
      DELETE FROM app.tenant_memberships
      WHERE tenant_id = '10000000-0000-4000-8000-000000000003'
        AND identity_id = '20000000-0000-4000-8000-000000000003';
      SET CONSTRAINTS ALL IMMEDIATE;
      RAISE EXCEPTION 'Removing the final active workspace owner unexpectedly succeeded';
    EXCEPTION
      WHEN check_violation THEN NULL;
    END;
END
$$;

-- Restricted runtime role can issue and consume one-time challenges
-- only through guarded functions; direct table access is denied.
SET ROLE vorqara_app;
DO $$
DECLARE
    challenge_id UUID;
    valid_code BYTEA := digest('test-only-code', 'sha256');
    invalid_code BYTEA := digest('wrong-code', 'sha256');
BEGIN
    challenge_id := app.issue_auth_challenge(
      'solo-developer@example.test', 'signup', valid_code, NULL,
      now() + interval '5 minutes'
    );
    IF app.consume_auth_challenge(
      challenge_id, 'solo-developer@example.test', 'signup', invalid_code
    ) THEN
      RAISE EXCEPTION 'An incorrect authentication code was accepted';
    END IF;
    IF NOT app.consume_auth_challenge(
      challenge_id, 'solo-developer@example.test', 'signup', valid_code
    ) THEN
      RAISE EXCEPTION 'A valid authentication code was rejected';
    END IF;
    IF app.consume_auth_challenge(
      challenge_id, 'solo-developer@example.test', 'signup', valid_code
    ) THEN
      RAISE EXCEPTION 'A consumed authentication challenge was reused';
    END IF;
    BEGIN
      PERFORM 1 FROM app.auth_challenges;
      RAISE EXCEPTION 'Application role unexpectedly read auth challenge table';
    EXCEPTION
      WHEN insufficient_privilege THEN NULL;
    END;
END
$$;
RESET ROLE;

-- Verified email completion creates an identity and isolated personal
-- workspace, then issues and rotates opaque sessions. Reuse of an old
-- rotated refresh token revokes the identity's active sessions.
SET ROLE vorqara_app;
DO $$
DECLARE
    challenge_id UUID;
    result_record RECORD;
    first_hash BYTEA := digest('first-session-token-test', 'sha256');
    second_hash BYTEA := digest('second-session-token-test', 'sha256');
    resolved_identity UUID;
    rotated_session UUID;
BEGIN
    challenge_id := app.issue_auth_challenge(
      'new-user@example.test', 'login',
      digest('email-code-test', 'sha256'), NULL,
      now() + interval '5 minutes'
    );

    SELECT * INTO result_record
      FROM app.complete_email_auth(
        challenge_id,
        'new-user@example.test',
        digest('email-code-test', 'sha256'),
        first_hash,
        now() + interval '30 days'
      );

    IF result_record.identity_id IS NULL
       OR result_record.session_id IS NULL
       OR result_record.created_identity IS NOT TRUE THEN
      RAISE EXCEPTION 'Verified email signup did not create identity and session';
    END IF;

    PERFORM set_config('app.current_identity_id', result_record.identity_id::text, true);

    IF NOT EXISTS (
      SELECT 1 FROM app.identities
      WHERE id = result_record.identity_id
        AND email_verified_at IS NOT NULL
        AND status = 'active'
    ) THEN
      RAISE EXCEPTION 'Verified identity was not activated';
    END IF;

    IF NOT EXISTS (
      SELECT 1
      FROM app.tenant_memberships m
      JOIN app.tenants t ON t.id = m.tenant_id
      WHERE m.identity_id = result_record.identity_id
        AND m.role = 'owner'
        AND m.status = 'active'
        AND t.account_type = 'personal'
    ) THEN
      RAISE EXCEPTION 'Verified identity has no active personal workspace owner membership';
    END IF;

    SELECT s.identity_id INTO resolved_identity
      FROM app.resolve_auth_session(first_hash) s;
    IF resolved_identity IS DISTINCT FROM result_record.identity_id THEN
      RAISE EXCEPTION 'New session could not be resolved';
    END IF;

    rotated_session := app.rotate_auth_session(
      first_hash, second_hash, now() + interval '30 days'
    );
    IF rotated_session IS NULL THEN
      RAISE EXCEPTION 'Active session did not rotate';
    END IF;

    SELECT s.identity_id INTO resolved_identity
      FROM app.resolve_auth_session(second_hash) s;
    IF resolved_identity IS DISTINCT FROM result_record.identity_id THEN
      RAISE EXCEPTION 'Rotated session could not be resolved';
    END IF;

    -- Replaying the old refresh token is treated as theft and revokes all
    -- sessions for this identity.
    IF app.rotate_auth_session(
      first_hash, digest('third-session-token-test', 'sha256'),
      now() + interval '30 days'
    ) IS NOT NULL THEN
      RAISE EXCEPTION 'A reused refresh token was accepted';
    END IF;

    IF EXISTS (SELECT 1 FROM app.resolve_auth_session(second_hash)) THEN
      RAISE EXCEPTION 'Refresh-token reuse did not revoke the active session';
    END IF;
END
$$;
RESET ROLE;

-- The BYPASSRLS authentication executor is a non-login, narrowly
-- privileged function owner and is not assumable by the API runtime.
DO $auth$
DECLARE
    can_login BOOLEAN;
    bypass_rls BOOLEAN;
    function_owner TEXT;
BEGIN
    SELECT rolcanlogin, rolbypassrls INTO can_login, bypass_rls
      FROM pg_roles WHERE rolname = 'vorqara_auth_executor';
    IF can_login IS DISTINCT FROM false OR bypass_rls IS DISTINCT FROM true THEN
      RAISE EXCEPTION 'Authentication executor must be NOLOGIN and BYPASSRLS';
    END IF;

    IF pg_has_role('vorqara_app', 'vorqara_auth_executor', 'MEMBER') THEN
      RAISE EXCEPTION 'API runtime role must not be a member of authentication executor';
    END IF;

    IF has_table_privilege('vorqara_app', 'app.auth_challenges', 'SELECT') THEN
      RAISE EXCEPTION 'API runtime role must not directly read authentication challenges';
    END IF;

    IF NOT (
      SELECT relrowsecurity AND relforcerowsecurity
      FROM pg_class WHERE oid = 'app.auth_challenges'::regclass
    ) THEN
      RAISE EXCEPTION 'Authentication challenges must have forced row-level security';
    END IF;

    SELECT r.rolname INTO function_owner
      FROM pg_proc p
      JOIN pg_roles r ON r.oid = p.proowner
     WHERE p.oid = 'app.complete_email_auth(uuid,text,bytea,bytea,timestamptz)'::regprocedure;
    IF function_owner <> 'vorqara_auth_executor' THEN
      RAISE EXCEPTION 'Email authentication SECURITY DEFINER function has unexpected owner: %', function_owner;
    END IF;

    IF NOT has_function_privilege(
      'vorqara_app',
      'app.complete_email_auth(uuid,text,bytea,bytea,timestamptz)',
      'EXECUTE'
    ) THEN
      RAISE EXCEPTION 'API runtime role cannot execute email authentication completion';
    END IF;
END
$auth$;

DO $plan$
DECLARE
    plan_count INTEGER;
    subscription_count INTEGER;
BEGIN
    SELECT count(*) INTO plan_count FROM app.subscription_plans;
    SELECT count(*) INTO subscription_count FROM app.subscriptions;
    IF plan_count <> 0 THEN
      RAISE EXCEPTION 'Commercial plans and quotas must remain unset until launch economics are validated';
    END IF;
    IF subscription_count <> 0 THEN
      RAISE EXCEPTION 'Migration unexpectedly created customer subscriptions';
    END IF;
    IF NOT (SELECT relforcerowsecurity FROM pg_class WHERE oid = 'app.findings'::regclass) THEN
      RAISE EXCEPTION 'FORCE ROW LEVEL SECURITY is not enabled on findings';
    END IF;
    IF NOT (SELECT relforcerowsecurity FROM pg_class WHERE oid = 'app.subscriptions'::regclass) THEN
      RAISE EXCEPTION 'FORCE ROW LEVEL SECURITY is not enabled on subscriptions';
    END IF;
END
$plan$;
