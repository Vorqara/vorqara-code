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

DO $$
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
$$;
