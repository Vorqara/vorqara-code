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
RESET ROLE;

DO $
DECLARE
    plan_count INTEGER;
BEGIN
    SELECT count(*) INTO plan_count
    FROM app.subscription_plans
    WHERE id IN ('developer-free', 'developer-pro', 'team', 'business', 'enterprise');
    IF plan_count <> 5 THEN
      RAISE EXCEPTION 'Expected all five subscription plan definitions';
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM app.subscription_plans
      WHERE id = 'developer-pro'
        AND account_type = 'personal'
        AND billing_period = 'monthly'
    ) THEN
      RAISE EXCEPTION 'Independent developer monthly plan is missing';
    END IF;
    IF NOT (SELECT relforcerowsecurity FROM pg_class WHERE oid = 'app.findings'::regclass) THEN
      RAISE EXCEPTION 'FORCE ROW LEVEL SECURITY is not enabled on findings';
    END IF;
    IF NOT (SELECT relforcerowsecurity FROM pg_class WHERE oid = 'app.subscriptions'::regclass) THEN
      RAISE EXCEPTION 'FORCE ROW LEVEL SECURITY is not enabled on subscriptions';
    END IF;
END
$;
