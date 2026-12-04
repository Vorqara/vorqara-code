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

SET ROLE vorqara_app;
SELECT set_config('app.current_identity_id',
  '20000000-0000-4000-8000-000000000001', false);
SELECT set_config('app.current_tenant_id',
  '10000000-0000-4000-8000-000000000001', false);

DO $$
DECLARE
    visible_identities INTEGER;
    visible_memberships INTEGER;
BEGIN
    SELECT count(*) INTO visible_identities FROM app.identities;
    SELECT count(*) INTO visible_memberships FROM app.tenant_memberships;
    IF visible_identities <> 1 THEN
      RAISE EXCEPTION 'Identity RLS exposed another identity: % rows', visible_identities;
    END IF;
    IF visible_memberships <> 1 THEN
      RAISE EXCEPTION 'Tenant RLS exposed another organisation membership: % rows', visible_memberships;
    END IF;
END
$$;
RESET ROLE;
