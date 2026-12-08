-- 0011: callback state is tenant-isolated, expires and can be consumed only once.
BEGIN;

SET ROLE vorqara_app;
SELECT set_config('app.current_identity_id','20000000-0000-4000-8000-000000000001',false);
SELECT set_config('app.current_tenant_id','10000000-0000-4000-8000-000000000001',false);

INSERT INTO app.github_setup_states (tenant_id, identity_id, nonce_hash, expires_at)
VALUES (
  '10000000-0000-4000-8000-000000000001',
  '20000000-0000-4000-8000-000000000001',
  decode(repeat('ab', 32), 'hex'),
  now() + interval '10 minutes'
);

DO $$
DECLARE consumed_count INTEGER;
DECLARE visible_count INTEGER;
BEGIN
  SELECT count(*) INTO visible_count FROM app.github_setup_states;
  IF visible_count <> 1 THEN
    RAISE EXCEPTION 'GitHub setup state was not visible in its tenant';
  END IF;

  UPDATE app.github_setup_states
     SET consumed_at = now()
   WHERE tenant_id = '10000000-0000-4000-8000-000000000001'
     AND nonce_hash = decode(repeat('ab', 32), 'hex')
     AND expires_at > now() AND consumed_at IS NULL;
  GET DIAGNOSTICS consumed_count = ROW_COUNT;
  IF consumed_count <> 1 THEN
    RAISE EXCEPTION 'GitHub setup state could not be consumed';
  END IF;

  UPDATE app.github_setup_states
     SET consumed_at = now()
   WHERE tenant_id = '10000000-0000-4000-8000-000000000001'
     AND nonce_hash = decode(repeat('ab', 32), 'hex')
     AND expires_at > now() AND consumed_at IS NULL;
  GET DIAGNOSTICS consumed_count = ROW_COUNT;
  IF consumed_count <> 0 THEN
    RAISE EXCEPTION 'GitHub setup state was consumed more than once';
  END IF;
END
$$;

RESET ROLE;
ROLLBACK;
