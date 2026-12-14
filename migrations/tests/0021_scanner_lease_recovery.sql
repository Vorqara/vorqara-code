-- 0021: Active worker lease renewal, bounded retries and stale-worker rejection.
BEGIN;

INSERT INTO app.gitlab_connections
 (id, tenant_id, identity_id, gitlab_user_id, username, instance_url,
  access_token_cipher, refresh_token_cipher, token_expires_at, status)
VALUES
 ('94000000-0000-4000-8000-000000000011',
  '10000000-0000-4000-8000-000000000001',
  '20000000-0000-4000-8000-000000000001',
  940000011, 'lease-test-user', 'https://gitlab.com',
  decode('010203','hex'), decode('040506','hex'), now() + interval '1 hour', 'active');

INSERT INTO app.gitlab_projects
 (id, tenant_id, connection_id, gitlab_project_id, name, path_with_namespace,
  web_url, http_url_to_repo, default_branch, visibility, archived)
VALUES
 ('95000000-0000-4000-8000-000000000011',
  '10000000-0000-4000-8000-000000000001',
  '94000000-0000-4000-8000-000000000011',
  950000011, 'lease-sample', 'lease-test-group/lease-sample',
  'https://gitlab.com/lease-test-group/lease-sample',
  'https://gitlab.com/lease-test-group/lease-sample.git',
  'main', 'private', false);

INSERT INTO app.repositories (tenant_id, name, remote_url)
VALUES ('10000000-0000-4000-8000-000000000001', 'gitlab-lease-sample',
        'https://gitlab.com/lease-test-group/lease-sample.git');

INSERT INTO app.scan_jobs
 (id, tenant_id, provider, gitlab_project_id, repository_id, requested_by, requested_ref)
SELECT '96000000-0000-4000-8000-000000000011',
       '10000000-0000-4000-8000-000000000001', 'gitlab', gp.id, r.id,
       '20000000-0000-4000-8000-000000000001', 'main'
  FROM app.gitlab_projects gp
  JOIN app.repositories r ON r.tenant_id=gp.tenant_id
   AND r.remote_url='https://gitlab.com/lease-test-group/lease-sample.git'
 WHERE gp.id='95000000-0000-4000-8000-000000000011';

SET ROLE vorqara_app;
SELECT set_config('app.current_identity_id','20000000-0000-4000-8000-000000000001',false);
SELECT set_config('app.current_tenant_id','10000000-0000-4000-8000-000000000001',false);
DO $$
DECLARE claimed RECORD; renewed BOOLEAN; reported BOOLEAN; current_job app.scan_jobs%ROWTYPE;
BEGIN
  SELECT * INTO claimed FROM app.claim_scan_job('gitlab-worker-lease-01', 900);
  IF claimed.job_id IS NULL OR claimed.attempt_token IS NULL THEN RAISE EXCEPTION 'First attempt was not fenced'; END IF;
  PERFORM set_config('test.first_attempt_token',claimed.attempt_token::text,false);
  renewed := app.heartbeat_scan_job('96000000-0000-4000-8000-000000000011','10000000-0000-4000-8000-000000000001','gitlab-worker-lease-01',claimed.attempt_token,900);
  IF renewed IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Active worker heartbeat was rejected'; END IF;
  renewed := app.heartbeat_scan_job('96000000-0000-4000-8000-000000000011','10000000-0000-4000-8000-000000000001','gitlab-worker-stale-01',claimed.attempt_token,900);
  IF renewed IS DISTINCT FROM FALSE THEN RAISE EXCEPTION 'Mismatched worker renewed a lease'; END IF;
  reported := app.fail_scan_job('96000000-0000-4000-8000-000000000011','10000000-0000-4000-8000-000000000001','gitlab-worker-lease-01',claimed.attempt_token,'checkout_failed');
  IF reported IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Active worker failure report was rejected'; END IF;
  renewed := app.heartbeat_scan_job('96000000-0000-4000-8000-000000000011','10000000-0000-4000-8000-000000000001','gitlab-worker-lease-01',claimed.attempt_token,900);
  IF renewed IS DISTINCT FROM FALSE THEN RAISE EXCEPTION 'Failed attempt token remained usable during retry backoff'; END IF;
  SELECT * INTO current_job FROM app.scan_jobs WHERE id='96000000-0000-4000-8000-000000000011';
  IF current_job.status <> 'running' OR current_job.attempts <> 1 OR current_job.error_code <> 'checkout_failed'
     OR current_job.lease_expires_at <= clock_timestamp() OR current_job.lease_expires_at > clock_timestamp()+interval '31 seconds'
     OR current_job.lease_token IS NOT NULL THEN RAISE EXCEPTION 'First failure did not invalidate the old token and schedule bounded retry'; END IF;
END $$;
RESET ROLE;

UPDATE app.scan_jobs SET lease_expires_at=clock_timestamp()-interval '1 second' WHERE id='96000000-0000-4000-8000-000000000011';

SET ROLE vorqara_app;
SELECT set_config('app.current_identity_id','20000000-0000-4000-8000-000000000001',false);
SELECT set_config('app.current_tenant_id','10000000-0000-4000-8000-000000000001',false);
DO $$
DECLARE claimed RECORD; reported BOOLEAN; renewed BOOLEAN; stale_token UUID := current_setting('test.first_attempt_token')::uuid;
BEGIN
  SELECT * INTO claimed FROM app.claim_scan_job('gitlab-worker-lease-02',900);
  IF claimed.job_id IS DISTINCT FROM '96000000-0000-4000-8000-000000000011'::uuid OR claimed.attempts <> 2 OR claimed.attempt_token IS NULL OR claimed.attempt_token = stale_token THEN
    RAISE EXCEPTION 'Second worker did not acquire a fenced attempt'; END IF;
  renewed := app.heartbeat_scan_job('96000000-0000-4000-8000-000000000011','10000000-0000-4000-8000-000000000001','gitlab-worker-lease-01',stale_token,900);
  IF renewed IS DISTINCT FROM FALSE THEN RAISE EXCEPTION 'Stale attempt token renewed a reclaimed lease'; END IF;
  reported := app.fail_scan_job('96000000-0000-4000-8000-000000000011','10000000-0000-4000-8000-000000000001','gitlab-worker-lease-01',stale_token,'scanner_execution_failed');
  IF reported IS DISTINCT FROM FALSE THEN RAISE EXCEPTION 'Stale attempt token failed a newer attempt'; END IF;
  reported := app.fail_scan_job('96000000-0000-4000-8000-000000000011','10000000-0000-4000-8000-000000000001','gitlab-worker-lease-02',claimed.attempt_token,'scanner_execution_failed');
  IF reported IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Second failure report was rejected'; END IF;
END $$;
RESET ROLE;

UPDATE app.scan_jobs SET lease_expires_at=clock_timestamp()-interval '1 second' WHERE id='96000000-0000-4000-8000-000000000011';

SET ROLE vorqara_app;
SELECT set_config('app.current_identity_id','20000000-0000-4000-8000-000000000001',false);
SELECT set_config('app.current_tenant_id','10000000-0000-4000-8000-000000000001',false);
DO $$
DECLARE claimed RECORD; reported BOOLEAN; current_job app.scan_jobs%ROWTYPE;
BEGIN
  SELECT * INTO claimed FROM app.claim_scan_job('gitlab-worker-lease-03',900);
  IF claimed.job_id IS DISTINCT FROM '96000000-0000-4000-8000-000000000011'::uuid OR claimed.attempts <> 3 OR claimed.attempt_token IS NULL THEN
    RAISE EXCEPTION 'Third worker did not acquire final fenced attempt'; END IF;
  reported := app.fail_scan_job('96000000-0000-4000-8000-000000000011','10000000-0000-4000-8000-000000000001','gitlab-worker-lease-03',claimed.attempt_token,'scanner_execution_failed');
  IF reported IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'Terminal failure report was rejected'; END IF;
  SELECT * INTO current_job FROM app.scan_jobs WHERE id='96000000-0000-4000-8000-000000000011';
  IF current_job.status <> 'failed' OR current_job.worker_id IS NOT NULL OR current_job.lease_expires_at IS NOT NULL
     OR current_job.lease_token IS NOT NULL OR current_job.finished_at IS NULL THEN RAISE EXCEPTION 'Third failure did not mark job terminal'; END IF;
END $$;

UPDATE app.scan_jobs SET commit_sha=repeat('a',40)
 WHERE id='96000000-0000-4000-8000-000000000011';
DO $provenance$
BEGIN
  BEGIN
    UPDATE app.scan_jobs SET commit_sha='not-a-commit-sha'
     WHERE id='96000000-0000-4000-8000-000000000011';
    RAISE EXCEPTION 'Invalid source commit identifier was accepted';
  EXCEPTION WHEN check_violation THEN
    NULL;
  END;
  IF (SELECT commit_sha FROM app.scan_jobs WHERE id='96000000-0000-4000-8000-000000000011') <> repeat('a',40) THEN
    RAISE EXCEPTION 'Valid source commit identifier was not persisted';
  END IF;
END $provenance$;
RESET ROLE;
ROLLBACK;
