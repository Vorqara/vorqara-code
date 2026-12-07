-- 0010: queue isolation and SECURITY DEFINER worker claim.
BEGIN;
INSERT INTO app.github_installations
 (tenant_id, installation_id, account_login, account_type, connected_by)
VALUES
 ('10000000-0000-4000-8000-000000000001', 910000001, 'scan-test-org', 'Organization',
  '20000000-0000-4000-8000-000000000001');

INSERT INTO app.repositories (tenant_id, name, remote_url)
VALUES ('10000000-0000-4000-8000-000000000001', 'scan-sample',
        'https://github.com/scan-test-org/scan-sample.git');

INSERT INTO app.github_repositories
 (id, tenant_id, installation_id, github_repository_id, scan_repository_id,
  owner_login, name, full_name, html_url, default_branch, visibility)
SELECT '92000000-0000-4000-8000-000000000001',
       '10000000-0000-4000-8000-000000000001', 910000001, 910000002, r.id,
       'scan-test-org', 'scan-sample', 'scan-test-org/scan-sample',
       'https://github.com/scan-test-org/scan-sample', 'main', 'private'
  FROM app.repositories AS r
 WHERE r.tenant_id = '10000000-0000-4000-8000-000000000001'
   AND r.remote_url = 'https://github.com/scan-test-org/scan-sample.git';

INSERT INTO app.scan_jobs
 (id, tenant_id, github_repository_id, repository_id, requested_by, requested_ref)
SELECT '93000000-0000-4000-8000-000000000001',
       '10000000-0000-4000-8000-000000000001', gr.id, gr.scan_repository_id,
       '20000000-0000-4000-8000-000000000001', 'main'
  FROM app.github_repositories AS gr
 WHERE gr.id = '92000000-0000-4000-8000-000000000001';

SET ROLE vorqara_app;
SELECT set_config('app.current_identity_id','20000000-0000-4000-8000-000000000001',false);
SELECT set_config('app.current_tenant_id','10000000-0000-4000-8000-000000000001',false);

DO $$
DECLARE claimed RECORD;
DECLARE visible_count INTEGER;
BEGIN
 SELECT * INTO claimed FROM app.claim_scan_job('ci-worker-001', 300);
 IF claimed.job_id IS DISTINCT FROM '93000000-0000-4000-8000-000000000001'::uuid
    OR claimed.owner_login <> 'scan-test-org'
    OR claimed.repository_name <> 'scan-sample'
    OR claimed.attempts <> 1 THEN
   RAISE EXCEPTION 'Worker did not atomically claim the expected scan job';
 END IF;

 SELECT count(*) INTO visible_count FROM app.scan_jobs;
 IF visible_count <> 1 THEN
   RAISE EXCEPTION 'Workspace RLS did not expose only its own scan job';
 END IF;

 IF NOT EXISTS (
   SELECT 1 FROM app.scan_jobs
   WHERE id = claimed.job_id AND status = 'running'
     AND worker_id = 'ci-worker-001' AND lease_expires_at > now()
 ) THEN
   RAISE EXCEPTION 'Claimed scan job does not have an active lease';
 END IF;
END
$$;
RESET ROLE;

DO $$
DECLARE login_allowed BOOLEAN;
DECLARE bypass_allowed BOOLEAN;
DECLARE owner_name TEXT;
BEGIN
 SELECT rolcanlogin, rolbypassrls INTO login_allowed, bypass_allowed
 FROM pg_roles WHERE rolname = 'vorqara_worker_executor';
 IF login_allowed IS DISTINCT FROM false OR bypass_allowed IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'Worker executor must be NOLOGIN and BYPASSRLS';
 END IF;
 IF pg_has_role('vorqara_app', 'vorqara_worker_executor', 'MEMBER') THEN
   RAISE EXCEPTION 'API runtime must not be a member of worker executor';
 END IF;
 SELECT r.rolname INTO owner_name
 FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner
 WHERE p.oid = 'app.claim_scan_job(text,integer)'::regprocedure;
 IF owner_name <> 'vorqara_worker_executor' THEN
   RAISE EXCEPTION 'Scan claim function has unexpected owner: %', owner_name;
 END IF;
END
$$;
ROLLBACK;
