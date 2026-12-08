-- 0020: GitLab jobs are tenant-scoped and claimable through the shared worker boundary.
BEGIN;

INSERT INTO app.gitlab_connections
 (id, tenant_id, identity_id, gitlab_user_id, username, instance_url,
  access_token_cipher, refresh_token_cipher, token_expires_at, status)
VALUES
 ('94000000-0000-4000-8000-000000000001',
  '10000000-0000-4000-8000-000000000001',
  '20000000-0000-4000-8000-000000000001',
  940000001, 'scan-test-user', 'https://gitlab.com',
  decode('010203','hex'), decode('040506','hex'), now() + interval '1 hour', 'active');

INSERT INTO app.gitlab_projects
 (id, tenant_id, connection_id, gitlab_project_id, name, path_with_namespace,
  web_url, http_url_to_repo, default_branch, visibility, archived)
VALUES
 ('95000000-0000-4000-8000-000000000001',
  '10000000-0000-4000-8000-000000000001',
  '94000000-0000-4000-8000-000000000001',
  950000001, 'scan-sample', 'scan-test-group/scan-sample',
  'https://gitlab.com/scan-test-group/scan-sample',
  'https://gitlab.com/scan-test-group/scan-sample.git',
  'main', 'private', false);

INSERT INTO app.repositories (tenant_id, name, remote_url)
VALUES ('10000000-0000-4000-8000-000000000001', 'gitlab-scan-sample',
        'https://gitlab.com/scan-test-group/scan-sample.git');

INSERT INTO app.scan_jobs
 (id, tenant_id, provider, gitlab_project_id, repository_id, requested_by, requested_ref)
SELECT '96000000-0000-4000-8000-000000000001',
       '10000000-0000-4000-8000-000000000001', 'gitlab', gp.id, r.id,
       '20000000-0000-4000-8000-000000000001', 'main'
  FROM app.gitlab_projects gp
  JOIN app.repositories r ON r.tenant_id=gp.tenant_id
   AND r.remote_url='https://gitlab.com/scan-test-group/scan-sample.git'
 WHERE gp.id='95000000-0000-4000-8000-000000000001';

SET ROLE vorqara_app;
SELECT set_config('app.current_identity_id','20000000-0000-4000-8000-000000000001',false);
SELECT set_config('app.current_tenant_id','10000000-0000-4000-8000-000000000001',false);

DO $$
DECLARE claimed RECORD;
BEGIN
 SELECT * INTO claimed FROM app.claim_scan_job('gitlab-worker-001', 300);
 IF claimed.job_id IS DISTINCT FROM '96000000-0000-4000-8000-000000000001'::uuid
    OR claimed.provider <> 'gitlab'
    OR claimed.gitlab_project_id IS DISTINCT FROM '95000000-0000-4000-8000-000000000001'::uuid
    OR claimed.gitlab_connection_id IS DISTINCT FROM '94000000-0000-4000-8000-000000000001'::uuid
    OR claimed.clone_url <> 'https://gitlab.com/scan-test-group/scan-sample.git'
    OR claimed.owner_login <> 'scan-test-group'
    OR claimed.repository_name <> 'scan-sample'
    OR claimed.requested_ref <> 'main'
    OR claimed.github_repository_id IS NOT NULL
    OR claimed.installation_id IS NOT NULL THEN
   RAISE EXCEPTION 'Worker did not claim the expected provider-neutral GitLab job';
 END IF;
END
$$;
RESET ROLE;

ROLLBACK;
