-- 0020: provider-neutral durable scan queue and GitLab worker claims.
-- Tokens remain encrypted at rest and are returned only just-in-time by the API.
BEGIN;

ALTER TABLE app.scan_jobs
  ADD COLUMN provider TEXT NOT NULL DEFAULT 'github'
    CHECK (provider IN ('github','gitlab')),
  ALTER COLUMN github_repository_id DROP NOT NULL,
  ADD COLUMN gitlab_project_id UUID;

ALTER TABLE app.scan_jobs
  ADD CONSTRAINT scan_jobs_gitlab_project_fk
    FOREIGN KEY (tenant_id, gitlab_project_id)
    REFERENCES app.gitlab_projects(tenant_id, id) ON DELETE RESTRICT,
  ADD CONSTRAINT scan_jobs_provider_repository_check
    CHECK (
      (provider = 'github' AND github_repository_id IS NOT NULL AND gitlab_project_id IS NULL)
      OR
      (provider = 'gitlab' AND github_repository_id IS NULL AND gitlab_project_id IS NOT NULL)
    );

CREATE INDEX scan_jobs_provider_queue_idx
  ON app.scan_jobs(provider, status, created_at, id);

GRANT SELECT ON app.gitlab_projects, app.gitlab_connections TO vorqara_worker_executor;

-- PostgreSQL cannot change a function's TABLE return type with CREATE OR REPLACE.
DROP FUNCTION app.claim_scan_job(TEXT, INTEGER);

CREATE FUNCTION app.claim_scan_job(
    p_worker_id TEXT,
    p_lease_seconds INTEGER DEFAULT 300
) RETURNS TABLE (
    job_id UUID,
    tenant_id UUID,
    repository_id UUID,
    provider TEXT,
    github_repository_id UUID,
    installation_id BIGINT,
    gitlab_project_id UUID,
    gitlab_connection_id UUID,
    clone_url TEXT,
    owner_login TEXT,
    repository_name TEXT,
    default_branch TEXT,
    requested_ref TEXT,
    attempts INTEGER
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = app, pg_temp
AS $$
BEGIN
    IF p_worker_id IS NULL OR length(p_worker_id) < 8 OR length(p_worker_id) > 128
       OR p_worker_id !~ '^[A-Za-z0-9._:-]+$'
       OR p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 60 AND 900 THEN
        RAISE EXCEPTION 'Invalid scan worker lease request' USING ERRCODE = '22023';
    END IF;

    UPDATE app.scan_jobs AS j
       SET status = 'failed', worker_id = NULL, lease_expires_at = NULL,
           finished_at = clock_timestamp(), error_code = 'worker_lease_exhausted'
     WHERE j.status = 'running'
       AND j.lease_expires_at < clock_timestamp()
       AND j.attempts >= 3;

    RETURN QUERY
    WITH candidate AS (
        SELECT j.id, j.tenant_id, j.github_repository_id, j.gitlab_project_id
          FROM app.scan_jobs AS j
          LEFT JOIN app.github_repositories AS gr
            ON j.provider = 'github'
           AND gr.tenant_id = j.tenant_id AND gr.id = j.github_repository_id
          LEFT JOIN app.github_installations AS gi
            ON gi.tenant_id = gr.tenant_id AND gi.installation_id = gr.installation_id
          LEFT JOIN app.gitlab_projects AS gp
            ON j.provider = 'gitlab'
           AND gp.tenant_id = j.tenant_id AND gp.id = j.gitlab_project_id
          LEFT JOIN app.gitlab_connections AS gc
            ON gc.tenant_id = gp.tenant_id AND gc.id = gp.connection_id
         WHERE j.attempts < 3
           AND (j.status = 'queued'
             OR (j.status = 'running' AND j.lease_expires_at < clock_timestamp()))
           AND (
             (j.provider = 'github'
               AND gr.scan_repository_id = j.repository_id
               AND gr.disconnected_at IS NULL AND gr.archived = false
               AND gi.suspended_at IS NULL)
             OR
             (j.provider = 'gitlab'
               AND gp.disconnected_at IS NULL AND gp.archived = false
               AND gc.status = 'active')
           )
         ORDER BY j.created_at, j.id
         FOR UPDATE OF j SKIP LOCKED
         LIMIT 1
    )
    UPDATE app.scan_jobs AS j
       SET status = 'running',
           worker_id = p_worker_id,
           lease_expires_at = clock_timestamp() + make_interval(secs => p_lease_seconds),
           attempts = j.attempts + 1,
           started_at = COALESCE(j.started_at, clock_timestamp()),
           error_code = NULL
      FROM candidate AS c
      LEFT JOIN app.github_repositories AS gr
        ON gr.tenant_id = c.tenant_id AND gr.id = c.github_repository_id
      LEFT JOIN app.github_installations AS gi
        ON gi.tenant_id = gr.tenant_id AND gi.installation_id = gr.installation_id
      LEFT JOIN app.gitlab_projects AS gp
        ON gp.tenant_id = c.tenant_id AND gp.id = c.gitlab_project_id
      LEFT JOIN app.gitlab_connections AS gc
        ON gc.tenant_id = gp.tenant_id AND gc.id = gp.connection_id
     WHERE j.id = c.id
     RETURNING j.id, j.tenant_id, j.repository_id, j.provider,
       j.github_repository_id, gi.installation_id, j.gitlab_project_id,
       gc.id, COALESCE(gr.html_url || '.git', gp.http_url_to_repo),
       COALESCE(gr.owner_login, split_part(gp.path_with_namespace, '/', 1)),
       COALESCE(gr.name, regexp_replace(gp.path_with_namespace, '^.*/', '')),
       COALESCE(gr.default_branch, gp.default_branch),
       j.requested_ref, j.attempts;
END;
$$;

REVOKE ALL ON FUNCTION app.claim_scan_job(TEXT, INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.claim_scan_job(TEXT, INTEGER) TO vorqara_app;
ALTER FUNCTION app.claim_scan_job(TEXT, INTEGER) OWNER TO vorqara_worker_executor;

COMMIT;
