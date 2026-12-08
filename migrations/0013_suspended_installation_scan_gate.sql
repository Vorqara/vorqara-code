-- 0013: prevent queued scans from claiming disconnected or suspended installations.
BEGIN;

CREATE OR REPLACE FUNCTION app.claim_scan_job(
    p_worker_id TEXT,
    p_lease_seconds INTEGER DEFAULT 300
) RETURNS TABLE (
    job_id UUID,
    tenant_id UUID,
    repository_id UUID,
    github_repository_id UUID,
    installation_id BIGINT,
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
        SELECT j.id
          FROM app.scan_jobs AS j
          JOIN app.github_repositories AS gr
            ON gr.tenant_id = j.tenant_id AND gr.id = j.github_repository_id
          JOIN app.github_installations AS gi
            ON gi.tenant_id = gr.tenant_id AND gi.installation_id = gr.installation_id
         WHERE j.attempts < 3
           AND (j.status = 'queued'
             OR (j.status = 'running' AND j.lease_expires_at < clock_timestamp()))
           AND gr.scan_repository_id = j.repository_id
           AND gr.disconnected_at IS NULL
           AND gr.archived = false
           AND gi.suspended_at IS NULL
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
      FROM candidate AS c,
           app.github_repositories AS gr,
           app.github_installations AS gi
     WHERE j.id = c.id
       AND gr.tenant_id = j.tenant_id
       AND gr.id = j.github_repository_id
       AND gi.tenant_id = gr.tenant_id
       AND gi.installation_id = gr.installation_id
       AND gi.suspended_at IS NULL
     RETURNING j.id, j.tenant_id, j.repository_id, j.github_repository_id,
               gr.installation_id, gr.owner_login, gr.name, gr.default_branch,
               j.requested_ref, j.attempts;
END;
$$;

GRANT CREATE ON SCHEMA app TO vorqara_worker_executor;
REVOKE ALL ON FUNCTION app.claim_scan_job(TEXT, INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.claim_scan_job(TEXT, INTEGER) TO vorqara_app;
ALTER FUNCTION app.claim_scan_job(TEXT, INTEGER) OWNER TO vorqara_worker_executor;
REVOKE CREATE ON SCHEMA app FROM vorqara_worker_executor;

COMMIT;
