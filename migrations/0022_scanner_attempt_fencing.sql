-- 0022: Fence every scan attempt so stale workers cannot mutate a reclaimed job.
BEGIN;
ALTER TABLE app.scan_jobs ADD COLUMN lease_token UUID;

-- In-flight pre-migration workers cannot present a fencing token. Give their
-- leases an unguessable token so they fail closed and are reclaimed at expiry.
UPDATE app.scan_jobs SET lease_token = gen_random_uuid()
 WHERE status = 'running' AND lease_expires_at > clock_timestamp();
DROP FUNCTION app.claim_scan_job(TEXT, INTEGER);
DROP FUNCTION app.heartbeat_scan_job(UUID, UUID, TEXT, INTEGER);
DROP FUNCTION app.fail_scan_job(UUID, UUID, TEXT, TEXT);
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
    attempts INTEGER,
    attempt_token UUID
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
       SET status = 'failed', worker_id = NULL, lease_token = NULL, lease_expires_at = NULL,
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
           lease_token = gen_random_uuid(),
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
       j.requested_ref, j.attempts, j.lease_token;
END;
$$;
CREATE FUNCTION app.heartbeat_scan_job(p_job_id UUID,p_tenant_id UUID,p_worker_id TEXT,p_lease_token UUID,p_lease_seconds INTEGER DEFAULT 900)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=app,pg_temp AS $$
DECLARE renewed BOOLEAN:=FALSE;
BEGIN
 IF p_job_id IS NULL OR p_tenant_id IS NULL OR p_lease_token IS NULL OR p_worker_id IS NULL OR length(p_worker_id)<8 OR length(p_worker_id)>128 OR p_worker_id !~ '^[A-Za-z0-9._:-]+$' OR p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 60 AND 900 THEN RAISE EXCEPTION 'Invalid scan heartbeat request' USING ERRCODE='22023'; END IF;
 UPDATE app.scan_jobs SET lease_expires_at=clock_timestamp()+make_interval(secs=>p_lease_seconds) WHERE id=p_job_id AND tenant_id=p_tenant_id AND status='running' AND worker_id=p_worker_id AND lease_token=p_lease_token AND lease_expires_at>clock_timestamp() RETURNING TRUE INTO renewed;
 RETURN COALESCE(renewed,FALSE);
END; $$;
CREATE FUNCTION app.fail_scan_job(p_job_id UUID,p_tenant_id UUID,p_worker_id TEXT,p_lease_token UUID,p_error_code TEXT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=app,pg_temp AS $$
DECLARE failed BOOLEAN:=FALSE;
BEGIN
 IF p_job_id IS NULL OR p_tenant_id IS NULL OR p_lease_token IS NULL OR p_worker_id IS NULL OR length(p_worker_id)<8 OR length(p_worker_id)>128 OR p_worker_id !~ '^[A-Za-z0-9._:-]+$' OR p_error_code IS NULL OR p_error_code NOT IN ('checkout_failed','scanner_execution_failed','resource_limit_exceeded','provider_auth_failed','worker_internal_error','lease_lost') THEN RAISE EXCEPTION 'Invalid scan failure report' USING ERRCODE='22023'; END IF;
 UPDATE app.scan_jobs SET status=CASE WHEN attempts>=3 THEN 'failed' ELSE 'running' END,worker_id=CASE WHEN attempts>=3 THEN NULL ELSE worker_id END,lease_token=NULL,lease_expires_at=CASE WHEN attempts>=3 THEN NULL ELSE clock_timestamp()+make_interval(secs=>LEAST(300,30*attempts)) END,finished_at=CASE WHEN attempts>=3 THEN clock_timestamp() ELSE NULL END,error_code=p_error_code WHERE id=p_job_id AND tenant_id=p_tenant_id AND status='running' AND worker_id=p_worker_id AND lease_token=p_lease_token AND lease_expires_at>clock_timestamp() RETURNING TRUE INTO failed;
 RETURN COALESCE(failed,FALSE);
END; $$;
REVOKE ALL ON FUNCTION app.claim_scan_job(TEXT,INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.claim_scan_job(TEXT,INTEGER) TO vorqara_app;
ALTER FUNCTION app.claim_scan_job(TEXT,INTEGER) OWNER TO vorqara_worker_executor;
REVOKE ALL ON FUNCTION app.heartbeat_scan_job(UUID,UUID,TEXT,UUID,INTEGER) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.fail_scan_job(UUID,UUID,TEXT,UUID,TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.heartbeat_scan_job(UUID,UUID,TEXT,UUID,INTEGER) TO vorqara_app;
GRANT EXECUTE ON FUNCTION app.fail_scan_job(UUID,UUID,TEXT,UUID,TEXT) TO vorqara_app;
ALTER FUNCTION app.heartbeat_scan_job(UUID,UUID,TEXT,UUID,INTEGER) OWNER TO vorqara_worker_executor;
ALTER FUNCTION app.fail_scan_job(UUID,UUID,TEXT,UUID,TEXT) OWNER TO vorqara_worker_executor;
COMMIT;
