-- 0010: Durable scan queue and isolated worker claim boundary.
BEGIN;

ALTER TABLE app.github_repositories
    ADD COLUMN scan_repository_id UUID;

ALTER TABLE app.github_repositories
    ADD CONSTRAINT github_repositories_scan_repository_fk
    FOREIGN KEY (tenant_id, scan_repository_id)
    REFERENCES app.repositories (tenant_id, id)
    ON DELETE RESTRICT;

CREATE UNIQUE INDEX github_repositories_scan_repository_uq
    ON app.github_repositories (tenant_id, scan_repository_id)
    WHERE scan_repository_id IS NOT NULL;

CREATE TABLE app.scan_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    github_repository_id UUID NOT NULL,
    repository_id UUID NOT NULL,
    requested_by UUID NOT NULL,
    requested_ref TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued'
      CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
    worker_id TEXT,
    lease_expires_at TIMESTAMPTZ,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 3),
    error_code TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, github_repository_id)
      REFERENCES app.github_repositories (tenant_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, repository_id)
      REFERENCES app.repositories (tenant_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, requested_by)
      REFERENCES app.tenant_memberships (tenant_id, identity_id) ON DELETE RESTRICT,
    CHECK (length(requested_ref) BETWEEN 1 AND 200),
    CHECK (requested_ref !~ '(^-|\.\.|//|\\|[[:space:]])'),
    CHECK ((status = 'running' AND worker_id IS NOT NULL AND lease_expires_at IS NOT NULL)
        OR status <> 'running')
);

CREATE INDEX scan_jobs_queue_idx ON app.scan_jobs (status, created_at);
CREATE INDEX scan_jobs_tenant_idx ON app.scan_jobs (tenant_id, created_at DESC);
CREATE INDEX scan_jobs_worker_lease_idx ON app.scan_jobs (worker_id, lease_expires_at)
    WHERE status = 'running';

ALTER TABLE app.scans
    ADD COLUMN scan_job_id UUID,
    ADD CONSTRAINT scans_scan_job_same_tenant_fk
      FOREIGN KEY (tenant_id, scan_job_id)
      REFERENCES app.scan_jobs (tenant_id, id)
      ON DELETE SET NULL (scan_job_id);

CREATE INDEX scans_job_idx ON app.scans (tenant_id, scan_job_id);

ALTER TABLE app.scan_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.scan_jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY scan_jobs_tenant_access ON app.scan_jobs
    USING (tenant_id = app.current_tenant_id())
    WITH CHECK (tenant_id = app.current_tenant_id());
GRANT SELECT, INSERT, UPDATE ON app.scan_jobs TO vorqara_app;

DO $role$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vorqara_worker_executor') THEN
        CREATE ROLE vorqara_worker_executor NOLOGIN BYPASSRLS;
    ELSE
        ALTER ROLE vorqara_worker_executor NOLOGIN BYPASSRLS;
    END IF;
END
$role$;

GRANT USAGE, CREATE ON SCHEMA app TO vorqara_worker_executor;
GRANT SELECT, UPDATE ON app.scan_jobs TO vorqara_worker_executor;
GRANT SELECT ON app.github_repositories, app.github_installations, app.repositories
    TO vorqara_worker_executor;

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
         WHERE j.attempts < 3
           AND (j.status = 'queued'
             OR (j.status = 'running' AND j.lease_expires_at < clock_timestamp()))
         ORDER BY j.created_at, j.id
         FOR UPDATE SKIP LOCKED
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
           app.github_repositories AS gr
     WHERE j.id = c.id
       AND gr.tenant_id = j.tenant_id
       AND gr.id = j.github_repository_id
       AND gr.scan_repository_id = j.repository_id
       AND gr.disconnected_at IS NULL
       AND gr.archived = false
     RETURNING j.id, j.tenant_id, j.repository_id, j.github_repository_id,
               gr.installation_id, gr.owner_login, gr.name, gr.default_branch,
               j.requested_ref, j.attempts;
END;
$$;

REVOKE ALL ON FUNCTION app.claim_scan_job(TEXT, INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.claim_scan_job(TEXT, INTEGER) TO vorqara_app;
ALTER FUNCTION app.claim_scan_job(TEXT, INTEGER) OWNER TO vorqara_worker_executor;
REVOKE CREATE ON SCHEMA app FROM vorqara_worker_executor;

COMMIT;
