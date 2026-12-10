-- 0021: Explicit scanner lease renewal and authenticated failure reporting.
-- Stale workers cannot extend or fail a job after another worker has reclaimed it.
BEGIN;

CREATE OR REPLACE FUNCTION app.heartbeat_scan_job(
    p_job_id UUID,
    p_tenant_id UUID,
    p_worker_id TEXT,
    p_lease_seconds INTEGER DEFAULT 900
) RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = app, pg_temp
AS $$
DECLARE
    renewed BOOLEAN := FALSE;
BEGIN
    IF p_job_id IS NULL OR p_tenant_id IS NULL
       OR p_worker_id IS NULL OR length(p_worker_id) < 8 OR length(p_worker_id) > 128
       OR p_worker_id !~ '^[A-Za-z0-9._:-]+$'
       OR p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 60 AND 900 THEN
        RAISE EXCEPTION 'Invalid scan heartbeat request' USING ERRCODE = '22023';
    END IF;

    UPDATE app.scan_jobs
       SET lease_expires_at = clock_timestamp() + make_interval(secs => p_lease_seconds)
     WHERE id = p_job_id
       AND tenant_id = p_tenant_id
       AND status = 'running'
       AND worker_id = p_worker_id
       AND lease_expires_at > clock_timestamp()
    RETURNING TRUE INTO renewed;

    RETURN COALESCE(renewed, FALSE);
END;
$$;

CREATE OR REPLACE FUNCTION app.fail_scan_job(
    p_job_id UUID,
    p_tenant_id UUID,
    p_worker_id TEXT,
    p_error_code TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = app, pg_temp
AS $$
DECLARE
    failed BOOLEAN := FALSE;
BEGIN
    IF p_job_id IS NULL OR p_tenant_id IS NULL
       OR p_worker_id IS NULL OR length(p_worker_id) < 8 OR length(p_worker_id) > 128
       OR p_worker_id !~ '^[A-Za-z0-9._:-]+$'
       OR p_error_code IS NULL OR p_error_code NOT IN (
         'checkout_failed', 'scanner_execution_failed', 'resource_limit_exceeded',
         'provider_auth_failed', 'worker_internal_error', 'lease_lost'
       ) THEN
        RAISE EXCEPTION 'Invalid scan failure report' USING ERRCODE = '22023';
    END IF;

    -- Preserve the lease row as a delayed retry for attempts one and two.
    -- The existing claim function reclaims it after lease_expires_at; attempt
    -- three becomes terminal and cannot be reclaimed.
    UPDATE app.scan_jobs
       SET status = CASE WHEN attempts >= 3 THEN 'failed' ELSE 'running' END,
           worker_id = CASE WHEN attempts >= 3 THEN NULL ELSE worker_id END,
           lease_expires_at = CASE
             WHEN attempts >= 3 THEN NULL
             ELSE clock_timestamp() + make_interval(secs => LEAST(300, 30 * attempts))
           END,
           finished_at = CASE WHEN attempts >= 3 THEN clock_timestamp() ELSE NULL END,
           error_code = p_error_code
     WHERE id = p_job_id
       AND tenant_id = p_tenant_id
       AND status = 'running'
       AND worker_id = p_worker_id
       AND lease_expires_at > clock_timestamp()
    RETURNING TRUE INTO failed;

    RETURN COALESCE(failed, FALSE);
END;
$$;

REVOKE ALL ON FUNCTION app.heartbeat_scan_job(UUID, UUID, TEXT, INTEGER) FROM PUBLIC;
REVOKE ALL ON FUNCTION app.fail_scan_job(UUID, UUID, TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.heartbeat_scan_job(UUID, UUID, TEXT, INTEGER) TO vorqara_app;
GRANT EXECUTE ON FUNCTION app.fail_scan_job(UUID, UUID, TEXT, TEXT) TO vorqara_app;
ALTER FUNCTION app.heartbeat_scan_job(UUID, UUID, TEXT, INTEGER) OWNER TO vorqara_worker_executor;
ALTER FUNCTION app.fail_scan_job(UUID, UUID, TEXT, TEXT) OWNER TO vorqara_worker_executor;

COMMIT;
