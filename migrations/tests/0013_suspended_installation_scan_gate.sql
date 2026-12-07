BEGIN;

DO $$
DECLARE
    definition TEXT;
    owner_name TEXT;
BEGIN
    SELECT pg_get_functiondef('app.claim_scan_job(text,integer)'::regprocedure)
      INTO definition;
    SELECT r.rolname
      INTO owner_name
    FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner
    WHERE p.oid = 'app.claim_scan_job(text,integer)'::regprocedure;

    IF position('gi.suspended_at IS NULL' IN definition) = 0 THEN
        RAISE EXCEPTION 'Scan claim function must exclude suspended GitHub installations';
    END IF;
    IF owner_name <> 'vorqara_worker_executor' THEN
        RAISE EXCEPTION 'Scan claim function must remain owned by the restricted worker executor';
    END IF;
    IF has_schema_privilege('vorqara_worker_executor', 'app', 'CREATE') THEN
        RAISE EXCEPTION 'Worker executor must not retain CREATE on the application schema';
    END IF;
END $$;

ROLLBACK;
