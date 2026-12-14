-- 0023: Persist the exact immutable source revision used by a scan.
BEGIN;

ALTER TABLE app.scan_jobs
  ADD COLUMN commit_sha TEXT,
  ADD CONSTRAINT scan_jobs_commit_sha_format_check
    CHECK (commit_sha IS NULL OR commit_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$');

COMMENT ON COLUMN app.scan_jobs.commit_sha IS
  'Resolved Git commit object ID used for the completed scan; null until a scan result is accepted.';

COMMIT;
