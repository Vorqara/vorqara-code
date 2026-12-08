-- 0018: Workspace-configurable scan policy gates and immutable evaluations.
BEGIN;

ALTER TABLE app.scan_jobs
  ADD COLUMN policy_status TEXT NOT NULL DEFAULT 'not_evaluated'
  CHECK (policy_status IN ('not_evaluated','passed','failed','warning'));

CREATE TABLE app.scan_policies (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL UNIQUE REFERENCES app.tenants(id) ON DELETE CASCADE,
  enabled BOOLEAN NOT NULL DEFAULT false,
  fail_on_severity TEXT NOT NULL DEFAULT 'high'
    CHECK (fail_on_severity IN ('critical','high','medium','low','info')),
  fail_on_scanner_error BOOLEAN NOT NULL DEFAULT true,
  created_by UUID,
  updated_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  FOREIGN KEY (tenant_id,created_by) REFERENCES app.tenant_memberships(tenant_id,identity_id) ON DELETE SET NULL (created_by),
  FOREIGN KEY (tenant_id,updated_by) REFERENCES app.tenant_memberships(tenant_id,identity_id) ON DELETE SET NULL (updated_by)
);

CREATE TABLE app.scan_policy_evaluations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL,
  scan_job_id UUID NOT NULL,
  policy_id UUID NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('passed','failed','warning')),
  blocking_finding_count INTEGER NOT NULL DEFAULT 0 CHECK (blocking_finding_count >= 0),
  scanner_failure_count INTEGER NOT NULL DEFAULT 0 CHECK (scanner_failure_count >= 0),
  detail JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(detail)='object'),
  evaluated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,scan_job_id),
  FOREIGN KEY (tenant_id,scan_job_id) REFERENCES app.scan_jobs(tenant_id,id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id,policy_id) REFERENCES app.scan_policies(tenant_id,id) ON DELETE RESTRICT
);

CREATE INDEX scan_policy_evaluations_workspace_idx
  ON app.scan_policy_evaluations(tenant_id,evaluated_at DESC);

ALTER TABLE app.scan_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.scan_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE app.scan_policy_evaluations ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.scan_policy_evaluations FORCE ROW LEVEL SECURITY;

CREATE POLICY scan_policies_tenant_access ON app.scan_policies
  USING (tenant_id=app.current_tenant_id())
  WITH CHECK (tenant_id=app.current_tenant_id());
CREATE POLICY scan_policy_evaluations_tenant_access ON app.scan_policy_evaluations
  USING (tenant_id=app.current_tenant_id())
  WITH CHECK (tenant_id=app.current_tenant_id());

GRANT SELECT,INSERT,UPDATE ON app.scan_policies TO vorqara_app;
GRANT SELECT,INSERT ON app.scan_policy_evaluations TO vorqara_app;

COMMIT;
