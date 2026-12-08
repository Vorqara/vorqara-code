-- 0019: Canonical findings and stable cross-scan identity.
-- Finding observations remain immutable per scan; canonical rows represent lifecycle state.
BEGIN;

CREATE TABLE app.canonical_findings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES app.tenants(id) ON DELETE CASCADE,
  repository_id UUID NOT NULL,
  tool TEXT NOT NULL CHECK (tool IN ('semgrep','osv-scanner','gitleaks')),
  fingerprint TEXT NOT NULL CHECK (fingerprint ~ '^[a-f0-9]{64}$'),
  external_key TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT,
  severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
  state TEXT NOT NULL DEFAULT 'open'
    CHECK (state IN ('open','triaged','in_progress','resolved','false_positive')),
  file_path TEXT,
  first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  resolved_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,id),
  UNIQUE (tenant_id,repository_id,tool,fingerprint),
  FOREIGN KEY (tenant_id,repository_id)
    REFERENCES app.repositories(tenant_id,id) ON DELETE CASCADE
);

-- Backfill one canonical record for every existing (repository, tool, external ID).
-- The scanner's external ID is the stable provider/tool identity; file paths and
-- line numbers are deliberately excluded so ordinary line movement does not fork identity.
WITH ranked AS (
  SELECT f.*, s.repository_id,
    row_number() OVER (
      PARTITION BY f.tenant_id,s.repository_id,f.tool,f.external_id
      ORDER BY f.detected_at DESC,f.id DESC
    ) AS rn,
    min(f.detected_at) OVER (
      PARTITION BY f.tenant_id,s.repository_id,f.tool,f.external_id
    ) AS first_seen
  FROM app.findings f
  JOIN app.scans s ON s.tenant_id=f.tenant_id AND s.id=f.scan_id
), chosen AS (
  SELECT * FROM ranked WHERE rn=1
)
INSERT INTO app.canonical_findings
  (tenant_id,repository_id,tool,fingerprint,external_key,title,description,severity,state,file_path,first_seen_at,last_seen_at,resolved_at)
SELECT tenant_id,repository_id,tool,
  encode(digest(tool || E'\\x1f' || external_id,'sha256'),'hex'),
  external_id,title,description,severity,state,file_path,first_seen,detected_at,resolved_at
FROM chosen
ON CONFLICT (tenant_id,repository_id,tool,fingerprint) DO NOTHING;

UPDATE app.findings f
SET canonical_finding_id = c.id
FROM app.scans s, app.canonical_findings c
WHERE s.tenant_id=f.tenant_id AND s.id=f.scan_id
  AND c.tenant_id=f.tenant_id AND c.repository_id=s.repository_id
  AND c.tool=f.tool AND c.external_key=f.external_id;

ALTER TABLE app.findings
  ADD COLUMN canonical_finding_id UUID;

-- Existing rows have been backfilled above; future observations must always link.
ALTER TABLE app.findings
  ADD CONSTRAINT findings_canonical_finding_fk
  FOREIGN KEY (tenant_id,canonical_finding_id)
  REFERENCES app.canonical_findings(tenant_id,id) ON DELETE CASCADE;

CREATE INDEX canonical_findings_workspace_state_idx
  ON app.canonical_findings(tenant_id,state,severity,last_seen_at DESC);
CREATE INDEX findings_canonical_observations_idx
  ON app.findings(tenant_id,canonical_finding_id,detected_at DESC);

ALTER TABLE app.canonical_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.canonical_findings FORCE ROW LEVEL SECURITY;
CREATE POLICY canonical_findings_tenant_access ON app.canonical_findings
  USING (tenant_id=app.current_tenant_id())
  WITH CHECK (tenant_id=app.current_tenant_id());

GRANT SELECT,INSERT,UPDATE ON app.canonical_findings TO vorqara_app;
GRANT SELECT,INSERT,UPDATE ON app.findings TO vorqara_app;

COMMIT;
