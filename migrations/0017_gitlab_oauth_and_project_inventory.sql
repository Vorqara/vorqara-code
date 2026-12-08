-- 0017: Tenant-scoped GitLab OAuth connections and project inventory.
BEGIN;

CREATE TABLE app.gitlab_oauth_states (
  tenant_id UUID NOT NULL,
  identity_id UUID NOT NULL,
  nonce_hash BYTEA NOT NULL CHECK (octet_length(nonce_hash)=32),
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, nonce_hash),
  FOREIGN KEY (tenant_id, identity_id)
    REFERENCES app.tenant_memberships(tenant_id, identity_id) ON DELETE CASCADE
);

CREATE TABLE app.gitlab_connections (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL,
  identity_id UUID NOT NULL,
  gitlab_user_id BIGINT NOT NULL CHECK (gitlab_user_id > 0),
  username TEXT NOT NULL CHECK (length(username) BETWEEN 1 AND 255),
  instance_url TEXT NOT NULL CHECK (instance_url LIKE 'https://%'),
  access_token_cipher BYTEA NOT NULL,
  refresh_token_cipher BYTEA NOT NULL,
  token_expires_at TIMESTAMPTZ NOT NULL,
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active','reauthorization_required','disconnected')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, gitlab_user_id),
  FOREIGN KEY (tenant_id, identity_id)
    REFERENCES app.tenant_memberships(tenant_id, identity_id) ON DELETE CASCADE
);

CREATE TABLE app.gitlab_projects (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL,
  connection_id UUID NOT NULL,
  gitlab_project_id BIGINT NOT NULL CHECK (gitlab_project_id > 0),
  name TEXT NOT NULL,
  path_with_namespace TEXT NOT NULL,
  web_url TEXT NOT NULL CHECK (web_url LIKE 'https://%'),
  http_url_to_repo TEXT NOT NULL CHECK (http_url_to_repo LIKE 'https://%'),
  default_branch TEXT,
  visibility TEXT NOT NULL CHECK (visibility IN ('private','internal','public')),
  archived BOOLEAN NOT NULL DEFAULT false,
  last_activity_at TIMESTAMPTZ,
  synced_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  disconnected_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, gitlab_project_id),
  FOREIGN KEY (tenant_id, connection_id)
    REFERENCES app.gitlab_connections(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX gitlab_projects_workspace_idx
  ON app.gitlab_projects(tenant_id, disconnected_at, path_with_namespace);

ALTER TABLE app.gitlab_oauth_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.gitlab_oauth_states FORCE ROW LEVEL SECURITY;
ALTER TABLE app.gitlab_connections ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.gitlab_connections FORCE ROW LEVEL SECURITY;
ALTER TABLE app.gitlab_projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.gitlab_projects FORCE ROW LEVEL SECURITY;

CREATE POLICY gitlab_oauth_states_tenant_access ON app.gitlab_oauth_states
  USING (tenant_id=app.current_tenant_id())
  WITH CHECK (tenant_id=app.current_tenant_id());
CREATE POLICY gitlab_connections_tenant_access ON app.gitlab_connections
  USING (tenant_id=app.current_tenant_id())
  WITH CHECK (tenant_id=app.current_tenant_id());
CREATE POLICY gitlab_projects_tenant_access ON app.gitlab_projects
  USING (tenant_id=app.current_tenant_id())
  WITH CHECK (tenant_id=app.current_tenant_id());

GRANT SELECT, INSERT, UPDATE, DELETE ON app.gitlab_oauth_states TO vorqara_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON app.gitlab_connections TO vorqara_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON app.gitlab_projects TO vorqara_app;

COMMIT;
