-- 0009: GitHub App installation and repository inventory.
-- Installation tokens are minted just-in-time and are never persisted.
BEGIN;

CREATE TABLE app.github_installations (
    tenant_id UUID NOT NULL REFERENCES app.tenants(id) ON DELETE RESTRICT,
    installation_id BIGINT NOT NULL,
    account_login TEXT NOT NULL,
    account_type TEXT NOT NULL CHECK (account_type IN ('User', 'Organization', 'Enterprise')),
    permissions JSONB NOT NULL DEFAULT '{}'::jsonb,
    suspended_at TIMESTAMPTZ,
    connected_by UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, installation_id),
    UNIQUE (installation_id),
    FOREIGN KEY (tenant_id, connected_by)
      REFERENCES app.tenant_memberships(tenant_id, identity_id)
      ON DELETE SET NULL (connected_by),
    CHECK (installation_id > 0)
);

CREATE TABLE app.github_repositories (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    installation_id BIGINT NOT NULL,
    github_repository_id BIGINT NOT NULL,
    owner_login TEXT NOT NULL,
    name TEXT NOT NULL,
    full_name TEXT NOT NULL,
    html_url TEXT NOT NULL,
    default_branch TEXT NOT NULL,
    visibility TEXT NOT NULL CHECK (visibility IN ('public', 'private', 'internal')),
    archived BOOLEAN NOT NULL DEFAULT false,
    fork BOOLEAN NOT NULL DEFAULT false,
    pushed_at TIMESTAMPTZ,
    synced_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    disconnected_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, github_repository_id),
    FOREIGN KEY (tenant_id, installation_id)
      REFERENCES app.github_installations(tenant_id, installation_id)
      ON DELETE CASCADE,
    CHECK (github_repository_id > 0),
    CHECK (length(full_name) BETWEEN 3 AND 300),
    CHECK (html_url LIKE 'https://github.com/%')
);

CREATE INDEX github_repositories_workspace_idx
    ON app.github_repositories(tenant_id, disconnected_at, full_name);
CREATE INDEX github_repositories_installation_idx
    ON app.github_repositories(tenant_id, installation_id);

ALTER TABLE app.github_installations ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.github_installations FORCE ROW LEVEL SECURITY;
ALTER TABLE app.github_repositories ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.github_repositories FORCE ROW LEVEL SECURITY;

CREATE POLICY github_installations_tenant_access ON app.github_installations
    USING (tenant_id = app.current_tenant_id())
    WITH CHECK (tenant_id = app.current_tenant_id());
CREATE POLICY github_repositories_tenant_access ON app.github_repositories
    USING (tenant_id = app.current_tenant_id())
    WITH CHECK (tenant_id = app.current_tenant_id());

GRANT SELECT, INSERT, UPDATE, DELETE ON app.github_installations TO vorqara_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON app.github_repositories TO vorqara_app;

COMMIT;
