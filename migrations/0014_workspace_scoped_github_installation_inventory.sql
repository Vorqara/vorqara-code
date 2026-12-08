-- 0014: expose only workspace-scoped GitHub installation metadata for inventory refresh.
BEGIN;

DO $role$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vorqara_github_resolver') THEN
        CREATE ROLE vorqara_github_resolver NOLOGIN BYPASSRLS;
    ELSE
        ALTER ROLE vorqara_github_resolver NOLOGIN BYPASSRLS;
    END IF;
END
$role$;

GRANT USAGE, CREATE ON SCHEMA app TO vorqara_github_resolver;
GRANT SELECT ON app.github_installations TO vorqara_github_resolver;

CREATE OR REPLACE FUNCTION app.list_github_installations_for_workspace()
RETURNS TABLE (
    installation_id BIGINT,
    account_login TEXT,
    account_type TEXT,
    suspended_at TIMESTAMPTZ
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, app
AS $$
    SELECT gi.installation_id, gi.account_login, gi.account_type, gi.suspended_at
    FROM app.github_installations AS gi
    WHERE gi.tenant_id = app.current_tenant_id()
    ORDER BY gi.installation_id
$$;

REVOKE ALL ON FUNCTION app.list_github_installations_for_workspace() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.list_github_installations_for_workspace() TO vorqara_app;
ALTER FUNCTION app.list_github_installations_for_workspace() OWNER TO vorqara_github_resolver;
ALTER FUNCTION app.resolve_github_installation_tenant(BIGINT) OWNER TO vorqara_github_resolver;
REVOKE CREATE ON SCHEMA app FROM vorqara_github_resolver;

COMMIT;
