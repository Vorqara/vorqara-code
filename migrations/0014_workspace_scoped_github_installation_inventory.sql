-- 0014: expose only workspace-scoped GitHub installation metadata for inventory refresh.
BEGIN;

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

COMMIT;
