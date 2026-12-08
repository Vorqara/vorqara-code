BEGIN;

DO $$
DECLARE
    fn_owner TEXT;
    fn_security BOOLEAN;
BEGIN
    SELECT r.rolname, p.prosecdef
      INTO fn_owner, fn_security
    FROM pg_proc p
    JOIN pg_roles r ON r.oid = p.proowner
    WHERE p.oid = 'app.list_github_installations_for_workspace()'::regprocedure;

    IF fn_owner IS DISTINCT FROM 'vorqara_github_resolver' OR NOT fn_security THEN
        RAISE EXCEPTION 'Workspace GitHub inventory function must be owned by the dedicated SECURITY DEFINER role';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_roles
        WHERE rolname = 'vorqara_github_resolver' AND rolcanlogin = false AND rolbypassrls = true
    ) THEN
        RAISE EXCEPTION 'GitHub resolver role must be NOLOGIN and BYPASSRLS';
    END IF;
    IF pg_has_role('vorqara_app', 'vorqara_github_resolver', 'MEMBER') THEN
        RAISE EXCEPTION 'API role must not inherit GitHub resolver privileges';
    END IF;
    IF NOT has_table_privilege('vorqara_github_resolver', 'app.github_installations', 'SELECT') THEN
        RAISE EXCEPTION 'Dedicated GitHub resolver role must have installation metadata access';
    END IF;
    IF NOT has_function_privilege('vorqara_app', 'app.list_github_installations_for_workspace()', 'EXECUTE') THEN
        RAISE EXCEPTION 'API role must be able to list workspace installation metadata';
    END IF;
    IF has_table_privilege('vorqara_app', 'app.github_installations', 'SELECT') THEN
        RAISE EXCEPTION 'API role must not receive direct installation table SELECT';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM pg_proc p,
             LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) acl
        WHERE p.oid = 'app.list_github_installations_for_workspace()'::regprocedure
          AND acl.grantee = 0 AND acl.privilege_type = 'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'Workspace installation inventory function must not be executable by PUBLIC';
    END IF;
END $$;

-- Exercise the SECURITY DEFINER function as the API role, not as its owner.
-- The resolver must explicitly scope results to the caller's active tenant.
SET ROLE vorqara_app;
SELECT set_config('app.current_identity_id','20000000-0000-4000-8000-000000000001',true);
SELECT set_config('app.current_tenant_id','10000000-0000-4000-8000-000000000001',true);

INSERT INTO app.github_installations
    (tenant_id, installation_id, account_login, account_type, connected_by)
VALUES
    ('10000000-0000-4000-8000-000000000001', 900000014, 'workspace-scope-test',
     'Organization', '20000000-0000-4000-8000-000000000001');

DO $$
DECLARE
    visible_count INTEGER;
BEGIN
    SELECT count(*) INTO visible_count
    FROM app.list_github_installations_for_workspace();

    IF visible_count <> 1 THEN
        RAISE EXCEPTION 'Workspace resolver did not return exactly the caller workspace installation';
    END IF;

    PERFORM set_config('app.current_tenant_id','10000000-0000-4000-8000-000000000099',true);
    SELECT count(*) INTO visible_count
    FROM app.list_github_installations_for_workspace();

    IF visible_count <> 0 THEN
        RAISE EXCEPTION 'Workspace resolver exposed installations after tenant context changed';
    END IF;
END $$;
RESET ROLE;

ROLLBACK;
