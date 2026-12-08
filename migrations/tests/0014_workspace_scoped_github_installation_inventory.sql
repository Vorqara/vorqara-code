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

ROLLBACK;
