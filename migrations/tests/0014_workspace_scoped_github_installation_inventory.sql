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

    IF fn_owner IS NULL OR NOT fn_security THEN
        RAISE EXCEPTION 'Workspace GitHub installation inventory must use SECURITY DEFINER';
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
