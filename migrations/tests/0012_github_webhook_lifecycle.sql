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
    WHERE p.oid = 'app.resolve_github_installation_tenant(bigint)'::regprocedure;

    IF fn_owner IS DISTINCT FROM 'vorqara_github_resolver' OR NOT fn_security THEN
        RAISE EXCEPTION 'GitHub installation tenant resolver must use the dedicated SECURITY DEFINER role';
    END IF;
    IF NOT has_function_privilege('vorqara_app', 'app.resolve_github_installation_tenant(bigint)', 'EXECUTE') THEN
        RAISE EXCEPTION 'API role must be able to resolve installation tenant';
    END IF;
    IF has_table_privilege('vorqara_app', 'app.github_installations', 'SELECT') THEN
        RAISE EXCEPTION 'API role must not have direct cross-tenant installation lookup access';
    END IF;
END $$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'app' AND c.relname = 'github_webhook_deliveries'
          AND c.relrowsecurity AND c.relforcerowsecurity
    ) THEN
        RAISE EXCEPTION 'GitHub webhook delivery ledger must enforce RLS';
    END IF;
END $$;

ROLLBACK;
