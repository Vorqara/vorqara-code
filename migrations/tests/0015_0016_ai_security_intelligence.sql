BEGIN;

DO $$
DECLARE
  analyses_rls BOOLEAN;
  analyses_force BOOLEAN;
  limits_rls BOOLEAN;
  limits_force BOOLEAN;
BEGIN
  SELECT relrowsecurity, relforcerowsecurity INTO analyses_rls, analyses_force
  FROM pg_class WHERE oid='app.ai_security_analyses'::regclass;
  IF NOT analyses_rls OR NOT analyses_force THEN
    RAISE EXCEPTION 'AI analyses must have enabled and forced RLS';
  END IF;

  SELECT relrowsecurity, relforcerowsecurity INTO limits_rls, limits_force
  FROM pg_class WHERE oid='app.ai_security_analysis_rate_limits'::regclass;
  IF NOT limits_rls OR NOT limits_force THEN
    RAISE EXCEPTION 'AI rate limits must have enabled and forced RLS';
  END IF;

  IF NOT has_table_privilege('vorqara_app','app.ai_security_analyses','SELECT') OR
     NOT has_table_privilege('vorqara_app','app.ai_security_analyses','INSERT') OR
     has_table_privilege('vorqara_app','app.ai_security_analyses','UPDATE') OR
     has_table_privilege('vorqara_app','app.ai_security_analyses','DELETE') THEN
    RAISE EXCEPTION 'AI analysis records must be append-only for the API role';
  END IF;

  IF NOT has_table_privilege('vorqara_app','app.ai_security_analysis_rate_limits','INSERT') OR
     NOT has_table_privilege('vorqara_app','app.ai_security_analysis_rate_limits','UPDATE') THEN
    RAISE EXCEPTION 'API role must atomically maintain AI rate-limit counters';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname='app' AND tablename='ai_security_analyses'
      AND policyname='ai_security_analyses_tenant_access'
      AND qual LIKE '%current_tenant_id%'
      AND with_check LIKE '%current_tenant_id%'
  ) THEN RAISE EXCEPTION 'AI analyses must be scoped by active tenant'; END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname='app' AND tablename='ai_security_analysis_rate_limits'
      AND policyname='ai_security_analysis_rate_limits_tenant_access'
      AND qual LIKE '%current_tenant_id%'
      AND with_check LIKE '%current_tenant_id%'
  ) THEN RAISE EXCEPTION 'AI rate limits must be scoped by active tenant'; END IF;
END $$;

ROLLBACK;
