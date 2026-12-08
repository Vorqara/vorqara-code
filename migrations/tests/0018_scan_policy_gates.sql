BEGIN;
DO $$
BEGIN
 IF NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='app.scan_policies'::regclass) THEN RAISE EXCEPTION 'Scan policies must have forced RLS'; END IF;
 IF NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='app.scan_policy_evaluations'::regclass) THEN RAISE EXCEPTION 'Scan policy evaluations must have forced RLS'; END IF;
 IF NOT has_table_privilege('vorqara_app','app.scan_policies','SELECT') OR NOT has_table_privilege('vorqara_app','app.scan_policies','INSERT') OR NOT has_table_privilege('vorqara_app','app.scan_policies','UPDATE') THEN RAISE EXCEPTION 'API role must configure scan policies'; END IF;
 IF NOT has_table_privilege('vorqara_app','app.scan_policy_evaluations','SELECT') OR NOT has_table_privilege('vorqara_app','app.scan_policy_evaluations','INSERT') OR has_table_privilege('vorqara_app','app.scan_policy_evaluations','UPDATE') OR has_table_privilege('vorqara_app','app.scan_policy_evaluations','DELETE') THEN RAISE EXCEPTION 'Policy evaluations must be append-only'; END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='app' AND tablename='scan_policies' AND qual LIKE '%current_tenant_id%' AND with_check LIKE '%current_tenant_id%') THEN RAISE EXCEPTION 'Scan policies must be tenant scoped'; END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='app' AND tablename='scan_policy_evaluations' AND qual LIKE '%current_tenant_id%' AND with_check LIKE '%current_tenant_id%') THEN RAISE EXCEPTION 'Policy evaluations must be tenant scoped'; END IF;
END $$;
ROLLBACK;
