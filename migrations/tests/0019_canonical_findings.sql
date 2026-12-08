BEGIN;
DO $$
BEGIN
 IF NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='app.canonical_findings'::regclass) THEN RAISE EXCEPTION 'Canonical findings must have forced RLS'; END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='app' AND tablename='canonical_findings' AND qual LIKE '%current_tenant_id%' AND with_check LIKE '%current_tenant_id%') THEN RAISE EXCEPTION 'Canonical findings must be tenant scoped'; END IF;
 IF NOT has_table_privilege('vorqara_app','app.canonical_findings','SELECT') OR NOT has_table_privilege('vorqara_app','app.canonical_findings','INSERT') OR NOT has_table_privilege('vorqara_app','app.canonical_findings','UPDATE') THEN RAISE EXCEPTION 'API role must manage canonical findings'; END IF;
 IF NOT has_column_privilege('vorqara_app','app.findings','canonical_finding_id','SELECT') OR NOT has_column_privilege('vorqara_app','app.findings','canonical_finding_id','INSERT') THEN RAISE EXCEPTION 'API role must link scan observations to canonical findings'; END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='app.canonical_findings'::regclass AND contype='u' AND conname LIKE '%tenant_id_repository_id_tool_fingerprint%') THEN
   IF NOT EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname='app' AND tablename='canonical_findings' AND indexdef LIKE '%tenant_id, repository_id, tool, fingerprint%') THEN RAISE EXCEPTION 'Canonical identity must be unique within tenant/repository/tool'; END IF;
 END IF;
END $$;
ROLLBACK;
