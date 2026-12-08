BEGIN;
DO $$
BEGIN
 IF NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='app.gitlab_oauth_states'::regclass) THEN RAISE EXCEPTION 'GitLab OAuth states must have forced RLS'; END IF;
 IF NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='app.gitlab_connections'::regclass) THEN RAISE EXCEPTION 'GitLab connections must have forced RLS'; END IF;
 IF NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='app.gitlab_projects'::regclass) THEN RAISE EXCEPTION 'GitLab projects must have forced RLS'; END IF;
 IF NOT has_table_privilege('vorqara_app','app.gitlab_connections','SELECT') OR NOT has_table_privilege('vorqara_app','app.gitlab_connections','INSERT') OR NOT has_table_privilege('vorqara_app','app.gitlab_connections','UPDATE') THEN RAISE EXCEPTION 'API role must manage encrypted GitLab tokens'; END IF;
 IF NOT has_table_privilege('vorqara_app','app.gitlab_projects','SELECT') OR NOT has_table_privilege('vorqara_app','app.gitlab_projects','INSERT') OR NOT has_table_privilege('vorqara_app','app.gitlab_projects','UPDATE') THEN RAISE EXCEPTION 'API role must manage GitLab inventory'; END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='app' AND tablename='gitlab_projects' AND qual LIKE '%current_tenant_id%' AND with_check LIKE '%current_tenant_id%') THEN RAISE EXCEPTION 'GitLab projects must be tenant scoped'; END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='app' AND tablename='gitlab_connections' AND qual LIKE '%current_tenant_id%' AND with_check LIKE '%current_tenant_id%') THEN RAISE EXCEPTION 'GitLab connections must be tenant scoped'; END IF;
END $$;
ROLLBACK;
