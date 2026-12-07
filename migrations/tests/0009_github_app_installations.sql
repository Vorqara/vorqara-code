-- 0009: workspace isolation, repository ownership and cross-tenant protection.
BEGIN;
SET ROLE vorqara_app;
SELECT set_config('app.current_identity_id','20000000-0000-4000-8000-000000000001',false);
SELECT set_config('app.current_tenant_id','10000000-0000-4000-8000-000000000001',false);

INSERT INTO app.github_installations
 (tenant_id, installation_id, account_login, account_type, connected_by)
VALUES
 ('10000000-0000-4000-8000-000000000001', 900000001, 'vorqara-test-org', 'Organization',
  '20000000-0000-4000-8000-000000000001');

INSERT INTO app.github_repositories
 (tenant_id, installation_id, github_repository_id, owner_login, name, full_name,
  html_url, default_branch, visibility)
VALUES
 ('10000000-0000-4000-8000-000000000001', 900000001, 900000002,
  'vorqara-test-org', 'sample-app', 'vorqara-test-org/sample-app',
  'https://github.com/vorqara-test-org/sample-app', 'main', 'private');

DO $$
DECLARE visible_count INTEGER;
BEGIN
 SELECT count(*) INTO visible_count FROM app.github_repositories;
 IF visible_count <> 1 THEN RAISE EXCEPTION 'Workspace cannot read its own repository'; END IF;
 IF EXISTS (SELECT 1 FROM app.github_repositories WHERE tenant_id <> app.current_tenant_id()) THEN
   RAISE EXCEPTION 'Repository RLS exposed another workspace';
 END IF;
END $$;

DO $$
BEGIN
 BEGIN
  INSERT INTO app.github_repositories
   (tenant_id, installation_id, github_repository_id, owner_login, name, full_name,
    html_url, default_branch, visibility)
  VALUES
   ('10000000-0000-4000-8000-000000000001', 900000099, 900000099,
    'attacker', 'other', 'attacker/other', 'https://github.com/attacker/other', 'main', 'private');
  RAISE EXCEPTION 'Repository with an unowned installation unexpectedly succeeded';
 EXCEPTION WHEN foreign_key_violation THEN NULL;
 END;
END $$;
RESET ROLE;
ROLLBACK;
