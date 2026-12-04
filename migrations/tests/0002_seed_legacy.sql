-- Seed representative legacy records before identity and relationship migrations.
INSERT INTO app.tenants (id, name)
VALUES
  ('10000000-0000-4000-8000-000000000001', 'Migration Test One'),
  ('10000000-0000-4000-8000-000000000002', 'Migration Test Two');

INSERT INTO app.users (id, tenant_id, email, password_hash, role)
VALUES
  ('20000000-0000-4000-8000-000000000001',
   '10000000-0000-4000-8000-000000000001',
   'owner@example.test', '$argon2id$test-hash-one', 'owner'),
  ('20000000-0000-4000-8000-000000000002',
   '10000000-0000-4000-8000-000000000002',
   'member@example.test', '$argon2id$test-hash-two', 'member');

INSERT INTO app.repositories (id, tenant_id, name, remote_url)
VALUES
  ('30000000-0000-4000-8000-000000000001',
   '10000000-0000-4000-8000-000000000001',
   'tenant-one-repo', 'https://github.com/example/one'),
  ('30000000-0000-4000-8000-000000000002',
   '10000000-0000-4000-8000-000000000002',
   'tenant-two-repo', 'https://github.com/example/two');

-- Test-only login role: inherits application privileges but is not a table owner
-- and does not have BYPASSRLS. Never provision this credential in production.
CREATE ROLE vorqara_test_login LOGIN PASSWORD 'ci-only-test-password';
GRANT vorqara_app TO vorqara_test_login;
