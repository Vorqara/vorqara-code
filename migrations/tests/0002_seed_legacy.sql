-- Seed representative legacy records before 0002 runs.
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
