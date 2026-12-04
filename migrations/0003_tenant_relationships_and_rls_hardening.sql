-- 0003: Enforce tenant-consistent relationships and complete RLS policies.
-- Requires PostgreSQL 15+ for column-scoped ON DELETE SET NULL.

BEGIN;

-- Composite unique keys let foreign keys prove that related rows share a tenant.
ALTER TABLE app.repositories
    ADD CONSTRAINT repositories_tenant_id_id_uq UNIQUE (tenant_id, id);
ALTER TABLE app.scans
    ADD CONSTRAINT scans_tenant_id_id_uq UNIQUE (tenant_id, id);
ALTER TABLE app.findings
    ADD CONSTRAINT findings_tenant_id_id_uq UNIQUE (tenant_id, id);
ALTER TABLE app.users
    ADD CONSTRAINT users_tenant_id_id_uq UNIQUE (tenant_id, id);

-- Replace single-column relationships with tenant-aware composite foreign keys.
ALTER TABLE app.scans
    DROP CONSTRAINT scans_repository_id_fkey,
    ADD CONSTRAINT scans_repository_same_tenant_fk
        FOREIGN KEY (tenant_id, repository_id)
        REFERENCES app.repositories (tenant_id, id)
        ON DELETE CASCADE;

ALTER TABLE app.findings
    DROP CONSTRAINT findings_scan_id_fkey,
    ADD CONSTRAINT findings_scan_same_tenant_fk
        FOREIGN KEY (tenant_id, scan_id)
        REFERENCES app.scans (tenant_id, id)
        ON DELETE CASCADE;

ALTER TABLE app.audit_log
    DROP CONSTRAINT audit_log_actor_id_fkey,
    ADD CONSTRAINT audit_actor_same_tenant_fk
        FOREIGN KEY (tenant_id, actor_id)
        REFERENCES app.tenant_memberships (tenant_id, identity_id)
        ON DELETE SET NULL (actor_id);

-- Audit history must not disappear as a side effect of deleting a tenant.
ALTER TABLE app.audit_log
    DROP CONSTRAINT audit_log_tenant_id_fkey,
    ADD CONSTRAINT audit_tenant_retention_fk
        FOREIGN KEY (tenant_id)
        REFERENCES app.tenants (id)
        ON DELETE RESTRICT;

-- Complete policies for tables whose original policies omitted WITH CHECK.
DROP POLICY tenants_isolation ON app.tenants;
CREATE POLICY tenants_isolation ON app.tenants
    USING (id = app.current_tenant_id())
    WITH CHECK (id = app.current_tenant_id());

DROP POLICY users_tenant_isolation ON app.users;
CREATE POLICY users_tenant_isolation ON app.users
    USING (tenant_id = app.current_tenant_id())
    WITH CHECK (tenant_id = app.current_tenant_id());

-- FORCE RLS protects against accidental table-owner access. Superusers and
-- BYPASSRLS roles remain privileged and must never be used by the API runtime.
ALTER TABLE app.tenants FORCE ROW LEVEL SECURITY;
ALTER TABLE app.users FORCE ROW LEVEL SECURITY;
ALTER TABLE app.repositories FORCE ROW LEVEL SECURITY;
ALTER TABLE app.scans FORCE ROW LEVEL SECURITY;
ALTER TABLE app.findings FORCE ROW LEVEL SECURITY;
ALTER TABLE app.audit_log FORCE ROW LEVEL SECURITY;
ALTER TABLE app.identities FORCE ROW LEVEL SECURITY;
ALTER TABLE app.tenant_memberships FORCE ROW LEVEL SECURITY;
ALTER TABLE app.auth_sessions FORCE ROW LEVEL SECURITY;
ALTER TABLE app.tenant_invitations FORCE ROW LEVEL SECURITY;

COMMIT;
