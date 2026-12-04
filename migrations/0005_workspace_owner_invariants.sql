-- 0005: Every workspace must retain at least one active owner.
-- The deferred checks allow a workspace and its first owner membership to be
-- created in one transaction, while preventing ownerless workspaces at commit.

BEGIN;

DO $$
BEGIN
    IF EXISTS (
        SELECT t.id
        FROM app.tenants AS t
        LEFT JOIN app.tenant_memberships AS m
          ON m.tenant_id = t.id
         AND m.status = 'active'
         AND m.role = 'owner'
        GROUP BY t.id
        HAVING count(m.id) = 0
    ) THEN
        RAISE EXCEPTION
          'Cannot apply 0005: one or more existing workspaces have no active owner. Assign and verify an owner before migrating.';
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION app.assert_tenant_has_active_owner(p_tenant_id UUID)
RETURNS VOID
LANGUAGE plpgsql
AS $$
BEGIN
    IF p_tenant_id IS NULL THEN
        RETURN;
    END IF;

    IF EXISTS (SELECT 1 FROM app.tenants WHERE id = p_tenant_id)
       AND NOT EXISTS (
          SELECT 1
          FROM app.tenant_memberships
          WHERE tenant_id = p_tenant_id
            AND status = 'active'
            AND role = 'owner'
       ) THEN
        RAISE EXCEPTION 'Workspace % must have at least one active owner', p_tenant_id
          USING ERRCODE = '23514';
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION app.check_workspace_owner_membership()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_TABLE_NAME = 'tenants' THEN
        PERFORM app.assert_tenant_has_active_owner(NEW.id);
    ELSIF TG_OP = 'DELETE' THEN
        PERFORM app.assert_tenant_has_active_owner(OLD.tenant_id);
    ELSE
        PERFORM app.assert_tenant_has_active_owner(NEW.tenant_id);
        IF TG_OP = 'UPDATE' AND OLD.tenant_id <> NEW.tenant_id THEN
            PERFORM app.assert_tenant_has_active_owner(OLD.tenant_id);
        END IF;
    END IF;
    RETURN NULL;
END
$$;

CREATE CONSTRAINT TRIGGER tenants_require_active_owner
AFTER INSERT OR UPDATE OF account_type ON app.tenants
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION app.check_workspace_owner_membership();

CREATE CONSTRAINT TRIGGER memberships_require_active_owner
AFTER INSERT OR UPDATE OR DELETE ON app.tenant_memberships
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION app.check_workspace_owner_membership();

COMMIT;
