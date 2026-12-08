-- 0002: Global identities, organisation memberships and secure session primitives.
-- This migration is additive: legacy app.users rows are preserved and copied
-- into the new identity model. No production credentials or sessions are created.

BEGIN;

CREATE TABLE app.identities (
    id                  UUID PRIMARY KEY,
    email               TEXT NOT NULL,
    password_hash       TEXT,
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active', 'disabled', 'pending')),
    email_verified_at   TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX identities_email_lower_uq
    ON app.identities (lower(email));

CREATE TABLE app.tenant_memberships (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES app.tenants(id) ON DELETE RESTRICT,
    identity_id     UUID NOT NULL REFERENCES app.identities(id) ON DELETE RESTRICT,
    role            TEXT NOT NULL DEFAULT 'member'
                    CHECK (role IN ('owner', 'admin', 'member', 'viewer')),
    status          TEXT NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active', 'invited', 'suspended')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, identity_id),
    UNIQUE (tenant_id, id)
);

CREATE INDEX tenant_memberships_identity_idx
    ON app.tenant_memberships (identity_id, status);
CREATE INDEX tenant_memberships_tenant_role_idx
    ON app.tenant_memberships (tenant_id, role, status);

-- Store only a cryptographic hash of opaque refresh tokens, never the token.
CREATE TABLE app.auth_sessions (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    identity_id         UUID NOT NULL REFERENCES app.identities(id) ON DELETE CASCADE,
    refresh_token_hash  BYTEA NOT NULL UNIQUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at          TIMESTAMPTZ NOT NULL,
    last_used_at        TIMESTAMPTZ,
    revoked_at          TIMESTAMPTZ,
    user_agent          TEXT,
    ip_address          INET,
    CHECK (octet_length(refresh_token_hash) = 32),
    CHECK (expires_at > created_at)
);

CREATE INDEX auth_sessions_identity_active_idx
    ON app.auth_sessions (identity_id, expires_at)
    WHERE revoked_at IS NULL;

CREATE TABLE app.tenant_invitations (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL REFERENCES app.tenants(id) ON DELETE RESTRICT,
    email                   TEXT NOT NULL,
    role                    TEXT NOT NULL
                            CHECK (role IN ('admin', 'member', 'viewer')),
    token_hash              BYTEA NOT NULL UNIQUE,
    invited_by_membership_id UUID NOT NULL,
    expires_at              TIMESTAMPTZ NOT NULL,
    accepted_at             TIMESTAMPTZ,
    revoked_at              TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, invited_by_membership_id)
        REFERENCES app.tenant_memberships (tenant_id, id) ON DELETE RESTRICT,
    CHECK (octet_length(token_hash) = 32),
    CHECK (expires_at > created_at),
    CHECK (accepted_at IS NULL OR revoked_at IS NULL)
);

CREATE INDEX tenant_invitations_pending_idx
    ON app.tenant_invitations (tenant_id, lower(email), expires_at)
    WHERE accepted_at IS NULL AND revoked_at IS NULL;

-- Refuse an ambiguous legacy migration rather than silently merging accounts.
DO $$
BEGIN
    IF EXISTS (
        SELECT lower(email)
        FROM app.users
        GROUP BY lower(email)
        HAVING count(*) > 1
    ) THEN
        RAISE EXCEPTION
            'Cannot migrate app.users: duplicate email addresses differ only by case. Resolve duplicates before applying 0002.';
    END IF;
END
$$;

-- Preserve legacy user IDs as global identity IDs. Existing email addresses
-- are not marked verified merely because they existed in the old table.
INSERT INTO app.identities (id, email, password_hash, status, created_at)
SELECT id, email, password_hash, 'active', created_at
FROM app.users;

INSERT INTO app.tenant_memberships
    (tenant_id, identity_id, role, status, created_at)
SELECT tenant_id, id, role, 'active', created_at
FROM app.users;

CREATE OR REPLACE FUNCTION app.current_identity_id() RETURNS UUID
LANGUAGE sql STABLE AS $$
    SELECT NULLIF(current_setting('app.current_identity_id', true), '')::UUID;
$$;

ALTER TABLE app.identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.tenant_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.auth_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.tenant_invitations ENABLE ROW LEVEL SECURITY;

-- These policies are deliberately deny-by-default when trusted context is absent.
CREATE POLICY identities_self_access ON app.identities
    USING (id = app.current_identity_id())
    WITH CHECK (id = app.current_identity_id());

CREATE POLICY memberships_tenant_access ON app.tenant_memberships
    USING (tenant_id = app.current_tenant_id())
    WITH CHECK (tenant_id = app.current_tenant_id());

CREATE POLICY sessions_self_access ON app.auth_sessions
    USING (identity_id = app.current_identity_id())
    WITH CHECK (identity_id = app.current_identity_id());

CREATE POLICY invitations_tenant_access ON app.tenant_invitations
    USING (tenant_id = app.current_tenant_id())
    WITH CHECK (tenant_id = app.current_tenant_id());

GRANT SELECT, INSERT, UPDATE ON app.identities TO vorqara_app;
GRANT SELECT, INSERT, UPDATE ON app.tenant_memberships TO vorqara_app;
GRANT SELECT, INSERT, UPDATE ON app.auth_sessions TO vorqara_app;
GRANT SELECT, INSERT, UPDATE ON app.tenant_invitations TO vorqara_app;

COMMIT;
