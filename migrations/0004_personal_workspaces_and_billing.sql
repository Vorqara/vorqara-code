-- 0004: Personal workspaces and subscription billing foundations.
-- No payment provider, prices or customer billing records are configured by this migration.

BEGIN;

-- Personal workspace names are not globally unique; many developers may use
-- the same display name. Identity ownership is represented by memberships.
ALTER TABLE app.tenants DROP CONSTRAINT tenants_name_key;

ALTER TABLE app.tenants
    ADD COLUMN account_type TEXT NOT NULL DEFAULT 'team'
        CHECK (account_type IN ('personal', 'team', 'enterprise')),
    ADD COLUMN billing_email TEXT,
    ADD COLUMN deleted_at TIMESTAMPTZ;

CREATE INDEX tenants_account_type_idx ON app.tenants (account_type);

CREATE TABLE app.subscription_plans (
    id              TEXT PRIMARY KEY,
    display_name    TEXT NOT NULL,
    account_type    TEXT NOT NULL
                    CHECK (account_type IN ('personal', 'team', 'enterprise', 'any')),
    billing_period  TEXT NOT NULL
                    CHECK (billing_period IN ('free', 'monthly', 'annual', 'custom')),
    active          BOOLEAN NOT NULL DEFAULT true,
    entitlements    JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Prices are intentionally not seeded: commercial pricing and currencies
-- require a product decision and a payment provider implementation.
INSERT INTO app.subscription_plans
    (id, display_name, account_type, billing_period, entitlements)
VALUES
    ('developer-free', 'Developer Free', 'personal', 'free',
     '{"private_repositories":1,"monthly_scans":10,"team_members":1,"ai_assistance":false,"ai_patch_proposals":false}'::jsonb),
    ('developer-pro', 'Developer Pro', 'personal', 'monthly',
     '{"private_repositories":10,"monthly_scans":200,"team_members":1,"ai_assistance":true,"ai_patch_proposals":true}'::jsonb),
    ('team', 'Team', 'team', 'monthly',
     '{"private_repositories":25,"monthly_scans":1000,"team_members":10,"ai_assistance":true,"ai_patch_proposals":true}'::jsonb),
    ('business', 'Business', 'enterprise', 'monthly',
     '{"private_repositories":100,"monthly_scans":5000,"team_members":50,"ai_assistance":true,"ai_patch_proposals":true,"audit_exports":true}'::jsonb),
    ('enterprise', 'Enterprise', 'enterprise', 'custom',
     '{"private_repositories":-1,"monthly_scans":-1,"team_members":-1,"ai_assistance":true,"ai_patch_proposals":true,"audit_exports":true,"sso":true,"priority_support":true}'::jsonb);

CREATE TABLE app.subscriptions (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL REFERENCES app.tenants(id) ON DELETE RESTRICT,
    plan_id                 TEXT NOT NULL REFERENCES app.subscription_plans(id) ON DELETE RESTRICT,
    status                  TEXT NOT NULL
                            CHECK (status IN ('trialing', 'active', 'past_due', 'cancelled', 'expired', 'incomplete')),
    billing_provider        TEXT,
    provider_customer_ref   TEXT,
    provider_subscription_ref TEXT,
    currency                CHAR(3),
    unit_amount_minor       BIGINT,
    billing_interval        TEXT NOT NULL DEFAULT 'monthly'
                            CHECK (billing_interval IN ('monthly', 'annual', 'custom', 'free')),
    current_period_start    TIMESTAMPTZ,
    current_period_end      TIMESTAMPTZ,
    trial_ends_at           TIMESTAMPTZ,
    cancel_at_period_end    BOOLEAN NOT NULL DEFAULT false,
    cancelled_at            TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    CHECK (unit_amount_minor IS NULL OR unit_amount_minor >= 0),
    CHECK (current_period_end IS NULL OR current_period_start IS NULL
           OR current_period_end > current_period_start)
);

CREATE UNIQUE INDEX subscriptions_provider_ref_uq
    ON app.subscriptions (billing_provider, provider_subscription_ref)
    WHERE provider_subscription_ref IS NOT NULL;

CREATE UNIQUE INDEX subscriptions_one_live_per_tenant_uq
    ON app.subscriptions (tenant_id)
    WHERE status IN ('trialing', 'active', 'past_due', 'incomplete');

CREATE INDEX subscriptions_tenant_status_idx
    ON app.subscriptions (tenant_id, status);

CREATE TABLE app.billing_webhook_events (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider            TEXT NOT NULL,
    provider_event_id   TEXT NOT NULL,
    event_type          TEXT NOT NULL,
    received_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    processed_at        TIMESTAMPTZ,
    processing_error    TEXT,
    UNIQUE (provider, provider_event_id)
);

CREATE TABLE app.usage_periods (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES app.tenants(id) ON DELETE RESTRICT,
    period_start    DATE NOT NULL,
    period_end      DATE NOT NULL,
    scans_started   INTEGER NOT NULL DEFAULT 0 CHECK (scans_started >= 0),
    ai_requests     INTEGER NOT NULL DEFAULT 0 CHECK (ai_requests >= 0),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, period_start),
    CHECK (period_end > period_start)
);

CREATE INDEX usage_periods_tenant_idx ON app.usage_periods (tenant_id, period_start);

ALTER TABLE app.subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.subscriptions FORCE ROW LEVEL SECURITY;
ALTER TABLE app.usage_periods ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.usage_periods FORCE ROW LEVEL SECURITY;
ALTER TABLE app.subscription_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.subscription_plans FORCE ROW LEVEL SECURITY;
ALTER TABLE app.billing_webhook_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.billing_webhook_events FORCE ROW LEVEL SECURITY;

CREATE POLICY subscriptions_tenant_access ON app.subscriptions
    USING (tenant_id = app.current_tenant_id())
    WITH CHECK (tenant_id = app.current_tenant_id());

CREATE POLICY usage_periods_tenant_access ON app.usage_periods
    USING (tenant_id = app.current_tenant_id())
    WITH CHECK (tenant_id = app.current_tenant_id());

CREATE POLICY subscription_plans_read_active ON app.subscription_plans
    FOR SELECT USING (active = true);

-- Billing webhook events are service-owned; no user-facing application policy.
-- Subscription plans are managed only by the migration/platform administration role.
GRANT SELECT ON app.subscription_plans TO vorqara_app;
GRANT SELECT, INSERT, UPDATE ON app.subscriptions TO vorqara_app;
GRANT SELECT, INSERT, UPDATE ON app.usage_periods TO vorqara_app;

COMMIT;
