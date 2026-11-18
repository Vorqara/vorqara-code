# Migrations

Portable PostgreSQL migrations in plain SQL, applied in lexicographic order.

## Applying

```bash
psql "$DATABASE_URL" -f migrations/0001_core_schema.sql
```

or with any migration runner that executes `.sql` files in order. The
migrations are idempotent-safe to run against a fresh database and depend on
no proprietary runtime features.

## Tenant isolation model

- Every tenant-scoped table carries a `tenant_id` column.
- Row Level Security is enabled on all tenant-scoped tables.
- Policies check `app.current_tenant_id()`, which reads the
  `app.current_tenant_id` session setting.
- The API sets that setting per transaction
  (`SELECT set_config('app.current_tenant_id', $1, true)`) before running
  tenant queries.
- No default-permissive policies exist: connections that have not set a tenant
  see zero rows (deny by default).

## Rules for new migrations

1. Never modify an applied migration; add a new numbered file.
2. Never drop columns or tables that hold user data.
3. Any new tenant-scoped table must enable RLS and define isolation policies
   in the same migration.
