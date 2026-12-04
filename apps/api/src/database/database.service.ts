import {
  ForbiddenException,
  Injectable,
  Logger,
  OnModuleDestroy,
  OnModuleInit,
} from "@nestjs/common";
import { Pool, PoolConfig, QueryResult } from "pg";

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export type MembershipRole = "owner" | "admin" | "member" | "viewer";

type TenantQuery = (sql: string, params?: unknown[]) => Promise<QueryResult>;

@Injectable()
export class DatabaseService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(DatabaseService.name);
  private readonly pool: Pool;

  constructor() {
    const connectionString = process.env.DATABASE_URL;
    if (!connectionString) {
      throw new Error("DATABASE_URL must be configured");
    }
    const config: PoolConfig = {
      connectionString,
      max: 10,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 5_000,
      application_name: "vorqara-code-api",
    };
    this.pool = new Pool(config);
  }

  async onModuleInit(): Promise<void> {
    await this.pool.query("SELECT 1");
  }

  async onModuleDestroy(): Promise<void> {
    await this.pool.end();
  }

  async ping(): Promise<boolean> {
    try {
      await this.pool.query("SELECT 1");
      return true;
    } catch (err) {
      this.logger.error(
        "Database health check failed",
        err instanceof Error ? err.message : String(err),
      );
      return false;
    }
  }

  /**
   * Resolve an active membership inside the same transaction that performs
   * tenant-scoped work. identityId must come from a verified server session;
   * tenantId is only an organisation selector, never authority by itself.
   */
  async withMembership<T>(
    identityId: string,
    tenantId: string,
    fn: (run: TenantQuery, role: MembershipRole) => Promise<T>,
  ): Promise<T> {
    if (!UUID_PATTERN.test(identityId) || !UUID_PATTERN.test(tenantId)) {
      throw new Error("Valid identity and tenant UUIDs are required");
    }

    const client = await this.pool.connect();
    let discardClient: Error | undefined;
    try {
      await client.query("BEGIN");
      await client.query(
        "SELECT set_config('app.current_identity_id', $1, true)",
        [identityId],
      );
      await client.query(
        "SELECT set_config('app.current_tenant_id', $1, true)",
        [tenantId],
      );
      const membership = await client.query<{ role: MembershipRole }>(
        "SELECT m.role FROM app.tenant_memberships AS m " +
          "JOIN app.identities AS i ON i.id = m.identity_id " +
          "WHERE m.identity_id = $1 AND m.tenant_id = $2 " +
          "AND m.status = 'active' AND i.status = 'active' LIMIT 1",
        [identityId, tenantId],
      );
      const resolvedRole = membership.rows[0]?.role;
      if (membership.rowCount !== 1 || !resolvedRole) {
        throw new ForbiddenException("Active organisation membership required");
      }
      const run: TenantQuery = (sql, params) =>
        client.query(sql, params as unknown[]);
      const result = await fn(run, resolvedRole);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        discardClient = rollbackError instanceof Error
          ? rollbackError
          : new Error("Database rollback failed");
        this.logger.error(
          "Database rollback failed; discarding pooled connection",
          discardClient.message,
        );
      }
      throw error;
    } finally {
      client.release(discardClient);
    }
  }

  /**
   * Privileged internal tenant context only. Do not call from controllers.
   * Request handlers must use withMembership so identity and membership are
   * checked before tenant-scoped SQL runs.
   */
  async withTenant<T>(
    tenantId: string,
    fn: (run: TenantQuery) => Promise<T>,
  ): Promise<T> {
    if (!UUID_PATTERN.test(tenantId)) {
      throw new Error("A valid tenant UUID is required");
    }
    const client = await this.pool.connect();
    let discardClient: Error | undefined;
    try {
      await client.query("BEGIN");
      await client.query(
        "SELECT set_config('app.current_tenant_id', $1, true)",
        [tenantId],
      );
      const run: TenantQuery = (sql, params) =>
        client.query(sql, params as unknown[]);
      const result = await fn(run);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        discardClient = rollbackError instanceof Error
          ? rollbackError
          : new Error("Database rollback failed");
        this.logger.error(
          "Database rollback failed; discarding pooled connection",
          discardClient.message,
        );
      }
      throw error;
    } finally {
      client.release(discardClient);
    }
  }
}
