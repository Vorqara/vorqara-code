import {
  Injectable,
  Logger,
  OnModuleDestroy,
  OnModuleInit,
} from "@nestjs/common";
import { Pool, PoolConfig, QueryResult } from "pg";

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

type TenantQuery = (
  sql: string,
  params?: unknown[],
) => Promise<QueryResult>;

@Injectable()
export class DatabaseService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(DatabaseService.name);
  private readonly pool: Pool;

  constructor() {
    const config: PoolConfig = {
      connectionString: process.env.DATABASE_URL,
      max: 10,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 5_000,
      application_name: "vorqara-code-api",
    };
    this.pool = new Pool(config);
  }

  async onModuleInit(): Promise<void> {
    // Fail startup when the configured database is not reachable.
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
   * Execute tenant-scoped SQL inside one transaction.
   *
   * IMPORTANT: tenantId must come from a verified server-side identity and
   * membership lookup. Never pass a tenant ID supplied directly by a client.
   * The transaction-local setting is cleared automatically at transaction end.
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
        // A connection whose transaction state is uncertain must not return
        // to the pool for another tenant to reuse.
        discardClient =
          rollbackError instanceof Error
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
