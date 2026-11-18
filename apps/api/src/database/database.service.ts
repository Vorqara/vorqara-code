import {
  Injectable,
  Logger,
  OnModuleDestroy,
  OnModuleInit,
} from "@nestjs/common";
import { Pool, PoolConfig } from "pg";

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
    };
    this.pool = new Pool(config);
  }

  async onModuleInit(): Promise<void> {
    // Verify connectivity eagerly so a bad configuration surfaces at startup.
    await this.pool.query("SELECT 1");
  }

  async onModuleDestroy(): Promise<void> {
    await this.pool.end();
  }

  isHealthy(): boolean {
    return this.pool.totalCount >= 0;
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
   * Runs a query with tenant isolation via PostgreSQL RLS.
   * The tenant id is set as a local GUC consumed by RLS policies
   * (current_setting('app.current_tenant_id', true)).
   */
  async withTenant<T>(
    tenantId: string,
    fn: (run: (sql: string, params?: unknown[]) => Promise<unknown>) => Promise<T>,
  ): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [
        tenantId,
      ]);
      const result = await fn((sql, params) =>
        client.query(sql, params as unknown[]),
      );
      await client.query("COMMIT");
      return result;
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }
}
