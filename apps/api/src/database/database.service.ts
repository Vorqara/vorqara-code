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

export type WorkspaceContext = {
  workspaceId: string;
  workspaceName: string;
  accountType: "personal" | "team" | "enterprise";
  role: MembershipRole;
};

@Injectable()
export class DatabaseService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(DatabaseService.name);
  private readonly pool: Pool;

  constructor() {
    const connectionString = process.env.DATABASE_URL;
    if (!connectionString) throw new Error("DATABASE_URL must be configured");
    const config: PoolConfig = {
      connectionString, max: 10, idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 5_000, application_name: "vorqara-code-api",
    };
    this.pool = new Pool(config);
  }

  async onModuleInit(): Promise<void> { await this.pool.query("SELECT 1"); }
  async onModuleDestroy(): Promise<void> { await this.pool.end(); }

  async ping(): Promise<boolean> {
    try { await this.pool.query("SELECT 1"); return true; }
    catch (err) {
      this.logger.error("Database health check failed", err instanceof Error ? err.message : String(err));
      return false;
    }
  }

  async issueAuthChallenge(email: string, purpose: "signup" | "login", codeHash: Buffer, requesterHash: Buffer | null, expiresAt: Date): Promise<string> {
    const result = await this.pool.query<{ challenge_id: string }>(
      "SELECT app.issue_auth_challenge($1, $2, $3, $4, $5) AS challenge_id",
      [email, purpose, codeHash, requesterHash, expiresAt],
    );
    const challengeId = result.rows[0]?.challenge_id;
    if (!challengeId) throw new Error("Authentication challenge was not created");
    return challengeId;
  }

  async invalidateAuthChallenge(challengeId: string, email: string): Promise<void> {
    await this.pool.query("SELECT app.invalidate_auth_challenge($1, $2)", [challengeId, email]);
  }

  async completeEmailAuth(challengeId: string, email: string, codeHash: Buffer, refreshTokenHash: Buffer, expiresAt: Date): Promise<{ identityId: string; sessionId: string; createdIdentity: boolean }> {
    const result = await this.pool.query<{ identity_id: string; session_id: string; created_identity: boolean }>(
      "SELECT * FROM app.complete_email_auth($1, $2, $3, $4, $5)",
      [challengeId, email, codeHash, refreshTokenHash, expiresAt],
    );
    const row = result.rows[0];
    if (!row) throw new Error("Email authentication did not complete");
    return { identityId: row.identity_id, sessionId: row.session_id, createdIdentity: row.created_identity };
  }

  async resolveAuthSession(refreshTokenHash: Buffer): Promise<{ identityId: string; sessionId: string; expiresAt: Date } | null> {
    const result = await this.pool.query<{ identity_id: string; session_id: string; expires_at: Date }>(
      "SELECT * FROM app.resolve_auth_session($1)", [refreshTokenHash],
    );
    const row = result.rows[0];
    return row ? { identityId: row.identity_id, sessionId: row.session_id, expiresAt: row.expires_at } : null;
  }

  async listIdentityWorkspaces(refreshTokenHash: Buffer): Promise<WorkspaceContext[]> {
    const result = await this.pool.query<{ workspace_id: string; workspace_name: string; account_type: WorkspaceContext["accountType"]; role: MembershipRole }>(
      "SELECT * FROM app.list_identity_workspaces($1)", [refreshTokenHash],
    );
    return result.rows.map((row) => ({
      workspaceId: row.workspace_id, workspaceName: row.workspace_name,
      accountType: row.account_type, role: row.role,
    }));
  }

  async setAuthSessionWorkspace(refreshTokenHash: Buffer, workspaceId: string): Promise<boolean> {
    const result = await this.pool.query<{ selected: boolean }>(
      "SELECT app.set_auth_session_workspace($1, $2) AS selected",
      [refreshTokenHash, workspaceId],
    );
    return result.rows[0]?.selected === true;
  }

  async getAuthSessionWorkspace(refreshTokenHash: Buffer): Promise<WorkspaceContext | null> {
    const result = await this.pool.query<{
      workspace_id: string; workspace_name: string;
      account_type: WorkspaceContext["accountType"]; role: MembershipRole;
    }>("SELECT * FROM app.get_auth_session_workspace($1)", [refreshTokenHash]);
    const row = result.rows[0];
    return row ? {
      workspaceId: row.workspace_id, workspaceName: row.workspace_name,
      accountType: row.account_type, role: row.role,
    } : null;
  }

  async rotateAuthSession(oldRefreshTokenHash: Buffer, newRefreshTokenHash: Buffer, expiresAt: Date): Promise<string | null> {
    const result = await this.pool.query<{ session_id: string | null }>(
      "SELECT app.rotate_auth_session($1, $2, $3) AS session_id",
      [oldRefreshTokenHash, newRefreshTokenHash, expiresAt],
    );
    return result.rows[0]?.session_id ?? null;
  }

  async revokeAuthSession(refreshTokenHash: Buffer): Promise<void> {
    await this.pool.query("SELECT app.revoke_auth_session($1)", [refreshTokenHash]);
  }

  async withMembership<T>(identityId: string, tenantId: string, fn: (run: TenantQuery, role: MembershipRole) => Promise<T>): Promise<T> {
    if (!UUID_PATTERN.test(identityId) || !UUID_PATTERN.test(tenantId)) {
      throw new Error("Valid identity and tenant UUIDs are required");
    }
    const client = await this.pool.connect();
    let discardClient: Error | undefined;
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.current_identity_id', $1, true)", [identityId]);
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tenantId]);
      const membership = await client.query<{ role: MembershipRole }>(
        "SELECT m.role FROM app.tenant_memberships AS m JOIN app.identities AS i ON i.id = m.identity_id " +
        "WHERE m.identity_id = $1 AND m.tenant_id = $2 AND m.status = 'active' AND i.status = 'active' LIMIT 1",
        [identityId, tenantId],
      );
      const resolvedRole = membership.rows[0]?.role;
      if (membership.rowCount !== 1 || !resolvedRole) throw new ForbiddenException("Active organisation membership required");
      const run: TenantQuery = (sql, params) => client.query(sql, params as unknown[]);
      const result = await fn(run, resolvedRole);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      try { await client.query("ROLLBACK"); }
      catch (rollbackError) {
        discardClient = rollbackError instanceof Error ? rollbackError : new Error("Database rollback failed");
        this.logger.error("Database rollback failed; discarding pooled connection", discardClient.message);
      }
      throw error;
    } finally { client.release(discardClient); }
  }


  /** Resolve the tenant for a signed GitHub webhook without exposing cross-tenant rows. */
  async resolveGithubInstallationTenant(installationId: string): Promise<string | null> {
    const result = await this.pool.query<{ tenant_id: string | null }>(
      "SELECT app.resolve_github_installation_tenant($1::bigint) AS tenant_id",
      [installationId],
    );
    return result.rows[0]?.tenant_id ?? null;
  }

  /** Claim one queued job through the narrowly scoped SECURITY DEFINER function. */
  async claimScanJob(workerId: string, leaseSeconds = 300): Promise<Record<string, unknown> | null> {
    const result = await this.pool.query(
      "SELECT * FROM app.claim_scan_job($1, $2)",
      [workerId, leaseSeconds],
    );
    return result.rows[0] ?? null;
  }

  /** Extend only a live lease still owned by this worker and tenant. */
  async heartbeatScanJob(jobId: string, tenantId: string, workerId: string, attemptToken: string, leaseSeconds = 900): Promise<boolean> {
    const result = await this.pool.query<{ renewed: boolean }>(
      "SELECT app.heartbeat_scan_job($1, $2, $3, $4, $5) AS renewed",
      [jobId, tenantId, workerId, attemptToken, leaseSeconds],
    );
    return result.rows[0]?.renewed === true;
  }

  /** Fail only a live lease still owned by this worker and tenant. */
  async failScanJob(jobId: string, tenantId: string, workerId: string, attemptToken: string, errorCode: string): Promise<boolean> {
    const result = await this.pool.query<{ failed: boolean }>(
      "SELECT app.fail_scan_job($1, $2, $3, $4, $5) AS failed",
      [jobId, tenantId, workerId, attemptToken, errorCode],
    );
    return result.rows[0]?.failed === true;
  }

  /** Privileged internal tenant context only. Request handlers must use withMembership. */
  async withTenant<T>(tenantId: string, fn: (run: TenantQuery) => Promise<T>): Promise<T> {
    if (!UUID_PATTERN.test(tenantId)) throw new Error("A valid tenant UUID is required");
    const client = await this.pool.connect();
    let discardClient: Error | undefined;
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tenantId]);
      const run: TenantQuery = (sql, params) => client.query(sql, params as unknown[]);
      const result = await fn(run);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      try { await client.query("ROLLBACK"); }
      catch (rollbackError) {
        discardClient = rollbackError instanceof Error ? rollbackError : new Error("Database rollback failed");
        this.logger.error("Database rollback failed; discarding pooled connection", discardClient.message);
      }
      throw error;
    } finally { client.release(discardClient); }
  }
}
