import {
  BadRequestException, ForbiddenException, Injectable,
  ServiceUnavailableException,
} from "@nestjs/common";
import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { DatabaseService } from "../database/database.service";
import { WorkspaceAuthContext } from "../auth/workspace-auth.guard";

type GitLabProject = {
  id: number; name: string; path_with_namespace: string; web_url: string;
  http_url_to_repo: string; default_branch: string | null;
  visibility: "private" | "internal" | "public"; archived: boolean; last_activity_at: string | null;
};
type TokenPayload = { access_token: string; refresh_token: string; expires_in: number; token_type: string };
type StatePayload = { identityId: string; workspaceId: string; nonce: string; expiresAt: number };

export function encrypt(value: string, key: Buffer): Buffer {
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  const encrypted = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
  return Buffer.concat([nonce, cipher.getAuthTag(), encrypted]);
}
export function decrypt(value: Buffer, key: Buffer): string {
  if (value.length < 29) throw new Error("Encrypted GitLab token is invalid");
  const decipher = createDecipheriv("aes-256-gcm", key, value.subarray(0, 12));
  decipher.setAuthTag(value.subarray(12, 28));
  return Buffer.concat([decipher.update(value.subarray(28)), decipher.final()]).toString("utf8");
}
export function safeProject(project: GitLabProject, origin = "https://gitlab.com"): boolean {
  const path = project?.path_with_namespace;
  return Number.isSafeInteger(project?.id) && project.id > 0 &&
    typeof project.name === "string" && project.name.length > 0 && project.name.length <= 255 &&
    typeof path === "string" && /^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/.test(path) &&
    path.split("/").every((part) => part !== "." && part !== "..") &&
    project.web_url === `${origin}/${path}` &&
    project.http_url_to_repo === `${origin}/${path}.git` &&
    ["private", "internal", "public"].includes(project.visibility) &&
    typeof project.archived === "boolean";
}

@Injectable()
export class GitlabIntegrationService {
  private readonly baseUrl: URL;
  private readonly clientId = process.env.GITLAB_CLIENT_ID ?? "";
  private readonly clientSecret = process.env.GITLAB_CLIENT_SECRET ?? "";
  private readonly callbackUrl = process.env.GITLAB_OAUTH_CALLBACK_URL ?? "";
  private readonly stateSecret = Buffer.from(process.env.GITLAB_STATE_SECRET_BASE64 ?? "", "base64");
  private readonly encryptionKey = Buffer.from(process.env.GITLAB_TOKEN_ENCRYPTION_KEY_BASE64 ?? "", "base64");

  constructor(private readonly db: DatabaseService) {
    try { this.baseUrl = new URL(process.env.GITLAB_BASE_URL ?? "https://gitlab.com"); }
    catch { throw new Error("GITLAB_BASE_URL must be a valid HTTPS URL"); }
    if (this.baseUrl.protocol !== "https:" || this.baseUrl.username || this.baseUrl.password ||
        this.baseUrl.search || this.baseUrl.hash || this.baseUrl.pathname !== "/") {
      throw new Error("GITLAB_BASE_URL must be an HTTPS origin without credentials, path, query or fragment");
    }
  }

  private configured(): void {
    let callback: URL;
    try { callback = new URL(this.callbackUrl); } catch { throw new ServiceUnavailableException("GitLab OAuth callback is not configured"); }
    if (!this.clientId || !this.clientSecret || this.stateSecret.length < 32 ||
        this.encryptionKey.length !== 32 ||
        (callback.protocol !== "https:" && !(callback.protocol === "http:" && callback.hostname === "localhost"))) {
      throw new ServiceUnavailableException("GitLab OAuth and token-encryption settings are not configured");
    }
  }
  private state(context: WorkspaceAuthContext): StatePayload & { signed: string } {
    const payload: StatePayload = {
      identityId: context.identityId, workspaceId: context.workspaceId,
      nonce: randomBytes(32).toString("base64url"), expiresAt: Date.now() + 10 * 60_000,
    };
    const encoded = Buffer.from(JSON.stringify(payload)).toString("base64url");
    return { ...payload, signed: encoded + "." + createHmac("sha256", this.stateSecret).update(encoded).digest("base64url") };
  }
  private verifyState(value: string): StatePayload {
    if (value.length > 2048) throw new BadRequestException("GitLab OAuth state is invalid");
    const [payload, signature, extra] = value.split(".");
    if (!payload || !signature || extra) throw new BadRequestException("GitLab OAuth state is invalid");
    const expected = createHmac("sha256", this.stateSecret).update(payload).digest();
    const actual = Buffer.from(signature, "base64url");
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) throw new BadRequestException("GitLab OAuth state signature is invalid");
    try {
      const parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as StatePayload;
      if (!parsed.identityId || !parsed.workspaceId || !parsed.nonce || parsed.expiresAt <= Date.now()) throw new Error("expired");
      return parsed;
    } catch { throw new BadRequestException("GitLab OAuth state is expired or invalid"); }
  }
  async getAuthorization(context: WorkspaceAuthContext): Promise<{ url: string; codeVerifier: string }> {
    this.configured();
    if (context.role !== "owner" && context.role !== "admin") throw new ForbiddenException("Workspace owner or admin access is required");
    const state = this.state(context);
    await this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      await run("DELETE FROM app.gitlab_oauth_states WHERE tenant_id=$1 AND (expires_at<=now() OR consumed_at<now()-interval '1 day')", [context.workspaceId]);
      await run("INSERT INTO app.gitlab_oauth_states (tenant_id,identity_id,nonce_hash,expires_at) VALUES ($1,$2,$3,to_timestamp($4/1000.0))",
        [context.workspaceId, context.identityId, createHash("sha256").update(state.nonce).digest(), state.expiresAt]);
    });
    const verifier = randomBytes(48).toString("base64url");
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    const url = new URL("/oauth/authorize", this.baseUrl);
    url.searchParams.set("client_id", this.clientId);
    url.searchParams.set("redirect_uri", this.callbackUrl);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("state", state.signed);
    url.searchParams.set("scope", "read_api read_user read_repository");
    url.searchParams.set("code_challenge", challenge);
    url.searchParams.set("code_challenge_method", "S256");
    return { url: url.toString(), codeVerifier: verifier };
  }

  async completeAuthorization(context: WorkspaceAuthContext, code: string, stateValue: string, verifier: string) {
    this.configured();
    if (context.role !== "owner" && context.role !== "admin") throw new ForbiddenException("Workspace owner or admin access is required");
    if (!code || code.length > 2048 || !/^[A-Za-z0-9_-]{43,128}$/.test(verifier)) throw new BadRequestException("GitLab OAuth callback is incomplete");
    const state = this.verifyState(stateValue);
    if (state.identityId !== context.identityId || state.workspaceId !== context.workspaceId) throw new ForbiddenException("GitLab OAuth was initiated from a different workspace");
    const nonceHash = createHash("sha256").update(state.nonce).digest();
    const consumed = await this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      const result = await run("UPDATE app.gitlab_oauth_states SET consumed_at=now() WHERE tenant_id=$1 AND identity_id=$2 AND nonce_hash=$3 AND consumed_at IS NULL AND expires_at>now() RETURNING nonce_hash",
        [context.workspaceId, context.identityId, nonceHash]);
      return result.rowCount === 1;
    });
    if (!consumed) throw new BadRequestException("GitLab OAuth state has expired or was already used");
    const token = await this.exchangeCode(code, verifier);
    const userResponse = await this.gitlabFetch("/api/v4/user", token.access_token);
    if (!userResponse.ok) throw new BadRequestException("GitLab could not verify the authorizing account");
    const user = await userResponse.json() as { id?: number; username?: string };
    if (!Number.isSafeInteger(user.id) || !user.username) throw new BadRequestException("GitLab returned an invalid user identity");
    await this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      await run(
        "INSERT INTO app.gitlab_connections (tenant_id,identity_id,gitlab_user_id,username,instance_url,access_token_cipher,refresh_token_cipher,token_expires_at,status) " +
        "VALUES ($1,$2,$3,$4,$5,$6,$7,now()+($8 * interval '1 second'),'active') " +
        "ON CONFLICT (tenant_id,gitlab_user_id) DO UPDATE SET identity_id=EXCLUDED.identity_id,username=EXCLUDED.username,instance_url=EXCLUDED.instance_url," +
        "access_token_cipher=EXCLUDED.access_token_cipher,refresh_token_cipher=EXCLUDED.refresh_token_cipher,token_expires_at=EXCLUDED.token_expires_at,status='active',updated_at=now()",
        [context.workspaceId, context.identityId, user.id, user.username, this.baseUrl.origin,
          encrypt(token.access_token, this.encryptionKey), encrypt(token.refresh_token, this.encryptionKey), token.expires_in],
      );
      await run("INSERT INTO app.audit_log (tenant_id,action,detail) VALUES ($1,'gitlab.connection.created',$2::jsonb)",
        [context.workspaceId, JSON.stringify({ gitlabUserId: user.id, username: user.username, instance: this.baseUrl.origin })]);
    });
    const synced = await this.refreshProjects(context);
    return { connected: true as const, username: user.username, projectCount: synced.projectCount, complete: synced.complete };
  }

  private async exchangeCode(code: string, verifier: string): Promise<TokenPayload> {
    const form = new URLSearchParams({
      client_id: this.clientId, client_secret: this.clientSecret, code, grant_type: "authorization_code",
      redirect_uri: this.callbackUrl, code_verifier: verifier,
    });
    const response = await fetch(new URL("/oauth/token", this.baseUrl), {
      method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
      body: form, signal: AbortSignal.timeout(15_000), redirect: "error",
    });
    if (!response.ok) throw new ServiceUnavailableException("GitLab token exchange failed");
    const token = await response.json() as TokenPayload;
    if (!token.access_token || !token.refresh_token || !Number.isFinite(token.expires_in) || token.expires_in <= 0) {
      throw new ServiceUnavailableException("GitLab returned an invalid OAuth token response");
    }
    return token;
  }

  private async gitlabFetch(path: string, accessToken: string): Promise<Response> {
    return fetch(new URL(path, this.baseUrl), {
      headers: { authorization: `Bearer ${accessToken}`, accept: "application/json" },
      signal: AbortSignal.timeout(15_000), redirect: "error",
    });
  }

  private async activeAccessToken(context: WorkspaceAuthContext): Promise<{ token: string; connectionId: string }> {
    this.configured();
    const resolved = await this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      // Serialize refresh-token rotation: GitLab invalidates the previous refresh token.
      const result = await run(
        "SELECT id,access_token_cipher,refresh_token_cipher,token_expires_at,status FROM app.gitlab_connections " +
        "WHERE tenant_id=$1 AND status='active' ORDER BY updated_at DESC LIMIT 1 FOR UPDATE",
        [context.workspaceId],
      );
      const connection = result.rows[0] as { id: string; access_token_cipher: Buffer; refresh_token_cipher: Buffer; token_expires_at: Date } | undefined;
      if (!connection) return null;
      if (new Date(connection.token_expires_at).getTime() > Date.now() + 120_000) {
        return { token: decrypt(connection.access_token_cipher, this.encryptionKey), connectionId: connection.id };
      }
      let refreshToken: string;
      try { refreshToken = decrypt(connection.refresh_token_cipher, this.encryptionKey); }
      catch {
        await run("UPDATE app.gitlab_connections SET status='reauthorization_required',updated_at=now() WHERE tenant_id=$1 AND id=$2", [context.workspaceId, connection.id]);
        return { reauthorizationRequired: true as const };
      }
      const form = new URLSearchParams({
        client_id: this.clientId, client_secret: this.clientSecret, grant_type: "refresh_token",
        refresh_token: refreshToken, redirect_uri: this.callbackUrl,
      });
      let response: Response;
      try {
        response = await fetch(new URL("/oauth/token", this.baseUrl), {
          method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
          body: form, signal: AbortSignal.timeout(15_000), redirect: "error",
        });
      } catch {
        throw new ServiceUnavailableException("GitLab token refresh could not reach the configured instance");
      }
      if (!response.ok) {
        await run("UPDATE app.gitlab_connections SET status='reauthorization_required',updated_at=now() WHERE tenant_id=$1 AND id=$2", [context.workspaceId, connection.id]);
        return { reauthorizationRequired: true as const };
      }
      const token = await response.json() as TokenPayload;
      if (!token.access_token || !token.refresh_token || !Number.isFinite(token.expires_in) || token.expires_in <= 0) {
        throw new ServiceUnavailableException("GitLab returned an invalid refreshed token");
      }
      await run(
        "UPDATE app.gitlab_connections SET access_token_cipher=$3,refresh_token_cipher=$4,token_expires_at=now()+($5 * interval '1 second'),updated_at=now() WHERE tenant_id=$1 AND id=$2",
        [context.workspaceId, connection.id, encrypt(token.access_token,this.encryptionKey), encrypt(token.refresh_token,this.encryptionKey), token.expires_in],
      );
      return { token: token.access_token, connectionId: connection.id };
    });
    if (!resolved) throw new ServiceUnavailableException("Connect GitLab before refreshing its project inventory");
    if ("reauthorizationRequired" in resolved) throw new ServiceUnavailableException("GitLab authorization expired; reconnect the integration");
    return resolved;
  }

  /**
   * Resolve a short-lived GitLab OAuth access token for a previously claimed,
   * tenant-scoped scan job. The plaintext token is returned only to the
   * authenticated scanner API response and is never stored in the queue.
   */
  async workerAccessToken(tenantId: string, connectionId: string): Promise<string> {
    this.configured();
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(tenantId) ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(connectionId)) {
      throw new ServiceUnavailableException("GitLab scan connection could not be resolved");
    }
    const resolved = await this.db.withTenant(tenantId, async (run) => {
      const result = await run(
        "SELECT id,instance_url,access_token_cipher,refresh_token_cipher,token_expires_at " +
        "FROM app.gitlab_connections WHERE tenant_id=$1 AND id=$2 AND status='active' FOR UPDATE",
        [tenantId, connectionId],
      );
      const connection = result.rows[0] as {
        id: string; instance_url: string; access_token_cipher: Buffer;
        refresh_token_cipher: Buffer; token_expires_at: Date;
      } | undefined;
      if (!connection || connection.instance_url !== this.baseUrl.origin) return null;
      if (new Date(connection.token_expires_at).getTime() > Date.now() + 120_000) {
        try { return { token: decrypt(connection.access_token_cipher, this.encryptionKey) }; }
        catch {
          await run("UPDATE app.gitlab_connections SET status='reauthorization_required',updated_at=now() WHERE tenant_id=$1 AND id=$2", [tenantId, connectionId]);
          return { reauthorizationRequired: true as const };
        }
      }
      let refreshToken: string;
      try { refreshToken = decrypt(connection.refresh_token_cipher, this.encryptionKey); }
      catch {
        await run("UPDATE app.gitlab_connections SET status='reauthorization_required',updated_at=now() WHERE tenant_id=$1 AND id=$2", [tenantId, connectionId]);
        return { reauthorizationRequired: true as const };
      }
      const form = new URLSearchParams({
        client_id: this.clientId, client_secret: this.clientSecret,
        grant_type: "refresh_token", refresh_token: refreshToken, redirect_uri: this.callbackUrl,
      });
      let response: Response;
      try {
        response = await fetch(new URL("/oauth/token", this.baseUrl), {
          method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
          body: form, signal: AbortSignal.timeout(15_000), redirect: "error",
        });
      } catch {
        throw new ServiceUnavailableException("GitLab token refresh could not reach the configured instance");
      }
      if (!response.ok) {
        await run("UPDATE app.gitlab_connections SET status='reauthorization_required',updated_at=now() WHERE tenant_id=$1 AND id=$2", [tenantId, connectionId]);
        return { reauthorizationRequired: true as const };
      }
      const token = await response.json() as TokenPayload;
      if (!token.access_token || !token.refresh_token || !Number.isFinite(token.expires_in) || token.expires_in <= 0) {
        throw new ServiceUnavailableException("GitLab returned an invalid refreshed token");
      }
      await run(
        "UPDATE app.gitlab_connections SET access_token_cipher=$3,refresh_token_cipher=$4," +
        "token_expires_at=now()+($5 * interval '1 second'),updated_at=now() WHERE tenant_id=$1 AND id=$2",
        [tenantId, connectionId, encrypt(token.access_token, this.encryptionKey),
          encrypt(token.refresh_token, this.encryptionKey), token.expires_in],
      );
      return { token: token.access_token };
    });
    if (!resolved) throw new ServiceUnavailableException("The GitLab connection for this scan is unavailable");
    if ("reauthorizationRequired" in resolved) {
      throw new ServiceUnavailableException("GitLab authorization expired; reconnect the integration");
    }
    return resolved.token;
  }

  async refreshProjects(context: WorkspaceAuthContext) {
    this.configured();
    if (context.role !== "owner" && context.role !== "admin") throw new ForbiddenException("Workspace owner or admin access is required");
    const auth = await this.activeAccessToken(context);
    let complete = false;
    let imported = 0;
    const seen: string[] = [];
    for (let page=1; page<=20; page++) {
      const response = await this.gitlabFetch(`/api/v4/projects?membership=true&per_page=100&page=${page}&order_by=id&sort=asc`, auth.token);
      if (!response.ok) throw new ServiceUnavailableException("GitLab project inventory request failed");
      const projects = await response.json() as unknown;
      if (!Array.isArray(projects) || projects.length > 100) throw new ServiceUnavailableException("GitLab returned an invalid project inventory page");
      for (const raw of projects) {
        const project = raw as GitLabProject;
        if (!safeProject(project, this.baseUrl.origin)) throw new ServiceUnavailableException("GitLab returned project metadata that failed validation");
        seen.push(String(project.id));
        await this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
          await run(
            "INSERT INTO app.gitlab_projects (tenant_id,connection_id,gitlab_project_id,name,path_with_namespace,web_url,http_url_to_repo,default_branch,visibility,archived,last_activity_at,disconnected_at,synced_at) " +
            "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NULL,now()) " +
            "ON CONFLICT (tenant_id,gitlab_project_id) DO UPDATE SET connection_id=EXCLUDED.connection_id,name=EXCLUDED.name,path_with_namespace=EXCLUDED.path_with_namespace,web_url=EXCLUDED.web_url,http_url_to_repo=EXCLUDED.http_url_to_repo,default_branch=EXCLUDED.default_branch,visibility=EXCLUDED.visibility,archived=EXCLUDED.archived,last_activity_at=EXCLUDED.last_activity_at,disconnected_at=NULL,synced_at=now(),updated_at=now()",
            [context.workspaceId, auth.connectionId, project.id, project.name, project.path_with_namespace, project.web_url, project.http_url_to_repo, project.default_branch, project.visibility, project.archived, project.last_activity_at],
          );
        });
        imported++;
      }
      const nextPage = response.headers.get("x-next-page");
      if (!nextPage) { complete = true; break; }
    }
    await this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      if (complete) {
        await run("UPDATE app.gitlab_projects SET disconnected_at=now(),updated_at=now() WHERE tenant_id=$1 AND connection_id=$2 AND disconnected_at IS NULL AND NOT (gitlab_project_id = ANY($3::bigint[]))",
          [context.workspaceId, auth.connectionId, seen]);
      }
      await run("INSERT INTO app.audit_log (tenant_id,action,detail) VALUES ($1,'gitlab.projects.refreshed',$2::jsonb)",
        [context.workspaceId, JSON.stringify({ connectionId: auth.connectionId, importedCount: imported, complete })]);
    });
    return { connectionCount: 1, projectCount: imported, complete };
  }

  async listProjects(context: WorkspaceAuthContext) {
    return this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      const result = await run("SELECT id,name,path_with_namespace,web_url,default_branch,visibility,archived,last_activity_at,synced_at,disconnected_at FROM app.gitlab_projects WHERE tenant_id=$1 ORDER BY path_with_namespace LIMIT 1000", [context.workspaceId]);
      return result.rows;
    });
  }
}
