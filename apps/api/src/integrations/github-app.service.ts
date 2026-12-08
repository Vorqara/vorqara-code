import { createSign, createHmac, createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { Injectable, BadRequestException, ForbiddenException, InternalServerErrorException, ServiceUnavailableException } from "@nestjs/common";
import { DatabaseService, WorkspaceContext } from "../database/database.service";
import { WorkspaceAuthContext } from "../auth/workspace-auth.guard";

type GithubInstallation = {
  id: number;
  account: { login: string; type: string } | null;
  permissions: Record<string, string>;
  suspended_at: string | null;
};
type GithubRepository = {
  id: number;
  name: string;
  full_name: string;
  html_url: string;
  private: boolean;
  visibility: "public" | "private" | "internal" | null;
  default_branch: string | null;
  archived: boolean;
  fork: boolean;
  owner: { login: string };
  pushed_at: string | null;
};

function isSafeGithubRepository(repository: GithubRepository): boolean {
  if (!repository || !Number.isSafeInteger(repository.id) || repository.id <= 0 ||
      !repository.owner?.login || !repository.name || !repository.full_name) return false;
  const fullName = `${repository.owner.login}/${repository.name}`;
  return repository.full_name === fullName &&
    /^[A-Za-z0-9_.-]+\\/[A-Za-z0-9_.-]+$/.test(fullName) &&
    repository.html_url === `https://github.com/${fullName}`;
}

@Injectable()
export class GithubAppService {
  private readonly appId: string;
  private readonly slug: string;
  private readonly privateKey: string;
  private readonly stateSecret: Buffer;
  private readonly oauthClientId: string;
  private readonly oauthClientSecret: string;
  private readonly oauthCallbackUrl: string;

  constructor(private readonly db: DatabaseService) {
    this.appId = process.env.GITHUB_APP_ID ?? "";
    this.slug = process.env.GITHUB_APP_SLUG ?? "";
    const encodedKey = process.env.GITHUB_APP_PRIVATE_KEY_BASE64 ?? "";
    const encodedStateSecret = process.env.GITHUB_APP_STATE_SECRET ?? "";
    this.privateKey = encodedKey ? Buffer.from(encodedKey, "base64").toString("utf8") : "";
    this.stateSecret = Buffer.from(encodedStateSecret, "base64");
    this.oauthClientId = process.env.GITHUB_APP_CLIENT_ID ?? "";
    this.oauthClientSecret = process.env.GITHUB_APP_CLIENT_SECRET ?? "";
    this.oauthCallbackUrl = process.env.GITHUB_APP_OAUTH_CALLBACK_URL ?? "";
  }

  private assertConfigured(): void {
    if (!/^\d+$/.test(this.appId) || !this.slug || !this.privateKey.includes("PRIVATE KEY") || this.stateSecret.length < 32) {
      throw new ServiceUnavailableException("GitHub App integration is not configured yet.");
    }
  }

  private assertOAuthConfigured(): void {
    this.assertConfigured();
    let callback: URL;
    try { callback = new URL(this.oauthCallbackUrl); } catch {
      throw new ServiceUnavailableException("GitHub App OAuth callback URL is not configured");
    }
    if (!this.oauthClientId || !this.oauthClientSecret ||
        (callback.protocol !== "https:" && !(callback.protocol === "http:" && callback.hostname === "localhost"))) {
      throw new ServiceUnavailableException("GitHub App OAuth credentials and an HTTPS callback URL must be configured");
    }
  }

  private createState(context: WorkspaceAuthContext): { state: string; nonce: string } {
    const nonce = randomBytes(32).toString("base64url");
    const payload = Buffer.from(JSON.stringify({
      identityId: context.identityId,
      workspaceId: context.workspaceId,
      expiresAt: Date.now() + 10 * 60 * 1000,
      nonce,
    })).toString("base64url");
    const signature = createHmac("sha256", this.stateSecret).update(payload).digest("base64url");
    return { state: payload + "." + signature, nonce };
  }

  private verifyState(state: string): { identityId: string; workspaceId: string; expiresAt: number; nonce: string } {
    this.assertConfigured();
    if (state.length > 2048) throw new BadRequestException("Invalid GitHub setup state");
    const parts = state.split(".");
    if (parts.length !== 2 || !parts[0] || !parts[1]) throw new BadRequestException("Invalid GitHub setup state");
    const expected = createHmac("sha256", this.stateSecret).update(parts[0]).digest();
    let supplied: Buffer;
    try { supplied = Buffer.from(parts[1], "base64url"); } catch { throw new BadRequestException("Invalid GitHub setup state"); }
    if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) {
      throw new BadRequestException("Invalid GitHub setup state");
    }
    try {
      const value = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")) as {
        identityId?: unknown; workspaceId?: unknown; expiresAt?: unknown; nonce?: unknown;
      };
      if (typeof value.identityId !== "string" || typeof value.workspaceId !== "string" ||
          typeof value.expiresAt !== "number" || value.expiresAt <= Date.now() ||
          typeof value.nonce !== "string" || value.nonce.length < 16) {
        throw new Error("invalid");
      }
      return { identityId: value.identityId, workspaceId: value.workspaceId, expiresAt: value.expiresAt, nonce: value.nonce };
    } catch { throw new BadRequestException("GitHub setup state is invalid or expired"); }
  }

  async getInstallUrl(context: WorkspaceAuthContext): Promise<{ url: string }> {
    this.assertOAuthConfigured();
    if (context.role !== "owner" && context.role !== "admin") throw new ForbiddenException("Workspace owner or admin access is required");
    const created = this.createState(context);
    await this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      await run(
        `DELETE FROM app.github_setup_states
         WHERE tenant_id = $1 AND (expires_at <= now() OR consumed_at < now() - make_interval(days => 1))`,
        [context.workspaceId],
      );
      await run(
        `INSERT INTO app.github_setup_states (tenant_id, identity_id, nonce_hash, expires_at)
         VALUES ($1, $2, $3, now() + make_interval(mins => 10))`,
        [context.workspaceId, context.identityId, createHash("sha256").update(created.nonce).digest()],
      );
    });
    return { url: `https://github.com/apps/${encodeURIComponent(this.slug)}/installations/new?state=${encodeURIComponent(created.state)}` };
  }

  async beginInstallationAuthorization(context: WorkspaceAuthContext, input: {
    installationId: string; setupAction: string; setupState: string;
  }): Promise<{ url: string; codeVerifier: string }> {
    this.assertOAuthConfigured();
    if (context.role !== "owner" && context.role !== "admin") {
      throw new ForbiddenException("Workspace owner or admin access is required");
    }
    if (!/^\d{1,18}$/.test(input.installationId) || BigInt(input.installationId) <= 0n ||
        (input.setupAction !== "install" && input.setupAction !== "update")) {
      throw new BadRequestException("GitHub installation details are invalid");
    }
    const setup = this.verifyState(input.setupState);
    if (setup.identityId !== context.identityId || setup.workspaceId !== context.workspaceId) {
      throw new ForbiddenException("GitHub setup was started from a different account or workspace");
    }
    const pending = await this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      const result = await run(
        `SELECT 1 FROM app.github_setup_states
         WHERE tenant_id = $1 AND identity_id = $2 AND nonce_hash = $3
           AND expires_at > now() AND consumed_at IS NULL`,
        [context.workspaceId, context.identityId, createHash("sha256").update(setup.nonce).digest()],
      );
      return result.rowCount === 1;
    });
    if (!pending) throw new BadRequestException("GitHub setup state has expired or has already been used");

    const codeVerifier = randomBytes(32).toString("base64url");
    const codeChallenge = createHash("sha256").update(codeVerifier).digest("base64url");
    const oauthPayload = Buffer.from(JSON.stringify({
      identityId: context.identityId,
      workspaceId: context.workspaceId,
      installationId: input.installationId,
      setupAction: input.setupAction,
      setupState: input.setupState,
      expiresAt: Date.now() + 10 * 60 * 1000,
    })).toString("base64url");
    const oauthSignature = createHmac("sha256", this.stateSecret).update(oauthPayload).digest("base64url");
    const oauthState = oauthPayload + "." + oauthSignature;
    const authorize = new URL("https://github.com/login/oauth/authorize");
    authorize.searchParams.set("client_id", this.oauthClientId);
    authorize.searchParams.set("redirect_uri", this.oauthCallbackUrl);
    authorize.searchParams.set("state", oauthState);
    authorize.searchParams.set("code_challenge", codeChallenge);
    authorize.searchParams.set("code_challenge_method", "S256");
    authorize.searchParams.set("allow_signup", "false");
    return { url: authorize.toString(), codeVerifier };
  }

  async completeInstallationAuthorization(context: WorkspaceAuthContext, input: {
    code: string; state: string; codeVerifier: string;
  }): Promise<{ connected: true; account: string; repositoryCount: number }> {
    this.assertOAuthConfigured();
    if (context.role !== "owner" && context.role !== "admin") {
      throw new ForbiddenException("Workspace owner or admin access is required");
    }
    if (!input.code || input.code.length > 2048 || !input.state || input.state.length > 4096 ||
        !/^[A-Za-z0-9_-]{40,60}$/.test(input.codeVerifier)) {
      throw new BadRequestException("GitHub authorization response is invalid");
    }
    const parts = input.state.split(".");
    if (parts.length !== 2 || !parts[0] || !parts[1]) throw new BadRequestException("Invalid GitHub authorization state");
    const expected = createHmac("sha256", this.stateSecret).update(parts[0]).digest();
    const supplied = Buffer.from(parts[1], "base64url");
    if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) {
      throw new BadRequestException("GitHub authorization state is invalid");
    }
    let oauth: {
      identityId?: unknown; workspaceId?: unknown; installationId?: unknown;
      setupAction?: unknown; setupState?: unknown; expiresAt?: unknown;
    };
    try {
      oauth = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    } catch { throw new BadRequestException("GitHub authorization state is invalid"); }
    if (oauth.identityId !== context.identityId || oauth.workspaceId !== context.workspaceId ||
        typeof oauth.installationId !== "string" || !/^\d{1,18}$/.test(oauth.installationId) ||
        (oauth.setupAction !== "install" && oauth.setupAction !== "update") ||
        typeof oauth.setupState !== "string" || typeof oauth.expiresAt !== "number" ||
        oauth.expiresAt <= Date.now()) {
      throw new ForbiddenException("GitHub authorization state is expired or belongs to a different workspace");
    }

    const tokenResponse = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: this.oauthClientId,
        client_secret: this.oauthClientSecret,
        code: input.code,
        redirect_uri: this.oauthCallbackUrl,
        code_verifier: input.codeVerifier,
      }),
      signal: AbortSignal.timeout(15000),
    });
    if (!tokenResponse.ok) throw new ServiceUnavailableException("GitHub authorization could not be completed");
    const tokenData = await tokenResponse.json() as { access_token?: unknown; error?: unknown };
    if (typeof tokenData.access_token !== "string" || !tokenData.access_token.startsWith("ghu_")) {
      throw new ForbiddenException("GitHub did not issue a valid user authorization token");
    }
    const userToken = tokenData.access_token;
    const actor = await this.github<{ id: number; login: string }>("https://api.github.com/user", userToken);
    if (!Number.isSafeInteger(actor.id) || actor.id <= 0 || !actor.login || actor.login.length > 255) {
      throw new ForbiddenException("GitHub user identity could not be verified");
    }

    let installationAccessible = false;
    let checkedAllInstallations = false;
    for (let page = 1; page <= 20; page++) {
      const result = await this.github<{ total_count: number; installations: Array<{ id: number }> }>(
        `https://api.github.com/user/installations?per_page=100&page=${page}`, userToken,
      );
      if ((result.installations ?? []).some((item) => String(item.id) === oauth.installationId)) {
        installationAccessible = true;
        break;
      }
      if ((result.installations ?? []).length < 100 || (result.installations ?? []).length >= result.total_count) {
        checkedAllInstallations = true;
        break;
      }
    }
    if (!installationAccessible) {
      if (!checkedAllInstallations) {
        throw new ServiceUnavailableException("GitHub installation ownership could not be fully verified; please retry");
      }
      throw new ForbiddenException("The authorizing GitHub user does not have access to this installation");
    }

    return this.completeInstallation(context, {
      installationId: oauth.installationId,
      setupAction: oauth.setupAction,
      state: oauth.setupState,
      githubActor: { id: actor.id, login: actor.login },
    });
  }

  private createAppJwt(): string {
    const now = Math.floor(Date.now() / 1000);
    const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
    const payload = Buffer.from(JSON.stringify({ iat: now - 30, exp: now + 8 * 60, iss: this.appId })).toString("base64url");
    const unsigned = header + "." + payload;
    const signer = createSign("RSA-SHA256");
    signer.update(unsigned);
    signer.end();
    return unsigned + "." + signer.sign(this.privateKey).toString("base64url");
  }

  async createInstallationAccessToken(installationId: string): Promise<string> {
    this.assertConfigured();
    if (!/^\d{1,18}$/.test(installationId) || BigInt(installationId) <= 0n) {
      throw new BadRequestException("Invalid GitHub installation ID");
    }
    const response = await this.github<{ token: string; expires_at: string }>(
      `https://api.github.com/app/installations/${installationId}/access_tokens`,
      this.createAppJwt(),
      "POST",
    );
    if (!response.token || !response.expires_at ||
        new Date(response.expires_at).getTime() <= Date.now()) {
      throw new ServiceUnavailableException("GitHub did not issue a valid temporary installation token");
    }
    return response.token;
  }

  private async github<T>(url: string, token: string, method = "GET"): Promise<T> {
    const response = await fetch(url, {
      method,
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${token}`,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "Vorqara-Code",
        ...(method === "POST" ? { "Content-Type": "application/json" } : {}),
      },
      signal: AbortSignal.timeout(15000),
    });
    if (!response.ok) {
      // Never include upstream response bodies or credentials in logs/errors.
      if (response.status === 401 || response.status === 403 || response.status === 404) {
        throw new ForbiddenException("GitHub denied access to this installation. Check the GitHub App permissions.");
      }
      throw new ServiceUnavailableException("GitHub could not complete the request. Please retry.");
    }
    return await response.json() as T;
  }

  async completeInstallation(context: WorkspaceAuthContext, input: {
    installationId: string; setupAction: string; state: string;
    githubActor: { id: number; login: string };
  }): Promise<{ connected: true; account: string; repositoryCount: number }> {
    this.assertConfigured();
    if (context.role !== "owner" && context.role !== "admin") throw new ForbiddenException("Workspace owner or admin access is required");
    if (!/^\d{1,18}$/.test(input.installationId) || BigInt(input.installationId) <= 0n) {
      throw new BadRequestException("Invalid GitHub installation ID");
    }
    if (input.setupAction !== "install" && input.setupAction !== "update") {
      throw new BadRequestException("GitHub installation was not completed");
    }
    const state = this.verifyState(input.state);
    if (state.identityId !== context.identityId || state.workspaceId !== context.workspaceId) {
      throw new ForbiddenException("GitHub setup was started from a different account or workspace");
    }
    const consumed = await this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      const result = await run(
        `UPDATE app.github_setup_states SET consumed_at = now()
         WHERE tenant_id = $1 AND identity_id = $2 AND nonce_hash = $3
           AND expires_at > now() AND consumed_at IS NULL
         RETURNING nonce_hash`,
        [context.workspaceId, context.identityId, createHash("sha256").update(state.nonce).digest()],
      );
      return result.rowCount === 1;
    });
    if (!consumed) throw new BadRequestException("GitHub setup state has expired or has already been used");

    const jwt = this.createAppJwt();
    const installation = await this.github<GithubInstallation>(
      `https://api.github.com/app/installations/${input.installationId}`, jwt,
    );
    if (String(installation.id) !== input.installationId || !installation.account?.login ||
        !["User", "Organization", "Enterprise"].includes(installation.account.type)) {
      throw new ForbiddenException("GitHub installation details could not be verified");
    }
    const verifiedAccount = installation.account;
    const permissions = installation.permissions ?? {};
    if (installation.suspended_at || permissions.metadata !== "read" || permissions.contents !== "read" ||
        Object.values(permissions).some((permission) => permission !== "read")) {
      throw new ForbiddenException("Vorqara Code requires an active GitHub App installation with read-only permissions");
    }
    const tokenResponse = await this.github<{ token: string; expires_at: string }>(
      `https://api.github.com/app/installations/${input.installationId}/access_tokens`, jwt, "POST",
    );
    if (!tokenResponse.token || !tokenResponse.expires_at ||
        new Date(tokenResponse.expires_at).getTime() <= Date.now()) {
      throw new ServiceUnavailableException("GitHub did not issue a valid temporary installation token");
    }

    const repositories: GithubRepository[] = [];
    let inventoryComplete = false;
    for (let page = 1; page <= 20; page++) {
      const result = await this.github<{ repositories: GithubRepository[]; total_count: number }>(
        `https://api.github.com/installation/repositories?per_page=100&page=${page}`,
        tokenResponse.token,
      );
      repositories.push(...(result.repositories ?? []));
      if (repositories.length >= result.total_count || (result.repositories ?? []).length < 100) {
        inventoryComplete = true;
        break;
      }
    }

    const account = verifiedAccount.login;
    const accountType = verifiedAccount.type;
    await this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      await run(
        `INSERT INTO app.github_installations
          (tenant_id, installation_id, account_login, account_type, permissions, suspended_at, connected_by, updated_at)
         VALUES ($1, $2::bigint, $3, $4, $5::jsonb, $6, $7, now())
         ON CONFLICT (tenant_id, installation_id) DO UPDATE SET
           account_login = EXCLUDED.account_login, account_type = EXCLUDED.account_type,
           permissions = EXCLUDED.permissions, suspended_at = EXCLUDED.suspended_at,
           connected_by = EXCLUDED.connected_by, updated_at = now()`,
        [context.workspaceId, input.installationId, account, accountType,
          JSON.stringify(installation.permissions ?? {}), installation.suspended_at, context.identityId],
      );

      const seen = new Set<string>();
      for (const repository of repositories) {
        if (!isSafeGithubRepository(repository)) continue;
        const repositoryId = String(repository.id);
        seen.add(repositoryId);
        const remoteUrl = `https://github.com/${repository.full_name}.git`;
        const localRepository = await run(
          `INSERT INTO app.repositories (tenant_id, name, remote_url)
           VALUES ($1, $2, $3)
           ON CONFLICT (tenant_id, remote_url) DO UPDATE SET name = EXCLUDED.name
           RETURNING id`,
          [context.workspaceId, repository.full_name, remoteUrl],
        );
        const scanRepositoryId = localRepository.rows[0]?.id;
        if (typeof scanRepositoryId !== "string") {
          throw new InternalServerErrorException("Repository inventory could not be linked to the scan catalogue");
        }
        await run(
          `INSERT INTO app.github_repositories
            (tenant_id, installation_id, github_repository_id, scan_repository_id,
             owner_login, name, full_name, html_url, default_branch, visibility,
             archived, fork, pushed_at, synced_at, disconnected_at, updated_at)
           VALUES ($1, $2::bigint, $3::bigint, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, now(), NULL, now())
           ON CONFLICT (tenant_id, github_repository_id) DO UPDATE SET
             installation_id = EXCLUDED.installation_id, scan_repository_id = EXCLUDED.scan_repository_id,
             owner_login = EXCLUDED.owner_login, name = EXCLUDED.name, full_name = EXCLUDED.full_name,
             html_url = EXCLUDED.html_url, default_branch = EXCLUDED.default_branch,
             visibility = EXCLUDED.visibility, archived = EXCLUDED.archived, fork = EXCLUDED.fork,
             pushed_at = EXCLUDED.pushed_at, synced_at = now(), disconnected_at = NULL, updated_at = now()`,
          [context.workspaceId, input.installationId, repositoryId, scanRepositoryId,
            repository.owner.login, repository.name, repository.full_name, repository.html_url,
            repository.default_branch || "main", repository.visibility || (repository.private ? "private" : "public"),
            repository.archived, repository.fork, repository.pushed_at],
        );
      }

      // Repositories removed from this installation are disconnected, never deleted.
      if (inventoryComplete) {
        await run(
          `UPDATE app.github_repositories SET disconnected_at = now(), updated_at = now()
           WHERE tenant_id = $1 AND installation_id = $2::bigint AND disconnected_at IS NULL
             AND NOT (github_repository_id = ANY($3::bigint[]))`,
          [context.workspaceId, input.installationId, Array.from(seen)],
        );
      }
      await run(
        `INSERT INTO app.audit_log (tenant_id, actor_id, action, detail)
         VALUES ($1, $2, 'github.installation.connected',
           jsonb_build_object('installation_id', $3::text, 'account', $4, 'repository_count', $5,
             'github_actor_id', $6, 'github_actor_login', $7))`,
        [context.workspaceId, context.identityId, input.installationId, account, seen.size,
          input.githubActor.id, input.githubActor.login],
      );
    });

    return { connected: true, account, repositoryCount: repositories.length };
  }

  async handleWebhook(input: {
    deliveryId: string; eventName: string; action: string; installationId: string;
    senderLogin?: string; payloadSha256: string; removedRepositoryIds?: string[];
    installation?: { account?: { login?: string; type?: string } | null; permissions?: Record<string, string>; suspended_at?: string | null };
  }): Promise<{ accepted: true; matched: boolean; duplicate?: boolean }> {
    const tenantId = await this.db.resolveGithubInstallationTenant(input.installationId);
    if (!tenantId) return { accepted: true, matched: false };
    return this.db.withTenant(tenantId, async (run) => {
      const delivery = await run(
        `INSERT INTO app.github_webhook_deliveries
          (tenant_id, delivery_id, event_name, action, installation_id, sender_login, payload_sha256)
         VALUES ($1, $2, $3, $4, $5::bigint, $6, $7)
         ON CONFLICT (tenant_id, delivery_id) DO NOTHING
         RETURNING id`,
        [tenantId, input.deliveryId, input.eventName, input.action, input.installationId,
          input.senderLogin ?? null, Buffer.from(input.payloadSha256, "hex")],
      );
      if (delivery.rowCount !== 1) return { accepted: true, matched: true, duplicate: true };

      if (input.eventName === "installation") {
        const account = input.installation?.account;
        const suspended = input.action === "suspend" || input.action === "deleted";
        const unsuspended = input.action === "unsuspend";
        await run(
          `UPDATE app.github_installations
           SET account_login = COALESCE($3, account_login),
               account_type = COALESCE($4, account_type),
               permissions = CASE WHEN $5::jsonb IS NULL THEN permissions ELSE $5::jsonb END,
               suspended_at = CASE
                 WHEN $6::boolean THEN COALESCE($7::timestamptz, now())
                 WHEN $8::boolean THEN NULL
                 ELSE suspended_at
               END,
               updated_at = now()
           WHERE tenant_id = $1 AND installation_id = $2::bigint`,
          [tenantId, input.installationId, account?.login ?? null, account?.type ?? null,
            input.installation?.permissions ? JSON.stringify(input.installation.permissions) : null,
            suspended, input.installation?.suspended_at ?? null, unsuspended],
        );
        if (suspended) {
          await run(
            `UPDATE app.github_repositories SET disconnected_at = now(), updated_at = now()
             WHERE tenant_id = $1 AND installation_id = $2::bigint AND disconnected_at IS NULL`,
            [tenantId, input.installationId],
          );
          await run(
            `UPDATE app.scan_jobs j
             SET status = 'failed', worker_id = NULL, lease_expires_at = NULL,
                 finished_at = now(), error_code = 'github_installation_unavailable'
             FROM app.github_repositories gr
             WHERE gr.tenant_id = j.tenant_id AND gr.id = j.github_repository_id
               AND j.tenant_id = $1 AND gr.installation_id = $2::bigint
               AND j.status IN ('queued', 'running')`,
            [tenantId, input.installationId],
          );
        }
      } else if (input.eventName === "installation_repositories" && input.removedRepositoryIds?.length) {
        await run(
          `UPDATE app.github_repositories SET disconnected_at = now(), updated_at = now()
           WHERE tenant_id = $1 AND installation_id = $2::bigint
             AND github_repository_id = ANY($3::bigint[]) AND disconnected_at IS NULL`,
          [tenantId, input.installationId, input.removedRepositoryIds],
        );
        await run(
          `UPDATE app.scan_jobs j
           SET status = 'failed', worker_id = NULL, lease_expires_at = NULL,
               finished_at = now(), error_code = 'github_repository_unavailable'
           FROM app.github_repositories gr
           WHERE gr.tenant_id = j.tenant_id AND gr.id = j.github_repository_id
             AND j.tenant_id = $1 AND gr.installation_id = $2::bigint
             AND gr.github_repository_id = ANY($3::bigint[])
             AND j.status IN ('queued', 'running')`,
          [tenantId, input.installationId, input.removedRepositoryIds],
        );
      }

      await run(
        `INSERT INTO app.audit_log (tenant_id, actor_id, action, detail)
         VALUES ($1, NULL, 'github.webhook.processed',
           jsonb_build_object('delivery_id', $2, 'event', $3, 'action', $4,
             'installation_id', $5::text, 'sender', $6))`,
        [tenantId, input.deliveryId, input.eventName, input.action, input.installationId, input.senderLogin ?? null],
      );
      return { accepted: true, matched: true };
    });
  }

  async refreshRepositories(context: WorkspaceAuthContext): Promise<{
    installationCount: number; repositoryCount: number; complete: boolean;
  }> {
    this.assertConfigured();
    if (context.role !== "owner" && context.role !== "admin") {
      throw new ForbiddenException("Workspace owner or admin access is required");
    }

    const installations = await this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      const result = await run("SELECT * FROM app.list_github_installations_for_workspace()");
      return result.rows as Array<{
        installation_id: string | number; account_login: string; account_type: string;
        suspended_at: Date | string | null;
      }>;
    });
    if (installations.length === 0) {
      throw new BadRequestException("No GitHub App installations are connected to this workspace");
    }

    let repositoryCount = 0;
    let allInventoriesComplete = true;
    for (const saved of installations) {
      const installationId = String(saved.installation_id);
      if (saved.suspended_at) {
        allInventoriesComplete = false;
        continue;
      }

      const jwt = this.createAppJwt();
      const installation = await this.github<GithubInstallation>(
        `https://api.github.com/app/installations/${installationId}`, jwt,
      );
      if (String(installation.id) !== installationId || !installation.account?.login ||
          installation.account.login.toLowerCase() !== saved.account_login.toLowerCase() ||
          installation.account.type !== saved.account_type) {
        throw new ForbiddenException("GitHub installation identity no longer matches the connected workspace record");
      }
      const permissions = installation.permissions ?? {};
      if (installation.suspended_at || permissions.metadata !== "read" || permissions.contents !== "read" ||
          Object.values(permissions).some((permission) => permission !== "read")) {
        throw new ForbiddenException("GitHub installation is suspended or no longer has the required read-only permissions");
      }

      const tokenResponse = await this.github<{ token: string; expires_at: string }>(
        `https://api.github.com/app/installations/${installationId}/access_tokens`, jwt, "POST",
      );
      if (!tokenResponse.token || !tokenResponse.expires_at ||
          new Date(tokenResponse.expires_at).getTime() <= Date.now()) {
        throw new ServiceUnavailableException("GitHub did not issue a valid temporary installation token");
      }

      const repositories: GithubRepository[] = [];
      let inventoryComplete = false;
      for (let page = 1; page <= 20; page++) {
        const result = await this.github<{ repositories: GithubRepository[]; total_count: number }>(
          `https://api.github.com/installation/repositories?per_page=100&page=${page}`,
          tokenResponse.token,
        );
        repositories.push(...(result.repositories ?? []));
        if (repositories.length >= result.total_count || (result.repositories ?? []).length < 100) {
          inventoryComplete = true;
          break;
        }
      }
      if (!inventoryComplete) allInventoriesComplete = false;

      const seen = new Set<string>();
      await this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
        for (const repository of repositories) {
          if (!isSafeGithubRepository(repository)) continue;
          const githubRepositoryId = String(repository.id);
          seen.add(githubRepositoryId);
          const remoteUrl = `https://github.com/${repository.full_name}.git`;
          const localRepository = await run(
            `INSERT INTO app.repositories (tenant_id, name, remote_url)
             VALUES ($1, $2, $3)
             ON CONFLICT (tenant_id, remote_url) DO UPDATE SET name = EXCLUDED.name
             RETURNING id`,
            [context.workspaceId, repository.full_name, remoteUrl],
          );
          const scanRepositoryId = localRepository.rows[0]?.id;
          if (typeof scanRepositoryId !== "string") {
            throw new InternalServerErrorException("Repository inventory could not be linked to the scan catalogue");
          }
          await run(
            `INSERT INTO app.github_repositories
              (tenant_id, installation_id, github_repository_id, scan_repository_id,
               owner_login, name, full_name, html_url, default_branch, visibility,
               archived, fork, pushed_at, synced_at, disconnected_at, updated_at)
             VALUES ($1, $2::bigint, $3::bigint, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, now(), NULL, now())
             ON CONFLICT (tenant_id, github_repository_id) DO UPDATE SET
               installation_id = EXCLUDED.installation_id, scan_repository_id = EXCLUDED.scan_repository_id,
               owner_login = EXCLUDED.owner_login, name = EXCLUDED.name, full_name = EXCLUDED.full_name,
               html_url = EXCLUDED.html_url, default_branch = EXCLUDED.default_branch,
               visibility = EXCLUDED.visibility, archived = EXCLUDED.archived, fork = EXCLUDED.fork,
               pushed_at = EXCLUDED.pushed_at, synced_at = now(), disconnected_at = NULL, updated_at = now()`,
            [context.workspaceId, installationId, githubRepositoryId, scanRepositoryId,
              repository.owner.login, repository.name, repository.full_name, repository.html_url,
              repository.default_branch || "main",
              repository.visibility || (repository.private ? "private" : "public"),
              repository.archived, repository.fork, repository.pushed_at],
          );
        }
        if (inventoryComplete) {
          await run(
            `UPDATE app.github_repositories SET disconnected_at = now(), updated_at = now()
             WHERE tenant_id = $1 AND installation_id = $2::bigint AND disconnected_at IS NULL
               AND NOT (github_repository_id = ANY($3::bigint[]))`,
            [context.workspaceId, installationId, Array.from(seen)],
          );
        }
        await run(
          `INSERT INTO app.audit_log (tenant_id, actor_id, action, detail)
           VALUES ($1, $2, 'github.repositories.refreshed',
             jsonb_build_object('installation_id', $3::text, 'repository_count', $4,
               'inventory_complete', $5))`,
          [context.workspaceId, context.identityId, installationId, seen.size, inventoryComplete],
        );
      });
      repositoryCount += seen.size;
    }

    return { installationCount: installations.length, repositoryCount, complete: allInventoriesComplete };
  }

  async listRepositories(context: WorkspaceAuthContext): Promise<Array<{
    id: string; fullName: string; htmlUrl: string; defaultBranch: string;
    visibility: string; archived: boolean; disconnectedAt: Date | null; syncedAt: Date;
  }>> {
    return this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      const result = await run(
        `SELECT id, full_name, html_url, default_branch, visibility, archived, disconnected_at, synced_at
         FROM app.github_repositories WHERE tenant_id = $1
         ORDER BY disconnected_at NULLS FIRST, full_name ASC`,
        [context.workspaceId],
      );
      return result.rows.map((row) => ({
        id: String(row.id), fullName: String(row.full_name), htmlUrl: String(row.html_url),
        defaultBranch: String(row.default_branch), visibility: String(row.visibility),
        archived: row.archived === true, disconnectedAt: row.disconnected_at as Date | null,
        syncedAt: row.synced_at as Date,
      }));
    });
  }
}
