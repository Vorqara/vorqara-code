import {
  BadRequestException, Controller, Get, HttpCode, Post, Query, Req, Res, UseGuards,
} from "@nestjs/common";
import type { Request, Response } from "express";
import { CurrentWorkspace } from "../auth/current-workspace.decorator";
import { WorkspaceAuthGuard, WorkspaceAuthContext } from "../auth/workspace-auth.guard";
import { GithubAppService } from "./github-app.service";

const GITHUB_PKCE_COOKIE = "vorqara_github_pkce";

function readPkceVerifier(request: Request): string | null {
  const header = request.headers.cookie;
  if (!header) return null;
  const matches = header.split(";").map((part) => part.trim())
    .filter((part) => part.startsWith(GITHUB_PKCE_COOKIE + "="));
  if (matches.length !== 1) return null;
  const value = matches[0]?.slice(GITHUB_PKCE_COOKIE.length + 1);
  return value && /^[A-Za-z0-9_-]{40,60}$/.test(value) ? value : null;
}

@Controller("api/integrations/github")
@UseGuards(WorkspaceAuthGuard)
export class GithubIntegrationController {
  constructor(private readonly github: GithubAppService) {}

  @Get("install-url")
  getInstallUrl(@CurrentWorkspace() context: WorkspaceAuthContext) {
    return this.github.getInstallUrl(context);
  }

  @Get("callback")
  async callback(
    @CurrentWorkspace() context: WorkspaceAuthContext,
    @Query("installation_id") installationId: string | undefined,
    @Query("setup_action") setupAction: string | undefined,
    @Query("state") state: string | undefined,
    @Res() response: Response,
  ): Promise<void> {
    if (!installationId || !setupAction || !state) {
      throw new BadRequestException("GitHub did not return the required installation details");
    }
    const authorization = await this.github.beginInstallationAuthorization(context, {
      installationId, setupAction, setupState: state,
    });
    response.cookie(GITHUB_PKCE_COOKIE, authorization.codeVerifier, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      path: "/api/integrations/github/oauth/callback",
      maxAge: 10 * 60 * 1000,
    });
    response.redirect(303, authorization.url);
  }

  @Get("oauth/callback")
  async oauthCallback(
    @CurrentWorkspace() context: WorkspaceAuthContext,
    @Query("code") code: string | undefined,
    @Query("state") state: string | undefined,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const codeVerifier = readPkceVerifier(request);
    let result: { connected: true; account: string; repositoryCount: number };
    let frontendOrigin: string;
    try {
      if (!code || !state || !codeVerifier) {
        throw new BadRequestException("GitHub authorization response is incomplete or expired");
      }
      const configuredOrigins = process.env.API_ALLOWED_ORIGINS ?? "";
      frontendOrigin = configuredOrigins.split(",").map((value) => value.trim()).filter(Boolean)[0] ?? "";
      if (!frontendOrigin) throw new BadRequestException("The frontend redirect origin is not configured");
      result = await this.github.completeInstallationAuthorization(context, {
        code, state, codeVerifier,
      });
    } finally {
      response.clearCookie(GITHUB_PKCE_COOKIE, {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "lax",
        path: "/api/integrations/github/oauth/callback",
      });
    }
    const destination = new URL("/", frontendOrigin);
    destination.searchParams.set("github", "connected");
    destination.searchParams.set("repositories", String(result.repositoryCount));
    response.redirect(303, destination.toString());
  }

  @Post("repositories/refresh")
  @HttpCode(200)
  refreshRepositories(@CurrentWorkspace() context: WorkspaceAuthContext) {
    return this.github.refreshRepositories(context);
  }

  @Get("repositories")
  listRepositories(@CurrentWorkspace() context: WorkspaceAuthContext) {
    return this.github.listRepositories(context);
  }
}
