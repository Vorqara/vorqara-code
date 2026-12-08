import {
  BadRequestException, Controller, Get, HttpCode, Post, Query, Res, UseGuards,
} from "@nestjs/common";
import type { Response } from "express";
import { CurrentWorkspace } from "../auth/current-workspace.decorator";
import { WorkspaceAuthGuard, WorkspaceAuthContext } from "../auth/workspace-auth.guard";
import { GithubAppService } from "./github-app.service";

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
    const result = await this.github.completeInstallation(context, {
      installationId, setupAction, state,
    });
    const configuredOrigins = process.env.API_ALLOWED_ORIGINS ?? "";
    const frontendOrigin = configuredOrigins.split(",").map((value) => value.trim()).filter(Boolean)[0];
    if (!frontendOrigin) throw new BadRequestException("The frontend redirect origin is not configured");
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
