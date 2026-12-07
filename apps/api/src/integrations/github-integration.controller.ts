import { Controller, Get, Query, UseGuards, BadRequestException } from "@nestjs/common";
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
    @Query("installation_id") installationId?: string,
    @Query("setup_action") setupAction?: string,
    @Query("state") state?: string,
  ) {
    if (!installationId || !setupAction || !state) {
      throw new BadRequestException("GitHub did not return the required installation details");
    }
    return this.github.completeInstallation(context, {
      installationId, setupAction, state,
    });
  }

  @Get("repositories")
  listRepositories(@CurrentWorkspace() context: WorkspaceAuthContext) {
    return this.github.listRepositories(context);
  }
}
