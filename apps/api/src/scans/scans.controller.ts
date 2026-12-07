import { Body, Controller, Get, Post, BadRequestException, UseGuards } from "@nestjs/common";
import { CurrentWorkspace } from "../auth/current-workspace.decorator";
import { WorkspaceAuthContext, WorkspaceAuthGuard } from "../auth/workspace-auth.guard";
import { ScanQueueService } from "./scan-queue.service";

@Controller("api/scans")
@UseGuards(WorkspaceAuthGuard)
export class ScansController {
  constructor(private readonly scans: ScanQueueService) {}

  @Post()
  create(@CurrentWorkspace() context: WorkspaceAuthContext, @Body() body: unknown) {
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      throw new BadRequestException("A scan request body is required");
    }
    const value = body as Record<string, unknown>;
    if (typeof value.githubRepositoryId !== "string" ||
        (value.requestedRef !== undefined && typeof value.requestedRef !== "string")) {
      throw new BadRequestException("Repository ID and optional requested ref are required");
    }
    return this.scans.create(context, {
      githubRepositoryId: value.githubRepositoryId,
      requestedRef: value.requestedRef as string | undefined,
    });
  }

  @Get()
  list(@CurrentWorkspace() context: WorkspaceAuthContext) {
    return this.scans.list(context);
  }
}
