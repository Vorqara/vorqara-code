import { Body, Controller, Get, Post, Patch, Put, Param, BadRequestException, UseGuards } from "@nestjs/common";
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

  @Post(":jobId/rescan")
  rescan(@CurrentWorkspace() context: WorkspaceAuthContext, @Param("jobId") jobId: string) {
    return this.scans.rescan(context, jobId);
  }

  @Get("policy")
  getPolicy(@CurrentWorkspace() context: WorkspaceAuthContext) {
    return this.scans.getPolicy(context);
  }

  @Put("policy")
  updatePolicy(@CurrentWorkspace() context: WorkspaceAuthContext, @Body() body: unknown) {
    if (!body || typeof body !== "object" || Array.isArray(body)) throw new BadRequestException("A scan policy is required");
    const value=body as Record<string,unknown>;
    return this.scans.updatePolicy(context,{enabled:value.enabled as boolean,failOnSeverity:String(value.failOnSeverity ?? ""),failOnScannerError:value.failOnScannerError as boolean});
  }

  @Get(":jobId/policy")
  policyEvaluation(@CurrentWorkspace() context: WorkspaceAuthContext,@Param("jobId") jobId:string) {
    return this.scans.policyEvaluation(context,jobId);
  }

  @Get()
  list(@CurrentWorkspace() context: WorkspaceAuthContext) {
    return this.scans.list(context);
  }
  @Get(":jobId/findings")
  findings(@CurrentWorkspace() context: WorkspaceAuthContext, @Param("jobId") jobId: string) {
    return this.scans.findings(context, jobId);
  }

  @Patch(":jobId/findings/:findingId")
  triage(
    @CurrentWorkspace() context: WorkspaceAuthContext,
    @Param("jobId") jobId: string,
    @Param("findingId") findingId: string,
    @Body() body: unknown,
  ) {
    if (!body || typeof body !== "object" || Array.isArray(body) ||
        typeof (body as Record<string, unknown>).state !== "string") {
      throw new BadRequestException("A finding state is required");
    }
    return this.scans.triage(context, jobId, findingId, (body as { state: string }).state);
  }

}
