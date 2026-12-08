import { Body, Controller, Param, Post, Get, UseGuards, BadRequestException } from "@nestjs/common";
import { CurrentWorkspace } from "../auth/current-workspace.decorator";
import { WorkspaceAuthContext, WorkspaceAuthGuard } from "../auth/workspace-auth.guard";
import { AiSecurityIntelligenceService } from "./ai-security-intelligence.service";

@Controller("api/ai/findings")
@UseGuards(WorkspaceAuthGuard)
export class AiSecurityIntelligenceController {
  constructor(private readonly intelligence: AiSecurityIntelligenceService) {}

  @Get(":findingId/latest")
  latest(@CurrentWorkspace() context: WorkspaceAuthContext, @Param("findingId") findingId: string) {
    return this.intelligence.latest(context, findingId);
  }

  @Post(":findingId/analyze")
  analyze(
    @CurrentWorkspace() context: WorkspaceAuthContext,
    @Param("findingId") findingId: string,
    @Body() body: unknown,
  ) {
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      throw new BadRequestException("An analysis request body is required");
    }
    const sourceContext = (body as Record<string, unknown>).sourceContext;
    if (sourceContext !== undefined && typeof sourceContext !== "string") {
      throw new BadRequestException("Source context must be text");
    }
    return this.intelligence.analyze(context, findingId, { sourceContext: sourceContext as string | undefined });
  }
}
