import { createParamDecorator, ExecutionContext, UnauthorizedException } from "@nestjs/common";
import type { WorkspaceAuthenticatedRequest, WorkspaceAuthContext } from "./workspace-auth.guard";

/** Inject the server-verified identity and active workspace into a controller handler. */
export const CurrentWorkspace = createParamDecorator(
  (_data: unknown, context: ExecutionContext): WorkspaceAuthContext => {
    const request = context.switchToHttp().getRequest<WorkspaceAuthenticatedRequest>();
    if (!request.workspaceAuth) throw new UnauthorizedException("Workspace authentication required");
    return request.workspaceAuth;
  },
);
