import {
  CanActivate, ExecutionContext, ForbiddenException, Injectable, UnauthorizedException,
} from "@nestjs/common";
import type { Request } from "express";
import { AuthService } from "./auth.service";

export type WorkspaceAuthContext = {
  identityId: string;
  workspaceId: string;
  workspaceName: string;
  accountType: "personal" | "team" | "enterprise";
  role: "owner" | "admin" | "member" | "viewer";
  sessionExpiresAt: Date;
};

export type WorkspaceAuthenticatedRequest = Request & {
  workspaceAuth?: WorkspaceAuthContext;
};

function readSessionCookie(request: Request): string | null {
  const header = request.headers.cookie;
  if (!header) return null;
  const values = header.split(";")
    .map((part) => part.trim())
    .filter((part) => part.startsWith("vorqara_code_session="));
  if (values.length !== 1) return null;
  const token = values[0]?.slice("vorqara_code_session=".length);
  return token && /^[A-Za-z0-9_-]{40,60}$/.test(token) ? token : null;
}

/**
 * Apply to workspace-scoped controllers. The cookie authenticates the
 * identity; the active workspace is re-resolved from the database session.
 * Resource queries must still use DatabaseService.withMembership so the
 * membership is checked again inside the same transaction as tenant SQL.
 */
@Injectable()
export class WorkspaceAuthGuard implements CanActivate {
  constructor(private readonly auth: AuthService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<WorkspaceAuthenticatedRequest>();
    const token = readSessionCookie(request);
    if (!token) throw new UnauthorizedException("Session required");

    const session = await this.auth.getSession(token);
    if (!session) throw new UnauthorizedException("Session expired; verify your email again");

    const workspace = await this.auth.getActiveWorkspace(token);
    if (!workspace) throw new ForbiddenException("Select an active workspace before continuing");

    request.workspaceAuth = {
      identityId: session.identityId,
      workspaceId: workspace.workspaceId,
      workspaceName: workspace.workspaceName,
      accountType: workspace.accountType,
      role: workspace.role,
      sessionExpiresAt: session.expiresAt,
    };
    return true;
  }
}
