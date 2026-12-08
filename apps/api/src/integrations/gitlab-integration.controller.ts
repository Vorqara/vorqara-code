import { BadRequestException, Controller, Get, Post, Query, Req, Res, UseGuards, HttpCode } from "@nestjs/common";
import type { Request, Response } from "express";
import { CurrentWorkspace } from "../auth/current-workspace.decorator";
import { WorkspaceAuthContext, WorkspaceAuthGuard } from "../auth/workspace-auth.guard";
import { GitlabIntegrationService } from "./gitlab-integration.service";

const COOKIE = "vorqara_gitlab_pkce";
function verifierFrom(request: Request): string | null {
  const header=request.headers.cookie;
  if(!header) return null;
  const matches=header.split(";").map(v=>v.trim()).filter(v=>v.startsWith(COOKIE+"="));
  if(matches.length!==1) return null;
  const match=matches[0];
  if(!match) return null;
  const value=match.slice(COOKIE.length+1);
  return /^[A-Za-z0-9_-]{60,80}$/.test(value)?value:null;
}

@Controller("api/integrations/gitlab")
@UseGuards(WorkspaceAuthGuard)
export class GitlabIntegrationController {
  constructor(private readonly gitlab: GitlabIntegrationService) {}

  @Get("authorize")
  async authorize(@CurrentWorkspace() context: WorkspaceAuthContext, @Res() response: Response): Promise<void> {
    const auth=await this.gitlab.getAuthorization(context);
    response.cookie(COOKIE,auth.codeVerifier,{httpOnly:true,secure:process.env.NODE_ENV==="production",sameSite:"lax",path:"/api/integrations/gitlab/callback",maxAge:10*60*1000});
    response.redirect(303,auth.url);
  }

  @Get("callback")
  async callback(@CurrentWorkspace() context: WorkspaceAuthContext,@Query("code") code:string|undefined,@Query("state") state:string|undefined,@Req() request:Request,@Res() response:Response):Promise<void> {
    const verifier=verifierFrom(request);
    let result:{connected:true;username:string;projectCount:number;complete:boolean};
    let frontendOrigin="";
    try {
      if(!code||!state||!verifier) throw new BadRequestException("GitLab OAuth callback is incomplete or expired");
      result=await this.gitlab.completeAuthorization(context,code,state,verifier);
      frontendOrigin=(process.env.API_ALLOWED_ORIGINS??"").split(",").map(v=>v.trim()).filter(Boolean)[0]??"";
      if(!frontendOrigin) throw new BadRequestException("Frontend redirect origin is not configured");
    } finally {
      response.clearCookie(COOKIE,{httpOnly:true,secure:process.env.NODE_ENV==="production",sameSite:"lax",path:"/api/integrations/gitlab/callback"});
    }
    const destination=new URL("/",frontendOrigin);
    destination.searchParams.set("gitlab","connected");
    destination.searchParams.set("projects",String(result.projectCount));
    destination.searchParams.set("complete",String(result.complete));
    response.redirect(303,destination.toString());
  }

  @Post("projects/refresh")
  @HttpCode(200)
  refresh(@CurrentWorkspace() context:WorkspaceAuthContext) { return this.gitlab.refreshProjects(context); }

  @Get("projects")
  list(@CurrentWorkspace() context:WorkspaceAuthContext) { return this.gitlab.listProjects(context); }
}
