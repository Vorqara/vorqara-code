import {
  BadRequestException, Body, Controller, Get, Header, HttpCode, Post,
  Req, Res, UnauthorizedException,
} from "@nestjs/common";
import type { Request, Response } from "express";
import { AuthService } from "./auth.service";

const SESSION_COOKIE = "vorqara_code_session";
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function readCookie(request: Request, name: string): string | null {
  const header = request.headers.cookie;
  if (!header) return null;
  const matches = header.split(";").map((part) => part.trim()).filter((part) => part.startsWith(name + "="));
  if (matches.length !== 1) return null;
  const value = matches[0]?.slice(name.length + 1);
  return value && /^[A-Za-z0-9_-]{40,60}$/.test(value) ? value : null;
}
function assertTrustedOrigin(request: Request): void {
  const origin = request.headers.origin;
  const configured = process.env.API_ALLOWED_ORIGINS;
  const allowed = configured ? configured.split(",").map((value) => value.trim()).filter(Boolean) : process.env.NODE_ENV === "production" ? [] : ["http://localhost:3000"];
  if (!origin || !allowed.includes(origin)) throw new UnauthorizedException("Untrusted request origin");
}
function setSessionCookie(response: Response, token: string): void {
  response.cookie(SESSION_COOKIE, token, {
    httpOnly: true, secure: process.env.NODE_ENV === "production",
    sameSite: "lax", path: "/api", maxAge: SESSION_TTL_MS,
  });
}
function clearSessionCookie(response: Response): void {
  response.clearCookie(SESSION_COOKIE, {
    httpOnly: true, secure: process.env.NODE_ENV === "production",
    sameSite: "lax", path: "/api",
  });
}

@Controller("api/auth")
export class AuthController {
  constructor(private readonly auth: AuthService) {}

  @Header("Cache-Control", "no-store")
  @Post("request-code")
  @HttpCode(202)
  async requestCode(@Body() body: Record<string, unknown>, @Req() request: Request): Promise<{ message: string; challengeId: string }> {
    assertTrustedOrigin(request);
    if (typeof body?.email !== "string") throw new BadRequestException("A valid email address is required");
    const challengeId = await this.auth.requestCode(body.email);
    return { message: "If this address can be used, a verification code will be sent.", challengeId };
  }

  @Header("Cache-Control", "no-store")
  @Post("verify")
  @HttpCode(200)
  async verifyCode(@Body() body: Record<string, unknown>, @Req() request: Request, @Res({ passthrough: true }) response: Response): Promise<{ authenticated: true; identityId: string }> {
    assertTrustedOrigin(request);
    if (typeof body?.challengeId !== "string" || !UUID_PATTERN.test(body.challengeId) ||
      typeof body.email !== "string" || typeof body.code !== "string" || !/^\d{8}$/.test(body.code)) {
      throw new BadRequestException("A valid challenge, email and eight-digit code are required");
    }
    const result = await this.auth.verifyCode({ challengeId: body.challengeId, email: body.email, code: body.code });
    setSessionCookie(response, result.refreshToken);
    return { authenticated: true, identityId: result.identityId };
  }

  @Header("Cache-Control", "no-store")
  @Get("session")
  async getSession(@Req() request: Request): Promise<{ authenticated: false } | { authenticated: true; identityId: string; expiresAt: Date }> {
    const token = readCookie(request, SESSION_COOKIE);
    if (!token) return { authenticated: false };
    const session = await this.auth.getSession(token);
    return session ? { authenticated: true, identityId: session.identityId, expiresAt: session.expiresAt } : { authenticated: false };
  }

  @Header("Cache-Control", "no-store")
  @Get("workspaces")
  async getWorkspaces(@Req() request: Request) {
    const token = readCookie(request, SESSION_COOKIE);
    if (!token) throw new UnauthorizedException("Session required");
    return this.auth.listWorkspaces(token);
  }

  @Header("Cache-Control", "no-store")
  @Get("active-workspace")
  async getActiveWorkspace(@Req() request: Request) {
    const token = readCookie(request, SESSION_COOKIE);
    if (!token) throw new UnauthorizedException("Session required");
    return this.auth.getActiveWorkspace(token);
  }

  @Header("Cache-Control", "no-store")
  @Post("select-workspace")
  @HttpCode(200)
  async selectWorkspace(@Body() body: Record<string, unknown>, @Req() request: Request): Promise<{ selected: true }> {
    assertTrustedOrigin(request);
    const token = readCookie(request, SESSION_COOKIE);
    if (!token) throw new UnauthorizedException("Session required");
    if (typeof body?.workspaceId !== "string" || !UUID_PATTERN.test(body.workspaceId)) {
      throw new BadRequestException("A valid workspace ID is required");
    }
    await this.auth.selectWorkspace(token, body.workspaceId);
    return { selected: true };
  }

  @Header("Cache-Control", "no-store")
  @Post("refresh")
  @HttpCode(200)
  async refresh(@Req() request: Request, @Res({ passthrough: true }) response: Response): Promise<{ authenticated: true }> {
    assertTrustedOrigin(request);
    const token = readCookie(request, SESSION_COOKIE);
    if (!token) throw new UnauthorizedException("Session required");
    try {
      const nextToken = await this.auth.refresh(token);
      setSessionCookie(response, nextToken);
      return { authenticated: true };
    } catch (error) {
      if (error instanceof UnauthorizedException) clearSessionCookie(response);
      throw error;
    }
  }

  @Header("Cache-Control", "no-store")
  @Post("logout")
  @HttpCode(204)
  async logout(@Req() request: Request, @Res({ passthrough: true }) response: Response): Promise<void> {
    assertTrustedOrigin(request);
    const token = readCookie(request, SESSION_COOKIE);
    if (token) await this.auth.logout(token);
    clearSessionCookie(response);
  }
}
