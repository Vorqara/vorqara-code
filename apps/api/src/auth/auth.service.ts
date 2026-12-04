import {
  BadRequestException,
  Inject,
  Injectable,
  UnauthorizedException,
  HttpException,
  HttpStatus,
} from "@nestjs/common";
import { createHash, createHmac, randomBytes, randomInt } from "node:crypto";
import { DatabaseService } from "../database/database.service";
import {
  AUTH_EMAIL_SENDER,
  AuthEmailSender,
} from "./auth-email.sender";

const CHALLENGE_TTL_MS = 10 * 60 * 1000;
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;

@Injectable()
export class AuthService {
  private readonly challengeSecret: string;

  constructor(
    private readonly db: DatabaseService,
    @Inject(AUTH_EMAIL_SENDER)
    private readonly emailSender: AuthEmailSender,
  ) {
    const secret = process.env.AUTH_CHALLENGE_SECRET;
    if (!secret || Buffer.byteLength(secret, "utf8") < 32) {
      throw new Error(
        "AUTH_CHALLENGE_SECRET must contain at least 32 bytes",
      );
    }
    this.challengeSecret = secret;
  }

  private codeDigest(email: string, code: string): Buffer {
    return createHmac("sha256", this.challengeSecret)
      .update("vorqara-code:email-login:v1\0")
      .update(email)
      .update("\0")
      .update(code)
      .digest();
  }

  private tokenDigest(token: string): Buffer {
    return createHash("sha256").update(token, "utf8").digest();
  }

  async requestCode(emailInput: string): Promise<string> {
    const email = emailInput.trim().toLowerCase();
    if (
      email.length > 320 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
    ) {
      throw new BadRequestException("Enter a valid email address");
    }

    // Always use the same flow for existing and new accounts to avoid
    // disclosing whether an email address is registered.
    const code = randomInt(0, 100_000_000).toString().padStart(8, "0");
    let challengeId: string;
    try {
      challengeId = await this.db.issueAuthChallenge(
        email,
        "login",
        this.codeDigest(email, code),
        null,
        new Date(Date.now() + CHALLENGE_TTL_MS),
      );
    } catch (error) {
      const code =
        typeof error === "object" && error !== null && "code" in error
          ? String((error as { code?: unknown }).code)
          : "";
      if (code === "P0001") {
        throw new HttpException("Too many verification attempts. Try again later.", HttpStatus.TOO_MANY_REQUESTS);
      }
      throw error;
    }

    try {
      await this.emailSender.sendVerificationCode({
        to: email,
        code,
        expiresInMinutes: 10,
      });
      return challengeId;
    } catch (error) {
      await this.db.invalidateAuthChallenge(challengeId, email);
      throw error;
    }
  }

  async verifyCode(input: {
    challengeId: string;
    email: string;
    code: string;
  }): Promise<{ identityId: string; refreshToken: string }> {
    const email = input.email.trim().toLowerCase();
    if (
      email.length > 320 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
      !/^\d{8}$/.test(input.code)
    ) {
      throw new UnauthorizedException("The verification code is invalid or expired");
    }
    const refreshToken = randomBytes(32).toString("base64url");

    try {
      const result = await this.db.completeEmailAuth(
        input.challengeId,
        email,
        this.codeDigest(email, input.code),
        this.tokenDigest(refreshToken),
        new Date(Date.now() + SESSION_TTL_MS),
      );
      return { identityId: result.identityId, refreshToken };
    } catch (error) {
      const code =
        typeof error === "object" && error !== null && "code" in error
          ? String((error as { code?: unknown }).code)
          : "";
      if (code === "28000") {
        throw new UnauthorizedException("The verification code is invalid or expired");
      }
      throw error;
    }
  }

  async refresh(refreshToken: string): Promise<string> {
    const nextToken = randomBytes(32).toString("base64url");
    const sessionId = await this.db.rotateAuthSession(
      this.tokenDigest(refreshToken),
      this.tokenDigest(nextToken),
      new Date(Date.now() + SESSION_TTL_MS),
    );
    if (!sessionId) {
      throw new UnauthorizedException("Session expired; verify your email again");
    }
    return nextToken;
  }

  async getSession(refreshToken: string): Promise<{
    identityId: string;
    expiresAt: Date;
  } | null> {
    const session = await this.db.resolveAuthSession(
      this.tokenDigest(refreshToken),
    );
    return session
      ? { identityId: session.identityId, expiresAt: session.expiresAt }
      : null;
  }

  async listWorkspaces(refreshToken: string): Promise<Array<{
    workspaceId: string;
    workspaceName: string;
    accountType: "personal" | "team" | "enterprise";
    role: "owner" | "admin" | "member" | "viewer";
  }>> {
    return this.db.listIdentityWorkspaces(this.tokenDigest(refreshToken));
  }

  async logout(refreshToken: string): Promise<void> {
    await this.db.revokeAuthSession(this.tokenDigest(refreshToken));
  }
}
