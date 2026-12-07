import { Controller, Post, Req, Headers, UnauthorizedException, BadRequestException, HttpCode } from "@nestjs/common";
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import type { Request } from "express";
import { GithubAppService } from "./github-app.service";

type RawRequest = Request & { rawBody?: Buffer };
function record(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown> : null;
}

@Controller("api/integrations/github")
export class GithubWebhookController {
  constructor(private readonly github: GithubAppService) {}

  @Post("webhook")
  @HttpCode(202)
  async receive(
    @Req() request: RawRequest,
    @Headers("x-hub-signature-256") signature: string | undefined,
    @Headers("x-github-delivery") deliveryId: string | undefined,
    @Headers("x-github-event") eventName: string | undefined,
  ) {
    const secret = process.env.GITHUB_WEBHOOK_SECRET ?? "";
    if (Buffer.byteLength(secret, "utf8") < 32 || !request.rawBody) {
      throw new UnauthorizedException("GitHub webhook authentication is not configured");
    }
    if (!deliveryId || deliveryId.length > 200 || !eventName || eventName.length > 100 ||
        !signature || !/^sha256=[a-f0-9]{64}$/i.test(signature)) {
      throw new BadRequestException("GitHub webhook headers are invalid");
    }
    const expected = createHmac("sha256", secret).update(request.rawBody).digest();
    const supplied = Buffer.from(signature.slice(7), "hex");
    if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) {
      throw new UnauthorizedException("GitHub webhook signature is invalid");
    }

    if (eventName !== "installation" && eventName !== "installation_repositories") {
      return { accepted: true, matched: false, ignored: true };
    }
    const payload = record(request.body);
    const installation = record(payload?.installation);
    const installationId = installation?.id;
    const action = payload?.action;
    if (!installation || typeof installationId !== "number" || !Number.isSafeInteger(installationId) ||
        installationId <= 0 || typeof action !== "string" || action.length > 100) {
      throw new BadRequestException("GitHub installation event payload is invalid");
    }
    const sender = record(payload?.sender);
    const repositoriesRemoved = Array.isArray(payload?.repositories_removed)
      ? payload.repositories_removed.map(record).filter((value): value is Record<string, unknown> => Boolean(value))
          .map((value) => value.id).filter((value): value is number => typeof value === "number" && Number.isSafeInteger(value) && value > 0)
          .map(String).slice(0, 1000)
      : [];

    return this.github.handleWebhook({
      deliveryId, eventName, action, installationId: String(installationId),
      senderLogin: typeof sender?.login === "string" ? sender.login.slice(0, 255) : undefined,
      payloadSha256: createHash("sha256").update(request.rawBody).digest("hex"),
      removedRepositoryIds: repositoriesRemoved,
      installation: {
        account: record(installation.account) as { login?: string; type?: string } | null,
        permissions: record(installation.permissions) as Record<string, string> | undefined,
        suspended_at: typeof installation.suspended_at === "string" ? installation.suspended_at : null,
      },
    });
  }
}
