import { Body, Controller, Post, Req, UnauthorizedException, BadRequestException } from "@nestjs/common";
import { createHash, timingSafeEqual } from "node:crypto";
import type { Request } from "express";
import { ScannerWorkerService } from "./scanner-worker.service";

function assertWorker(request: Request): void {
  const expected = process.env.SCANNER_API_TOKEN ?? "";
  const authorization = request.headers.authorization ?? "";
  const supplied = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  if (expected.length < 32 || !supplied) throw new UnauthorizedException("Scanner authentication failed");
  const expectedHash = createHash("sha256").update(expected).digest();
  const suppliedHash = createHash("sha256").update(supplied).digest();
  if (!timingSafeEqual(expectedHash, suppliedHash)) throw new UnauthorizedException("Scanner authentication failed");
}

@Controller("api/internal/scanner")
export class ScannerInternalController {
  constructor(private readonly scanner: ScannerWorkerService) {}

  @Post("jobs/claim")
  claim(@Req() request: Request, @Body() body: unknown) {
    assertWorker(request);
    if (!body || typeof body !== "object" || Array.isArray(body) ||
        typeof (body as Record<string, unknown>).workerId !== "string") {
      throw new BadRequestException("Worker ID is required");
    }
    return this.scanner.claim((body as { workerId: string }).workerId);
  }


  @Post("jobs/heartbeat")
  heartbeat(@Req() request: Request, @Body() body: unknown) {
    assertWorker(request);
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      throw new BadRequestException("A scan heartbeat payload is required");
    }
    const value = body as Record<string, unknown>;
    if (typeof value.jobId !== "string" || typeof value.tenantId !== "string" ||
        typeof value.workerId !== "string" || typeof value.attemptToken !== "string") {
      throw new BadRequestException("Job, tenant and worker identifiers are required");
    }
    return this.scanner.heartbeat({
      jobId: value.jobId, tenantId: value.tenantId, workerId: value.workerId, attemptToken: value.attemptToken,
    });
  }

  @Post("jobs/fail")
  fail(@Req() request: Request, @Body() body: unknown) {
    assertWorker(request);
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      throw new BadRequestException("A scan failure payload is required");
    }
    const value = body as Record<string, unknown>;
    if (typeof value.jobId !== "string" || typeof value.tenantId !== "string" ||
        typeof value.workerId !== "string" || typeof value.attemptToken !== "string" || typeof value.errorCode !== "string") {
      throw new BadRequestException("Job, tenant, worker and error identifiers are required");
    }
    return this.scanner.fail({
      jobId: value.jobId, tenantId: value.tenantId,
      workerId: value.workerId, attemptToken: value.attemptToken, errorCode: value.errorCode,
    });
  }

  @Post("jobs/complete")
  complete(@Req() request: Request, @Body() body: unknown) {
    assertWorker(request);
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      throw new BadRequestException("A scan completion payload is required");
    }
    const value = body as Record<string, unknown>;
    if (typeof value.jobId !== "string" || typeof value.tenantId !== "string" || typeof value.workerId !== "string" || typeof value.attemptToken !== "string" || typeof value.commitSha !== "string" || !Array.isArray(value.tools)) {
      throw new BadRequestException("Job ID, worker ID and tool results are required");
    }
    return this.scanner.complete({
      jobId: value.jobId, tenantId: value.tenantId, workerId: value.workerId, attemptToken: value.attemptToken, commitSha: value.commitSha, tools: value.tools as never[],
    });
  }
}
