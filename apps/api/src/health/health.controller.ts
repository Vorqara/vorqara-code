import {
  Controller,
  Get,
  HttpCode,
  ServiceUnavailableException,
} from "@nestjs/common";
import type { HealthResponse } from "@vorqara/shared";
import { DatabaseService } from "../database/database.service";

@Controller("api/health")
export class HealthController {
  constructor(private readonly db: DatabaseService) {}

  @Get("live")
  @HttpCode(200)
  getLiveness(): { status: "alive"; service: string } {
    return { status: "alive", service: "vorqara-code-api" };
  }

  @Get("ready")
  @HttpCode(200)
  async getReadiness(): Promise<{ status: "ready"; database: "connected" }> {
    const databaseOk = await this.db.ping();
    if (!databaseOk) {
      throw new ServiceUnavailableException({
        status: "not_ready",
        service: "vorqara-code-api",
        database: "unavailable",
      });
    }
    return { status: "ready", database: "connected" };
  }

  // Retain the original health URL for existing deployments and probes.
  @Get()
  async getHealth(): Promise<HealthResponse> {
    const databaseOk = await this.db.ping();
    if (!databaseOk) {
      throw new ServiceUnavailableException({
        status: "degraded",
        service: "vorqara-code-api",
        database: "unavailable",
      });
    }
    return {
      status: "ok",
      service: "vorqara-code-api",
      database: "connected",
    };
  }
}
