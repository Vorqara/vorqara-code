import { Controller, Get } from "@nestjs/common";
import type { HealthResponse } from "@vorqara/shared";
import { DatabaseService } from "../database/database.service";

@Controller("api/health")
export class HealthController {
  constructor(private readonly db: DatabaseService) {}

  @Get()
  async getHealth(): Promise<HealthResponse> {
    const databaseOk = await this.db.ping();
    return {
      status: "ok",
      service: "vorqara-code-api",
      database: databaseOk ? "connected" : "unavailable",
    };
  }
}
