import { join } from "node:path";
import { Module } from "@nestjs/common";
import { ConfigModule } from "@nestjs/config";
import { HealthController } from "./health/health.controller";
import { DatabaseModule } from "./database/database.module";
import { AuthModule } from "./auth/auth.module";
import { GithubIntegrationModule } from "./integrations/github-integration.module";
import { GitlabIntegrationModule } from "./integrations/gitlab-integration.module";
import { ScansModule } from "./scans/scans.module";
import { ScannerModule } from "./scanner/scanner.module";
import { AiModule } from "./ai/ai.module";

@Module({
  imports: [
    ConfigModule.forRoot({
      isGlobal: true,
      envFilePath: join(__dirname, "../../../.env"),
    }),
    DatabaseModule,
    AuthModule,
    GithubIntegrationModule,
    GitlabIntegrationModule,
    ScansModule,
    ScannerModule,
    AiModule,
  ],
  controllers: [HealthController],
})
export class AppModule {}
