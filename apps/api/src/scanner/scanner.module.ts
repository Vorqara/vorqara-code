import { Module } from "@nestjs/common";
import { DatabaseModule } from "../database/database.module";
import { GithubIntegrationModule } from "../integrations/github-integration.module";
import { GitlabIntegrationModule } from "../integrations/gitlab-integration.module";
import { ScannerInternalController } from "./scanner-internal.controller";
import { ScannerWorkerService } from "./scanner-worker.service";

@Module({
  imports: [DatabaseModule, GithubIntegrationModule, GitlabIntegrationModule],
  controllers: [ScannerInternalController],
  providers: [ScannerWorkerService],
})
export class ScannerModule {}
