import { Module } from "@nestjs/common";
import { AuthModule } from "../auth/auth.module";
import { GitlabIntegrationController } from "./gitlab-integration.controller";
import { GitlabIntegrationService } from "./gitlab-integration.service";

@Module({
  imports:[AuthModule],
  controllers:[GitlabIntegrationController],
  providers:[GitlabIntegrationService],
  exports:[GitlabIntegrationService],
})
export class GitlabIntegrationModule {}
