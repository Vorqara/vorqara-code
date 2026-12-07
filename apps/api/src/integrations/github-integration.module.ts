import { Module } from "@nestjs/common";
import { AuthModule } from "../auth/auth.module";
import { GithubIntegrationController } from "./github-integration.controller";
import { GithubAppService } from "./github-app.service";

@Module({
  imports: [AuthModule],
  controllers: [GithubIntegrationController],
  providers: [GithubAppService],
  exports: [GithubAppService],
})
export class GithubIntegrationModule {}
