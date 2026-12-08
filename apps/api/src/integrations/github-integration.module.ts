import { Module } from "@nestjs/common";
import { AuthModule } from "../auth/auth.module";
import { GithubIntegrationController } from "./github-integration.controller";
import { GithubAppService } from "./github-app.service";
import { GithubWebhookController } from "./github-webhook.controller";

@Module({
  imports: [AuthModule],
  controllers: [GithubIntegrationController, GithubWebhookController],
  providers: [GithubAppService],
  exports: [GithubAppService],
})
export class GithubIntegrationModule {}
