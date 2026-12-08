import { Module } from "@nestjs/common";
import { AuthController } from "./auth.controller";
import { AuthService } from "./auth.service";
import { AUTH_EMAIL_SENDER } from "./auth-email.sender";
import { ResendAuthEmailSender } from "./resend-auth-email.sender";
import { WorkspaceAuthGuard } from "./workspace-auth.guard";

@Module({
  controllers: [AuthController],
  providers: [
    AuthService,
    WorkspaceAuthGuard,
    { provide: AUTH_EMAIL_SENDER, useClass: ResendAuthEmailSender },
  ],
  exports: [AuthService, WorkspaceAuthGuard],
})
export class AuthModule {}
