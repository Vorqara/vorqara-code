import { Module } from "@nestjs/common";
import { AuthController } from "./auth.controller";
import { AuthService } from "./auth.service";
import { AUTH_EMAIL_SENDER } from "./auth-email.sender";
import { ResendAuthEmailSender } from "./resend-auth-email.sender";

@Module({
  controllers: [AuthController],
  providers: [
    AuthService,
    {
      provide: AUTH_EMAIL_SENDER,
      useClass: ResendAuthEmailSender,
    },
  ],
  exports: [AuthService],
})
export class AuthModule {}
