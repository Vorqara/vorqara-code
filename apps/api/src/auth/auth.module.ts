import { Module } from "@nestjs/common";
import { AuthController } from "./auth.controller";
import { AuthService } from "./auth.service";
import {
  AUTH_EMAIL_SENDER,
  UnconfiguredAuthEmailSender,
} from "./auth-email.sender";

@Module({
  controllers: [AuthController],
  providers: [
    AuthService,
    {
      provide: AUTH_EMAIL_SENDER,
      useClass: UnconfiguredAuthEmailSender,
    },
  ],
  exports: [AuthService],
})
export class AuthModule {}
