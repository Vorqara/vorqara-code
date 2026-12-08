import { Module } from "@nestjs/common";
import { AuthModule } from "../auth/auth.module";
import { AiSecurityIntelligenceController } from "./ai-security-intelligence.controller";
import { AiSecurityIntelligenceService } from "./ai-security-intelligence.service";

@Module({
  imports: [AuthModule],
  controllers: [AiSecurityIntelligenceController],
  providers: [AiSecurityIntelligenceService],
})
export class AiModule {}
