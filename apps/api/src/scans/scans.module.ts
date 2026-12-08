import { Module } from "@nestjs/common";
import { AuthModule } from "../auth/auth.module";
import { ScansController } from "./scans.controller";
import { ScanQueueService } from "./scan-queue.service";

@Module({
  imports: [AuthModule],
  controllers: [ScansController],
  providers: [ScanQueueService],
})
export class ScansModule {}
