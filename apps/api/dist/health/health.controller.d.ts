import type { HealthResponse } from "@vorqara/shared";
import { DatabaseService } from "../database/database.service";
export declare class HealthController {
    private readonly db;
    constructor(db: DatabaseService);
    getHealth(): Promise<HealthResponse>;
}
