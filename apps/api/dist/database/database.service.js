"use strict";
var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
var __metadata = (this && this.__metadata) || function (k, v) {
    if (typeof Reflect === "object" && typeof Reflect.metadata === "function") return Reflect.metadata(k, v);
};
var DatabaseService_1;
Object.defineProperty(exports, "__esModule", { value: true });
exports.DatabaseService = void 0;
const common_1 = require("@nestjs/common");
const pg_1 = require("pg");
let DatabaseService = DatabaseService_1 = class DatabaseService {
    logger = new common_1.Logger(DatabaseService_1.name);
    pool;
    constructor() {
        const config = {
            connectionString: process.env.DATABASE_URL,
            max: 10,
            idleTimeoutMillis: 30_000,
            connectionTimeoutMillis: 5_000,
        };
        this.pool = new pg_1.Pool(config);
    }
    async onModuleInit() {
        // Verify connectivity eagerly so a bad configuration surfaces at startup.
        await this.pool.query("SELECT 1");
    }
    async onModuleDestroy() {
        await this.pool.end();
    }
    isHealthy() {
        return this.pool.totalCount >= 0;
    }
    async ping() {
        try {
            await this.pool.query("SELECT 1");
            return true;
        }
        catch (err) {
            this.logger.error("Database health check failed", err instanceof Error ? err.message : String(err));
            return false;
        }
    }
    /**
     * Runs a query with tenant isolation via PostgreSQL RLS.
     * The tenant id is set as a local GUC consumed by RLS policies
     * (current_setting('app.current_tenant_id', true)).
     */
    async withTenant(tenantId, fn) {
        const client = await this.pool.connect();
        try {
            await client.query("BEGIN");
            await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [
                tenantId,
            ]);
            const result = await fn((sql, params) => client.query(sql, params));
            await client.query("COMMIT");
            return result;
        }
        catch (err) {
            await client.query("ROLLBACK");
            throw err;
        }
        finally {
            client.release();
        }
    }
};
exports.DatabaseService = DatabaseService;
exports.DatabaseService = DatabaseService = DatabaseService_1 = __decorate([
    (0, common_1.Injectable)(),
    __metadata("design:paramtypes", [])
], DatabaseService);
//# sourceMappingURL=database.service.js.map

export { DatabaseService }