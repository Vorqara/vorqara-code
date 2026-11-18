import { OnModuleDestroy, OnModuleInit } from "@nestjs/common";
export declare class DatabaseService implements OnModuleInit, OnModuleDestroy {
    private readonly logger;
    private readonly pool;
    constructor();
    onModuleInit(): Promise<void>;
    onModuleDestroy(): Promise<void>;
    isHealthy(): boolean;
    ping(): Promise<boolean>;
    /**
     * Runs a query with tenant isolation via PostgreSQL RLS.
     * The tenant id is set as a local GUC consumed by RLS policies
     * (current_setting('app.current_tenant_id', true)).
     */
    withTenant<T>(tenantId: string, fn: (run: (sql: string, params?: unknown[]) => Promise<unknown>) => Promise<T>): Promise<T>;
}
