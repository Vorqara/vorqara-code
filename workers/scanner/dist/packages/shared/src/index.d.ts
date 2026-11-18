export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type FindingState = "open" | "triaged" | "in_progress" | "resolved" | "false_positive";
export type HealthResponse = {
    status: string;
    service: string;
    database: "connected" | "unavailable";
};
export type ScanTool = "semgrep" | "osv-scanner" | "gitleaks";
export declare const SCAN_TOOLS: readonly ScanTool[];
