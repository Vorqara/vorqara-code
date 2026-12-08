import { createHash } from "node:crypto";

export type Finding = { externalId: string; title: string; description?: string; severity: "critical" | "high" | "medium" | "low" | "info"; filePath?: string };
type ToolResult = { tool: ToolName; status: "completed" | "failed"; findings: Finding[] };
type Job = { id: string; tenantId: string; owner: string; name: string; requestedRef: string; attempts: number };

function required(name: string): string {
  const value = process.env[name];
  if (!value || value.startsWith("replace-with-")) throw new Error(`Missing required setting: ${name}`);
  return value;
}
function severity(value: unknown): Finding["severity"] {
  const numeric = typeof value === "number" ? value : typeof value === "string" ? Number(value) : Number.NaN;
  if (Number.isFinite(numeric) && numeric > 0) {
    if (numeric >= 9) return "critical";
    if (numeric >= 7) return "high";
    if (numeric >= 4) return "medium";
    return "low";
  }
  const v = String(value ?? "").toLowerCase();
  if (v.includes("critical")) return "critical";
  if (v.includes("high") || v === "error") return "high";
  if (v.includes("medium") || v === "warning" || v === "moderate") return "medium";
  if (v.includes("low")) return "low";
  return "info";
}
function parseJson(value: string): unknown {
  if (!value.trim()) return {};
  return JSON.parse(value) as unknown;
}
function safePath(value: unknown): string | undefined {
  if (typeof value !== "string" || !value || value.length > 1000) return undefined;
  const normalized = value.replace(/\\/g, "/").replace(/^\.\//, "");
  if (normalized.startsWith("/") || normalized.split("/").includes("..")) return undefined;
  return normalized;
}
function hash(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}
export function normalizeSemgrep(value: unknown): Finding[] {
  if (!value || typeof value !== "object" || !Array.isArray((value as { results?: unknown }).results)) return [];
  return (value as { results: Record<string, unknown>[] }).results.slice(0, 250).map((item) => {
    const extra = (item.extra && typeof item.extra === "object" ? item.extra : {}) as Record<string, unknown>;
    const check = String(item.check_id ?? "semgrep");
    const path = safePath(item.path);
    return {
      externalId: hash(`${check}|${path ?? ""}`),
      title: check.slice(0, 500),
      description: "Static analysis rule matched; inspect the affected source location for details.",
      severity: severity(extra.severity),
      ...(path ? { filePath: path } : {}),
    };
  });
}
export function normalizeOsv(value: unknown): Finding[] {
  if (!value || typeof value !== "object" || !Array.isArray((value as { results?: unknown }).results)) return [];
  const findings: Finding[] = [];
  for (const result of (value as { results: Record<string, unknown>[] }).results) {
    const packages = Array.isArray(result.packages) ? result.packages as Record<string, unknown>[] : [];
    for (const pkg of packages) {
      const source = (pkg.source && typeof pkg.source === "object" ? pkg.source : {}) as Record<string, unknown>;
      const packageInfo = (pkg.package && typeof pkg.package === "object" ? pkg.package : {}) as Record<string, unknown>;
      const vulnerabilities = Array.isArray(pkg.vulnerabilities) ? pkg.vulnerabilities as Record<string, unknown>[] : [];
      for (const vuln of vulnerabilities) {
        const id = String(vuln.id ?? "OSV-UNKNOWN");
        const details = typeof vuln.summary === "string" ? vuln.summary : typeof vuln.details === "string" ? vuln.details : "Known dependency vulnerability.";
        const db = (vuln.database_specific && typeof vuln.database_specific === "object" ? vuln.database_specific : {}) as Record<string, unknown>;
        findings.push({
          externalId: hash(`${id}|${packageInfo.name ?? ""}|${source.path ?? ""}`),
          title: `${id}: ${String(packageInfo.name ?? "Dependency")}`.slice(0, 500),
          description: details.slice(0, 500),
          severity: severity(db.severity ?? (Array.isArray(vuln.severity) ? (vuln.severity[0] as Record<string, unknown> | undefined)?.score : "info")),
          ...(safePath(source.path) ? { filePath: safePath(source.path) } : {}),
        });
        if (findings.length >= 250) return findings;
      }
    }
  }
  return findings;
}
export function normalizeGitleaks(value: unknown): Finding[] {
  if (!Array.isArray(value)) return [];
  return value.slice(0, 250).map((item) => {
    const row = item as Record<string, unknown>;
    const rule = String(row.RuleID ?? "secret-detection");
    const path = safePath(row.File);
    const line = Number(row.StartLine ?? 0);
    // Secret, Match and related raw values are intentionally never copied.
    return {
      externalId: hash(`${rule}|${path ?? ""}|${typeof row.Secret === "string" && row.Secret ? row.Secret : String(row.Fingerprint ?? line)}`),
      title: `Potential exposed secret (${rule})`.slice(0, 500),
      description: "A secret-detection rule matched. The secret value is intentionally withheld.",
      severity: "high",
      ...(path ? { filePath: path } : {}),
    };
  });
}
