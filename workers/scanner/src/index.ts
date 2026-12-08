import { execFile as execFileCallback } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, readFile, readdir, rm, stat, unlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash, randomUUID } from "node:crypto";
import { semgrepFindingIdentity, osvFindingIdentity } from "./finding-identity.js";

const execFile = promisify(execFileCallback);
const API_BASE = required("SCANNER_API_BASE_URL").replace(/\/$/, "");
const API_TOKEN = required("SCANNER_API_TOKEN");
if (API_TOKEN.length < 32) throw new Error("SCANNER_API_TOKEN must contain at least 32 characters");
const WORKER_ID = process.env.SCANNER_WORKER_ID || `scanner-${randomUUID()}`;
const POLL_MS = Math.max(2000, Math.min(30000, Number(process.env.SCANNER_POLL_INTERVAL_MS || 5000)));
const MAX_BUFFER = 32 * 1024 * 1024;

type ToolName = "semgrep" | "osv-scanner" | "gitleaks";
type Finding = { externalId: string; title: string; description?: string; severity: "critical" | "high" | "medium" | "low" | "info"; filePath?: string };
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
function normalizeSemgrep(value: unknown): Finding[] {
  if (!value || typeof value !== "object" || !Array.isArray((value as { results?: unknown }).results)) return [];
  return (value as { results: Record<string, unknown>[] }).results.slice(0, 250).map((item) => {
    const extra = (item.extra && typeof item.extra === "object" ? item.extra : {}) as Record<string, unknown>;
    const start = (item.start && typeof item.start === "object" ? item.start : {}) as Record<string, unknown>;
    const check = String(item.check_id ?? "semgrep");
    const path = safePath(item.path);
    const line = Number(start.line ?? 0);
    return {
      externalId: semgrepFindingIdentity({ ruleId: check, filePath: path ?? "", matchedLines: extra.lines, line }),
      title: check.slice(0, 500),
      description: "Static analysis rule matched; inspect the affected source location for details.",
      severity: severity(extra.severity),
      ...(path ? { filePath: path } : {}),
    };
  });
}
function normalizeOsv(value: unknown): Finding[] {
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
          externalId: osvFindingIdentity({ vulnerabilityId: id, packageName: String(packageInfo.name ?? ""), manifestPath: String(source.path ?? "") }),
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
function normalizeGitleaks(value: unknown): Finding[] {
  if (!Array.isArray(value)) return [];
  return value.slice(0, 250).map((item) => {
    const row = item as Record<string, unknown>;
    const rule = String(row.RuleID ?? "secret-detection");
    const path = safePath(row.File);
    const line = Number(row.StartLine ?? 0);
    // Secret, Match and related raw values are intentionally never copied.
    return {
      externalId: String(row.Fingerprint ?? hash(`${rule}|${path ?? ""}|${line}`)),
      title: `Potential exposed secret (${rule})`.slice(0, 500),
      description: "A secret-detection rule matched. The secret value is intentionally withheld.",
      severity: "high",
      ...(path ? { filePath: path } : {}),
    };
  });
}
async function command(binary: string, args: string[], cwd: string, env?: NodeJS.ProcessEnv) {
  try {
    const result = await execFile(binary, args, {
      cwd, env: { ...process.env, ...env }, timeout: 180_000, maxBuffer: MAX_BUFFER,
      windowsHide: true,
    });
    return { stdout: result.stdout, stderr: result.stderr, code: 0 };
  } catch (error) {
    const e = error as Error & { stdout?: string; stderr?: string; code?: number | string };
    return { stdout: e.stdout ?? "", stderr: e.stderr ?? "", code: typeof e.code === "number" ? e.code : 1 };
  }
}
async function api<T>(path: string, body: unknown): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: { Authorization: `Bearer ${API_TOKEN}`, "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(20_000),
  });
  if (!response.ok) throw new Error(`Scanner API request failed (${response.status})`);
  return await response.json() as T;
}
async function runTool(tool: ToolName, directory: string, report: string): Promise<ToolResult> {
  try {
    if (tool === "semgrep") {
      const result = await command("semgrep", ["scan", "--config", "p/default", "--config", "/opt/vorqara/semgrep.yml", "--json", "--metrics=off", "--no-git-ignore", "--disable-nosem", directory], directory);
      if (result.code !== 0) throw new Error("Semgrep execution failed");
      if (!result.stdout.trim()) throw new Error("Semgrep returned no JSON output");
      const parsed = parseJson(result.stdout);
      return { tool, status: "completed", findings: normalizeSemgrep(parsed) };
    }
    if (tool === "osv-scanner") {
      const result = await command("osv-scanner", ["scan", "source", "-r", "--no-ignore", "--config=/opt/vorqara/osv-scanner.toml", "--format", "json", directory], directory);
      if (result.code !== 0 && result.code !== 1) throw new Error("OSV-Scanner execution failed or no supported package manifests were found");
      if (!result.stdout.trim()) throw new Error("OSV-Scanner returned no JSON output");
      const parsed = parseJson(result.stdout);
      return { tool, status: "completed", findings: normalizeOsv(parsed) };
    }
    const result = await command("gitleaks", ["dir", "--config", "/opt/vorqara/gitleaks.toml", "--gitleaks-ignore-path", "/opt/vorqara/gitleaks-ignore", "--ignore-gitleaks-allow", "--report-format", "json", "--report-path", report, "--redact=100", "--timeout=120", directory], directory);
    const raw = await readFile(report, "utf8");
    return { tool, status: "completed", findings: normalizeGitleaks(parseJson(raw)) };
  } catch {
    return { tool, status: "failed", findings: [] };
  }
}
async function sanitizeRepositoryTree(directory: string, budget = { files: 0, bytes: 0 }): Promise<void> {
  const blocked = new Set([".semgrepignore", "osv-scanner.toml", ".gitleaks.toml", ".gitleaksignore"]);
  const entries = await readdir(directory, { withFileTypes: true });
  for (const entry of entries) {
    const target = join(directory, entry.name);
    if (entry.isSymbolicLink()) {
      await unlink(target);
      continue;
    }
    if (entry.isDirectory()) {
      await sanitizeRepositoryTree(target, budget);
      continue;
    }
    if (!entry.isFile()) continue;
    if (blocked.has(entry.name)) {
      await unlink(target).catch(() => undefined);
      continue;
    }
    const metadata = await stat(target);
    budget.files += 1;
    budget.bytes += metadata.size;
    if (budget.files > 50_000 || budget.bytes > 512 * 1024 * 1024) {
      throw new Error("Repository exceeds the scanner source size limits");
    }
  }
}

async function processJob(job: Job, installationToken: string): Promise<void> {
  if (!/^[A-Za-z0-9_.-]+$/.test(job.owner) || !/^[A-Za-z0-9_.-]+$/.test(job.name) ||
      !/^(?![-.])(?!.*\.\.)(?!.*\\)(?!.*\s)[A-Za-z0-9._/-]{1,200}$/.test(job.requestedRef)) {
    throw new Error("Claimed repository metadata failed validation");
  }
  const root = await mkdtemp(join(tmpdir(), "vorqara-scan-"));
  const checkout = join(root, "source");
  const askpass = join(root, "git-askpass.sh");
  try {
    await writeFile(askpass,
      '#!/bin/sh\ncase "$1" in *Username*) printf "%s\\n" "x-access-token" ;; *) printf "%s\\n" "$GITHUB_INSTALLATION_TOKEN" ;; esac\n',
      { mode: 0o700 },
    );
    const clone = await command("git", [
      "-c", "credential.helper=", "clone", "--depth=1", "--no-tags",
      "--single-branch", "--branch", job.requestedRef,
      `https://github.com/${job.owner}/${job.name}.git`, checkout,
    ], root, {
      GIT_ASKPASS: askpass, GIT_TERMINAL_PROMPT: "0",
      GITHUB_INSTALLATION_TOKEN: installationToken,
    });
    if (clone.code !== 0) throw new Error("Repository checkout failed");
    await rm(join(checkout, ".git"), { recursive: true, force: true });
    await sanitizeRepositoryTree(checkout);
    const results: ToolResult[] = [];
    for (const tool of ["semgrep", "osv-scanner", "gitleaks"] as const) {
      results.push(await runTool(tool, checkout, join(root, "gitleaks-report.json")));
    }
    await api("/api/internal/scanner/jobs/complete", {
      jobId: job.id, tenantId: job.tenantId, workerId: WORKER_ID, tools: results,
    });
  } finally {
    await rm(root, { recursive: true, force: true, maxRetries: 3 });
  }
}
async function sleep(ms: number) { await new Promise((resolve) => setTimeout(resolve, ms)); }
async function main() {
  const endpoint = new URL(API_BASE);
  if (endpoint.protocol !== "https:" && endpoint.hostname !== "localhost" && endpoint.hostname !== "127.0.0.1") {
    throw new Error("Scanner API URL must use HTTPS outside localhost");
  }
  console.log("Vorqara Code scanner worker started.");
  for (;;) {
    try {
      const claimed = await api<{ job: Job | null; installationToken?: string }>("/api/internal/scanner/jobs/claim", { workerId: WORKER_ID });
      if (!claimed.job) { await sleep(POLL_MS); continue; }
      if (!claimed.installationToken) throw new Error("Claimed job has no installation token");
      await processJob(claimed.job, claimed.installationToken);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Unknown worker error";
      console.error(`Scanner worker cycle failed: ${message.slice(0, 200)}`);
      await sleep(POLL_MS);
    }
  }
}
main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : "Scanner worker stopped");
  process.exitCode = 1;
});
