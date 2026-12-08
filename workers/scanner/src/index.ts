import { execFile as execFileCallback } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, readFile, readdir, rm, stat, unlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { normalizeGitleaks, normalizeOsv, normalizeSemgrep } from "./normalizers.js";

const execFile = promisify(execFileCallback);
const API_BASE = required("SCANNER_API_BASE_URL").replace(/\/$/, "");
const API_TOKEN = required("SCANNER_API_TOKEN");
if (API_TOKEN.length < 32) throw new Error("SCANNER_API_TOKEN must contain at least 32 characters");
const WORKER_ID = process.env.SCANNER_WORKER_ID || `scanner-${randomUUID()}`;
const POLL_MS = Math.max(2000, Math.min(30000, Number(process.env.SCANNER_POLL_INTERVAL_MS || 5000)));
const MAX_BUFFER = 32 * 1024 * 1024;

type ToolName = "semgrep" | "osv-scanner" | "gitleaks";
type Finding = import("./normalizers.js").Finding;
type ToolResult = { tool: ToolName; status: "completed" | "failed"; findings: Finding[] };
type Job = { id: string; tenantId: string; provider: "github" | "gitlab"; cloneUrl: string; owner: string; name: string; requestedRef: string; attempts: number };

function required(name: string): string {
  const value = process.env[name];
  if (!value || value.startsWith("replace-with-")) throw new Error(`Missing required setting: ${name}`);
  return value;
}
function parseJson(value: string): unknown {
  if (!value.trim()) return {};
  return JSON.parse(value) as unknown;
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

function validatedCloneUrl(job: Job): string {
  let target: URL;
  try { target = new URL(job.cloneUrl); } catch { throw new Error("Claimed repository URL is invalid"); }
  if (target.protocol !== "https:" || target.username || target.password || target.search || target.hash) {
    throw new Error("Claimed repository URL failed validation");
  }
  if (job.provider === "github") {
    if (target.origin !== "https://github.com" ||
        !/^\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\.git$/.test(target.pathname)) {
      throw new Error("Claimed GitHub repository URL failed validation");
    }
  } else if (job.provider === "gitlab") {
    let configured: URL;
    try { configured = new URL(process.env.SCANNER_GITLAB_BASE_URL || "https://gitlab.com"); }
    catch { throw new Error("SCANNER_GITLAB_BASE_URL is invalid"); }
    if (configured.protocol !== "https:" || configured.username || configured.password ||
        configured.pathname !== "/" || configured.search || configured.hash || target.origin !== configured.origin ||
        !/^\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)+\.git$/.test(target.pathname)) {
      throw new Error("Claimed GitLab repository URL failed validation");
    }
  } else {
    throw new Error("Claimed scan provider is unsupported");
  }
  return target.toString();
}

async function processJob(job: Job, repositoryToken: string): Promise<void> {
  if (!/^(?![-.])(?!.*\.\.)(?!.*\\)(?!.*\s)[A-Za-z0-9._/-]{1,200}$/.test(job.requestedRef) ||
      !repositoryToken || repositoryToken.length < 10) {
    throw new Error("Claimed repository metadata failed validation");
  }
  const cloneUrl = validatedCloneUrl(job);
  const root = await mkdtemp(join(tmpdir(), "vorqara-scan-"));
  const checkout = join(root, "source");
  const askpass = join(root, "git-askpass.sh");
  try {
    await writeFile(askpass,
      '#!/bin/sh\ncase "$1" in *Username*) if [ "$SCANNER_GIT_PROVIDER" = "gitlab" ]; then printf "%s\\n" "oauth2"; else printf "%s\\n" "x-access-token"; fi ;; *) printf "%s\\n" "$REPOSITORY_ACCESS_TOKEN" ;; esac\n',
      { mode: 0o700 },
    );
    const clone = await command("git", [
      "-c", "credential.helper=", "clone", "--depth=1", "--no-tags",
      "--single-branch", "--branch", job.requestedRef, cloneUrl, checkout,
    ], root, {
      GIT_ASKPASS: askpass, GIT_TERMINAL_PROMPT: "0",
      SCANNER_GIT_PROVIDER: job.provider,
      REPOSITORY_ACCESS_TOKEN: repositoryToken,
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
      const claimed = await api<{ job: Job | null; repositoryToken?: string }>("/api/internal/scanner/jobs/claim", { workerId: WORKER_ID });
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
