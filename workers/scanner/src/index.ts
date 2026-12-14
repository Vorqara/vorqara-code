import { execFile as execFileCallback } from "node:child_process";
import { promisify } from "node:util";
import { mkdir, mkdtemp, readFile, readdir, rm, stat, unlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { normalizeGitleaks, normalizeOsv, normalizeSemgrep } from "./normalizers.js";
import { createWorkerIdentity } from "./worker-identity.js";
import { validateCloneUrl } from "./checkout.js";
import { parseGitTreeFileCount } from "./checkout-budget.js";
import { classifyScanFailure } from "./failure-codes.js";
import { buildGitProcessEnv, buildScannerProcessEnv } from "./runtime-env.js";

const execFile = promisify(execFileCallback);
const API_BASE = required("SCANNER_API_BASE_URL").replace(/\/$/, "");
const API_TOKEN = required("SCANNER_API_TOKEN");
if (API_TOKEN.length < 32) throw new Error("SCANNER_API_TOKEN must contain at least 32 characters");
// A process-unique identity prevents a restarted or duplicate worker from impersonating an older lease owner.
const WORKER_ID = createWorkerIdentity();
const POLL_MS = Math.max(2000, Math.min(30000, Number(process.env.SCANNER_POLL_INTERVAL_MS || 5000)));
const MAX_BUFFER = 32 * 1024 * 1024;

type ToolName = "semgrep" | "osv-scanner" | "gitleaks";
type Finding = import("./normalizers.js").Finding;
type ToolResult = { tool: ToolName; status: "completed" | "failed"; findings: Finding[] };
type Job = { id: string; tenantId: string; provider: "github" | "gitlab"; cloneUrl: string; owner: string; name: string; requestedRef: string; attempts: number; attemptToken: string };

function required(name: string): string {
  const value = process.env[name];
  if (!value || value.startsWith("replace-with-")) throw new Error(`Missing required setting: ${name}`);
  return value;
}
function parseJson(value: string): unknown {
  if (!value.trim()) return {};
  return JSON.parse(value) as unknown;
}
async function command(binary: string, args: string[], cwd: string, env: NodeJS.ProcessEnv, signal?: AbortSignal) {
  try {
    const result = await execFile(binary, args, {
      cwd, env, timeout: 180_000, maxBuffer: MAX_BUFFER, signal,
      windowsHide: true,
    });
    return { stdout: result.stdout, stderr: result.stderr, code: 0 };
  } catch (error) {
    if (signal?.aborted) throw error;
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
async function runTool(tool: ToolName, directory: string, report: string, processEnv: NodeJS.ProcessEnv, signal: AbortSignal): Promise<ToolResult> {
  try {
    if (tool === "semgrep") {
      const result = await command("semgrep", ["scan", "--config", "p/default", "--config", "/opt/vorqara/semgrep.yml", "--json", "--metrics=off", "--no-git-ignore", "--disable-nosem", directory], directory, processEnv, signal);
      if (result.code !== 0) throw new Error("Semgrep execution failed");
      if (!result.stdout.trim()) throw new Error("Semgrep returned no JSON output");
      const parsed = parseJson(result.stdout);
      return { tool, status: "completed", findings: normalizeSemgrep(parsed) };
    }
    if (tool === "osv-scanner") {
      const result = await command("osv-scanner", ["scan", "source", "-r", "--no-ignore", "--config=/opt/vorqara/osv-scanner.toml", "--format", "json", directory], directory, processEnv, signal);
      if (result.code !== 0 && result.code !== 1) throw new Error("OSV-Scanner execution failed or no supported package manifests were found");
      if (!result.stdout.trim()) throw new Error("OSV-Scanner returned no JSON output");
      const parsed = parseJson(result.stdout);
      return { tool, status: "completed", findings: normalizeOsv(parsed) };
    }
    const result = await command("gitleaks", ["dir", "--config", "/opt/vorqara/gitleaks.toml", "--gitleaks-ignore-path", "/opt/vorqara/gitleaks-ignore", "--ignore-gitleaks-allow", "--report-format", "json", "--report-path", report, "--redact=100", "--timeout=120", directory], directory, processEnv, signal);
    const raw = await readFile(report, "utf8");
    return { tool, status: "completed", findings: normalizeGitleaks(parseJson(raw)) };
  } catch {
    if (signal.aborted) throw new Error("Scanner lease lost");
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

async function processJob(job: Job, repositoryToken: string, signal: AbortSignal): Promise<void> {
  if (!/^(?![-.])(?!.*\.\.)(?!.*\\)(?!.*\s)[A-Za-z0-9._/-]{1,200}$/.test(job.requestedRef) ||
      !repositoryToken || repositoryToken.length < 10) {
    throw new Error("Claimed repository metadata failed validation");
  }
  const cloneUrl = validateCloneUrl(job.provider, job.cloneUrl, process.env.SCANNER_GITLAB_BASE_URL || 'https://gitlab.com');
  const root = await mkdtemp(join(tmpdir(), "vorqara-scan-"));
  const checkout = join(root, "source");
  const jobHome = join(root, "home");
  const askpass = join(root, "git-askpass.sh");
  const isolatedDirectories = { home: jobHome, temp: root };
  try {
    await mkdir(jobHome, { mode: 0o700 });
    await writeFile(askpass,
      '#!/bin/sh\ncase "$1" in *Username*) if [ "$SCANNER_GIT_PROVIDER" = "gitlab" ]; then printf "%s\\n" "oauth2"; else printf "%s\\n" "x-access-token"; fi ;; *) printf "%s\\n" "$REPOSITORY_ACCESS_TOKEN" ;; esac\n',
      { mode: 0o700 },
    );
    const checkoutEnv = buildGitProcessEnv(process.env, isolatedDirectories, {
      askpass, provider: job.provider, repositoryToken,
    });
    const scannerEnv = buildScannerProcessEnv(process.env, isolatedDirectories);
    const init = await command("git", ["init", "--quiet", checkout], root, scannerEnv, signal);
    if (init.code !== 0) throw new Error("Repository checkout failed");
    const remote = await command("git", ["remote", "add", "origin", cloneUrl], checkout, scannerEnv, signal);
    if (remote.code !== 0) throw new Error("Repository checkout failed");
    // Request a blobless, shallow fetch so file contents are not downloaded
    // until the immutable tree has passed the source-size preflight.
    await command("git", ["config", "remote.origin.promisor", "true"], checkout, scannerEnv, signal);
    await command("git", ["config", "remote.origin.partialclonefilter", "blob:none"], checkout, scannerEnv, signal);
    const fetch = await command("git", [
      "-c", "credential.helper=", "-c", "http.followRedirects=false",
      "-c", "protocol.version=2", "fetch", "--filter=blob:none", "--depth=1",
      "--no-tags", "origin", job.requestedRef,
    ], checkout, checkoutEnv, signal);
    if (fetch.code !== 0 || /filtering not recognized|filter.*not supported|filter.*unsupported/i.test(fetch.stderr)) {
      throw new Error("Repository checkout failed: partial clone filtering is required");
    }
    const resolved = await command("git", ["rev-parse", "--verify", "FETCH_HEAD^{commit}"], checkout, scannerEnv, signal);
    const commitSha = resolved.stdout.trim().toLowerCase();
    if (resolved.code !== 0 || !/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(commitSha)) {
      throw new Error("Repository checkout failed: immutable commit could not be resolved");
    }
    const tree = await command("git", ["ls-tree", "-r", "-z", commitSha], checkout, scannerEnv, signal);
    if (tree.code !== 0) throw new Error("Repository checkout failed: source tree preflight unavailable");
    parseGitTreeFileCount(tree.stdout);
    const materialize = await command("git", ["checkout", "--force", "--detach", commitSha], checkout, checkoutEnv, signal);
    if (materialize.code !== 0) throw new Error("Repository checkout failed");
    await unlink(askpass).catch(() => undefined);
    await rm(join(checkout, ".git"), { recursive: true, force: true });
    await sanitizeRepositoryTree(checkout);
    const results: ToolResult[] = [];
    for (const tool of ["semgrep", "osv-scanner", "gitleaks"] as const) {
      results.push(await runTool(tool, checkout, join(root, "gitleaks-report.json"), scannerEnv, signal));
    }
    if (signal.aborted) throw new Error("Scanner lease lost");
    await api("/api/internal/scanner/jobs/complete", {
      jobId: job.id, tenantId: job.tenantId, workerId: WORKER_ID, attemptToken: job.attemptToken, commitSha, tools: results,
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
      const job = claimed.job;
      const controller = new AbortController();
      const heartbeatTimer = setInterval(() => {
        void api<{ renewed: boolean }>("/api/internal/scanner/jobs/heartbeat", {
          jobId: job.id, tenantId: job.tenantId, workerId: WORKER_ID, attemptToken: job.attemptToken,
        }).then((result) => {
          if (!result.renewed) controller.abort();
        }).catch(() => {
          // Fail closed: stop work if the lease cannot be confirmed.
          controller.abort();
        });
      }, 60_000);
      try {
        if (!claimed.repositoryToken) throw new Error("Claimed job has no repository access token");
        await processJob(job, claimed.repositoryToken, controller.signal);
      } catch (error) {
        if (!controller.signal.aborted) {
          const errorCode = classifyScanFailure(error);
          await api("/api/internal/scanner/jobs/fail", {
            jobId: job.id, tenantId: job.tenantId, workerId: WORKER_ID, attemptToken: job.attemptToken, errorCode,
          }).catch(() => undefined);
        }
        console.error("Scanner job failed; lease recovery will handle retry or terminal failure.");
      } finally {
        clearInterval(heartbeatTimer);
      }
    } catch {
      console.error("Scanner worker could not claim or process a job.");
      await sleep(POLL_MS);
    }
  }
}
main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : "Scanner worker stopped");
  process.exitCode = 1;
});
