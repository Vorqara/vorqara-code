import { BadRequestException, ConflictException, Injectable, NotFoundException } from "@nestjs/common";
import { DatabaseService } from "../database/database.service";
import { GithubAppService } from "../integrations/github-app.service";
import { GitlabIntegrationService } from "../integrations/gitlab-integration.service";

const TOOLS = ["semgrep", "osv-scanner", "gitleaks"] as const;
type ToolName = typeof TOOLS[number];
type Severity = "critical" | "high" | "medium" | "low" | "info";
type FindingInput = {
  externalId: string; title: string; description?: string;
  severity: Severity; filePath?: string;
};
type ToolResult = { tool: ToolName; status: "completed" | "failed"; findings: FindingInput[] };

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}
function cleanFinding(value: unknown): FindingInput {
  if (!isRecord(value) || typeof value.externalId !== "string" ||
      typeof value.title !== "string" ||
      !["critical", "high", "medium", "low", "info"].includes(String(value.severity))) {
    throw new BadRequestException("A scanner finding is missing required normalized fields");
  }
  const externalId = value.externalId.slice(0, 500).trim();
  const title = value.title.slice(0, 500).trim();
  const description = typeof value.description === "string" ? value.description.slice(0, 2000) : undefined;
  const filePath = typeof value.filePath === "string" ? value.filePath.slice(0, 1000) : undefined;
  if (!externalId || !title || (filePath && (
    filePath.startsWith("/") || /^[A-Za-z]:/.test(filePath) || filePath.includes("\\") ||
    filePath.split("/").some((segment) => segment === "." || segment === "..")
  ))) {
    throw new BadRequestException("A scanner finding contains invalid identifiers or paths");
  }
  return { externalId, title, description, severity: value.severity as Severity, filePath };
}

@Injectable()
export class ScannerWorkerService {
  constructor(private readonly db: DatabaseService, private readonly github: GithubAppService, private readonly gitlab: GitlabIntegrationService) {}

  async heartbeat(input: { jobId: string; tenantId: string; workerId: string; attemptToken: string }) {
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(input.jobId) ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(input.tenantId) ||
        !/^[A-Za-z0-9._:-]{8,128}$/.test(input.workerId) ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(input.attemptToken)) {
      throw new BadRequestException("Invalid scan heartbeat payload");
    }
    const renewed = await this.db.heartbeatScanJob(input.jobId, input.tenantId, input.workerId, input.attemptToken, 900);
    return { renewed };
  }

  async fail(input: { jobId: string; tenantId: string; workerId: string; attemptToken: string; errorCode: string }) {
    const allowed = [
      "checkout_failed", "scanner_execution_failed", "resource_limit_exceeded",
      "provider_auth_failed", "worker_internal_error", "lease_lost",
    ];
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(input.jobId) ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(input.tenantId) ||
        !/^[A-Za-z0-9._:-]{8,128}$/.test(input.workerId) ||
        !allowed.includes(input.errorCode) || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(input.attemptToken)) {
      throw new BadRequestException("Invalid scan failure payload");
    }
    const reported = await this.db.failScanJob(input.jobId, input.tenantId, input.workerId, input.attemptToken, input.errorCode);
    return { reported };
  }

  async claim(workerId: string) {
    if (!/^[A-Za-z0-9._:-]{8,128}$/.test(workerId)) {
      throw new BadRequestException("A valid scanner worker ID is required");
    }
    const job = await this.db.claimScanJob(workerId, 900);
    if (!job) return { job: null };
    const provider = String(job.provider);
    let repositoryToken: string;
    try {
      if (provider === "github") {
        repositoryToken = await this.github.createInstallationAccessToken(String(job.installation_id));
      } else if (provider === "gitlab") {
        repositoryToken = await this.gitlab.workerAccessToken(String(job.tenant_id), String(job.gitlab_connection_id));
      } else {
        throw new Error("Unsupported repository provider");
      }
    } catch {
      // The row is already leased. Report a safe, non-secret failure code so
      // it can be retried after bounded backoff or marked terminal at attempt 3.
      await this.db.failScanJob(String(job.job_id), String(job.tenant_id), workerId, String(job.attempt_token), "provider_auth_failed").catch(() => false);
      throw new BadRequestException("Repository credentials could not be issued for this scan");
    }
    return {
      job: {
        id: String(job.job_id), tenantId: String(job.tenant_id),
        repositoryId: String(job.repository_id), provider,
        cloneUrl: String(job.clone_url),
        owner: String(job.owner_login), name: String(job.repository_name),
        defaultBranch: job.default_branch ? String(job.default_branch) : null,
        requestedRef: String(job.requested_ref), attempts: Number(job.attempts), attemptToken: String(job.attempt_token),
      },
      repositoryToken,
    };
  }

  async complete(input: { jobId: string; tenantId: string; workerId: string; attemptToken: string; commitSha: string; tools: ToolResult[] }) {
    if (!/^[0-9a-f-]{36}$/i.test(input.jobId) || !/^[0-9a-f-]{36}$/i.test(input.tenantId) ||
        !/^[A-Za-z0-9._:-]{8,128}$/.test(input.workerId) ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(input.attemptToken) || !/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(input.commitSha) || !Array.isArray(input.tools) || input.tools.length !== TOOLS.length) {
      throw new BadRequestException("Invalid scan completion payload");
    }
    const seen = new Set<string>();
    const tools = input.tools.map((item) => {
      if (!isRecord(item) || !TOOLS.includes(item.tool as ToolName) ||
          !["completed", "failed"].includes(String(item.status)) || !Array.isArray(item.findings) ||
          item.findings.length > 250 || seen.has(String(item.tool))) {
        throw new BadRequestException("Each scanner must return one valid normalized result");
      }
      seen.add(String(item.tool));
      const findings = item.findings.map(cleanFinding);
      const findingIds = new Set(findings.map((finding) => finding.externalId));
      if (findingIds.size !== findings.length) {
        throw new BadRequestException("A scanner result contains duplicate finding identifiers");
      }
      return {
        tool: item.tool as ToolName,
        status: item.status as "completed" | "failed",
        findings,
      };
    });
    if (seen.size !== TOOLS.length) throw new BadRequestException("Results from all three scanners are required");

    const tenantId = await this.db.withTenant(input.tenantId, async (run) => {
      const jobResult = await run(
        `SELECT id, tenant_id, repository_id, requested_by, worker_id, lease_token, lease_expires_at, status, commit_sha
         FROM app.scan_jobs WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
        [input.tenantId, input.jobId],
      );
      const job = jobResult.rows[0];
      if (!job) throw new NotFoundException("Scan job not found");
      if (job.status !== "running" || job.worker_id !== input.workerId || job.lease_token !== input.attemptToken ||
          (job.commit_sha && String(job.commit_sha).toLowerCase() !== input.commitSha.toLowerCase()) ||
          !job.lease_expires_at || new Date(job.lease_expires_at).getTime() <= Date.now()) {
        throw new ConflictException("The scan worker lease is no longer valid");
      }
      const allCompleted = tools.every((item) => item.status === "completed");
      for (const item of tools) {
        const scan = await run(
          `INSERT INTO app.scans (tenant_id, repository_id, scan_job_id, tool, status, started_at, finished_at)
           VALUES ($1, (SELECT repository_id FROM app.scan_jobs WHERE tenant_id = $1 AND id = $2),
                   $2, $3, $4, now(), now()) RETURNING id`,
          [input.tenantId, input.jobId, item.tool, item.status],
        );
        const scanId = scan.rows[0]?.id;
        if (!scanId) throw new Error("Scanner result record was not created");
        // Serialize lifecycle reconciliation for this repository/tool pair.
        await run("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [
          `${input.tenantId}:${String(job.repository_id)}:${item.tool}`,
        ]);
        const reopenedCandidates = item.findings.length
          ? await run(
              `SELECT id, external_key FROM app.canonical_findings
               WHERE tenant_id=$1 AND repository_id=$2 AND tool=$3
                 AND state='resolved' AND external_key=ANY($4::text[])
               FOR UPDATE`,
              [input.tenantId, String(job.repository_id), item.tool, item.findings.map((finding) => finding.externalId)],
            )
          : { rows: [] };
        if (item.findings.length) {
          await run(
            `WITH incoming AS (
               SELECT finding.external_id, finding.title, finding.description,
                      finding.severity, finding.file_path
               FROM jsonb_to_recordset($4::jsonb) AS finding(
                 external_id text, title text, description text, severity text, file_path text
               )
             ), upserted AS (
               INSERT INTO app.canonical_findings
                 (tenant_id, repository_id, tool, fingerprint, external_key,
                  title, description, severity, file_path, first_seen_at, last_seen_at)
               SELECT $1, $5, $3,
                 encode(digest($3 || chr(31) || i.external_id, 'sha256'), 'hex'),
                 i.external_id, i.title, i.description, i.severity, i.file_path, now(), now()
               FROM incoming i
               ON CONFLICT (tenant_id, repository_id, tool, fingerprint)
               DO UPDATE SET
                 title = EXCLUDED.title,
                 description = EXCLUDED.description,
                 severity = EXCLUDED.severity,
                 file_path = EXCLUDED.file_path,
                 last_seen_at = now(),
                 state = CASE WHEN app.canonical_findings.state = 'resolved'
                              THEN 'open' ELSE app.canonical_findings.state END,
                 resolved_at = CASE WHEN app.canonical_findings.state = 'resolved'
                                    THEN NULL ELSE app.canonical_findings.resolved_at END,
                 updated_at = now()
               RETURNING id, external_key
             )
             INSERT INTO app.findings
               (tenant_id, scan_id, canonical_finding_id, tool, external_id,
                title, description, severity, file_path)
             SELECT $1, $2, u.id, $3, i.external_id,
                    i.title, i.description, i.severity, i.file_path
             FROM incoming i
             JOIN upserted u ON u.external_key = i.external_id
             ON CONFLICT (scan_id, external_id) DO NOTHING`,
            [input.tenantId, scanId, item.tool, JSON.stringify(item.findings.map((finding) => ({
              external_id: finding.externalId, title: finding.title,
              description: finding.description ?? null, severity: finding.severity,
              file_path: finding.filePath ?? null,
            }))), String(job.repository_id)],
          );
          if (reopenedCandidates.rows.length > 0) {
            await run(
              `INSERT INTO app.audit_log (tenant_id, actor_id, action, detail)
               VALUES ($1, $2, 'finding.reopened_after_rescan',
                 jsonb_build_object('scan_job_id', $3::text, 'tool', $4, 'canonical_finding_ids', $5::jsonb))`,
              [input.tenantId, job.requested_by, input.jobId, item.tool,
                JSON.stringify(reopenedCandidates.rows.map((row) => String(row.id)))],
            );
          }
        }
        // Only a successful, complete tool run may resolve missing canonical findings.
        // Manual triage and false-positive decisions are preserved.
        if (item.status === "completed") {
          const reconciled = await run(
            `UPDATE app.canonical_findings AS cf
             SET state = 'resolved', resolved_at = now(), updated_at = now()
             WHERE cf.tenant_id = $1
               AND cf.repository_id = $2
               AND cf.tool = $3
               AND cf.state = 'open'
               AND NOT EXISTS (
                 SELECT 1
                 FROM app.findings current_f
                 JOIN app.scans current_s
                   ON current_s.tenant_id = current_f.tenant_id
                  AND current_s.id = current_f.scan_id
                 WHERE current_f.tenant_id = $1
                   AND current_s.scan_job_id = $4
                   AND current_s.tool = $3
                   AND current_f.canonical_finding_id = cf.id
               )
             RETURNING cf.id`,
            [input.tenantId, String(job.repository_id), item.tool, input.jobId],
          );
          if (reconciled.rows.length > 0) {
            await run(
              `INSERT INTO app.audit_log (tenant_id, actor_id, action, detail)
               VALUES ($1, $2, 'finding.auto_resolved_after_scan',
                 jsonb_build_object('scan_job_id', $3::text, 'tool', $4, 'count', $5))`,
              [input.tenantId, job.requested_by, input.jobId, item.tool, reconciled.rows.length],
            );
          }
        }
      }
      const policyResult = await run(
        "SELECT id,fail_on_severity,fail_on_scanner_error FROM app.scan_policies WHERE tenant_id=$1 AND enabled=true LIMIT 1",
        [input.tenantId],
      );
      let policyStatus = "not_evaluated";
      if (policyResult.rows[0]) {
        const policy = policyResult.rows[0];
        const severities = ["critical","high","medium","low","info"];
        const threshold = severities.indexOf(String(policy.fail_on_severity));
        const blockingSeverities = severities.slice(0, threshold + 1);
        const counts = await run(
          "SELECT COUNT(*)::int AS blocking_count FROM app.findings f " +
          "JOIN app.scans s ON s.tenant_id=f.tenant_id AND s.id=f.scan_id " +
          "WHERE f.tenant_id=$1 AND s.scan_job_id=$2 AND f.severity=ANY($3::text[])",
          [input.tenantId,input.jobId,blockingSeverities],
        );
        const blockingCount = Number(counts.rows[0]?.blocking_count ?? 0);
        const scannerFailures = tools.filter((item) => item.status === "failed").length;
        policyStatus = blockingCount > 0 || (scannerFailures > 0 && policy.fail_on_scanner_error === true)
          ? "failed" : scannerFailures > 0 ? "warning" : "passed";
        await run(
          "INSERT INTO app.scan_policy_evaluations (tenant_id,scan_job_id,policy_id,status,blocking_finding_count,scanner_failure_count,detail) " +
          "VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb)",
          [input.tenantId,input.jobId,policy.id,policyStatus,blockingCount,scannerFailures,
            JSON.stringify({ failOnSeverity: policy.fail_on_severity, failOnScannerError: policy.fail_on_scanner_error, blockingSeverities })],
        );
      }
      await run(
        `UPDATE app.scan_jobs SET status = $3, policy_status=$5, worker_id = NULL, lease_token = NULL, lease_expires_at = NULL,
           finished_at = now(), error_code = $4, commit_sha = $6 WHERE tenant_id = $1 AND id = $2`,
        [input.tenantId, input.jobId, allCompleted ? "completed" : "failed",
          allCompleted ? null : "scanner_execution_failed", policyStatus, input.commitSha.toLowerCase()],
      );
      await run(
        `INSERT INTO app.audit_log (tenant_id, actor_id, action, detail)
         VALUES ($1, $2, 'scan.completed', jsonb_build_object('scan_job_id', $3::text, 'status', $4, 'policy_status', $5))`,
        [input.tenantId, job.requested_by, input.jobId, allCompleted ? "completed" : "failed", policyStatus],
      );
      return input.tenantId;
    });
    return { accepted: true, tenantId };
  }
}
