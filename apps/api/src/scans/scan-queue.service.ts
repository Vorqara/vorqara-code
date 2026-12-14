import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException, HttpException, HttpStatus } from "@nestjs/common";
import { DatabaseService } from "../database/database.service";
import { WorkspaceAuthContext } from "../auth/workspace-auth.guard";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const REF = /^(?![-.])(?!.*\.\.)(?!.*\/$)(?!.*\\)(?!.*[\s~^:?*\[])(?!.*\.lock$)[A-Za-z0-9._/-]{1,200}$/;

@Injectable()
export class ScanQueueService {
  constructor(private readonly db: DatabaseService) {}

  async create(context: WorkspaceAuthContext, input: { githubRepositoryId?: string; gitlabProjectId?: string; requestedRef?: string }) {
    if (!["owner", "admin", "member"].includes(context.role)) throw new ForbiddenException("Viewer access cannot start scans");
    const githubSelected = typeof input.githubRepositoryId === "string";
    const gitlabSelected = typeof input.gitlabProjectId === "string";
    if (githubSelected === gitlabSelected ||
        (githubSelected && !UUID.test(input.githubRepositoryId!)) ||
        (gitlabSelected && !UUID.test(input.gitlabProjectId!))) {
      throw new BadRequestException("Provide exactly one valid GitHub repository ID or GitLab project ID");
    }

    return this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      let provider: "github" | "gitlab";
      let githubRepositoryId: string | null = null;
      let gitlabProjectId: string | null = null;
      let repositoryId: string;
      let defaultBranch: string | null;
      if (githubSelected) {
        const repository = await run(
          `SELECT id, scan_repository_id, default_branch FROM app.github_repositories
           WHERE tenant_id = $1 AND id = $2 AND disconnected_at IS NULL
             AND archived = false AND scan_repository_id IS NOT NULL LIMIT 1`,
          [context.workspaceId, input.githubRepositoryId],
        );
        const row = repository.rows[0];
        if (!row) throw new NotFoundException("Active GitHub repository not found in this workspace");
        provider = "github";
        githubRepositoryId = String(row.id);
        repositoryId = String(row.scan_repository_id);
        defaultBranch = row.default_branch ? String(row.default_branch) : null;
      } else {
        const projectResult = await run(
          `SELECT gp.id, gp.name, gp.http_url_to_repo, gp.default_branch
           FROM app.gitlab_projects gp
           JOIN app.gitlab_connections gc ON gc.tenant_id = gp.tenant_id AND gc.id = gp.connection_id
           WHERE gp.tenant_id = $1 AND gp.id = $2 AND gp.disconnected_at IS NULL
             AND gp.archived = false AND gc.status = 'active' LIMIT 1`,
          [context.workspaceId, input.gitlabProjectId],
        );
        const project = projectResult.rows[0];
        if (!project) throw new NotFoundException("Active GitLab project not found in this workspace");
        provider = "gitlab";
        gitlabProjectId = String(project.id);
        defaultBranch = project.default_branch ? String(project.default_branch) : null;
        const sharedRepository = await run(
          `INSERT INTO app.repositories (tenant_id, name, remote_url) VALUES ($1, $2, $3)
           ON CONFLICT (tenant_id, remote_url) DO UPDATE SET name = EXCLUDED.name RETURNING id`,
          [context.workspaceId, String(project.name), String(project.http_url_to_repo)],
        );
        if (!sharedRepository.rows[0]?.id) throw new Error("GitLab repository identity could not be created");
        repositoryId = String(sharedRepository.rows[0].id);
      }

      await run("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [context.workspaceId]);
      const pending = await run(
        `SELECT COUNT(*)::int AS tenant_pending,
                COUNT(*) FILTER (WHERE requested_by = $2)::int AS member_pending
         FROM app.scan_jobs WHERE tenant_id = $1 AND status IN ('queued', 'running')`,
        [context.workspaceId, context.identityId],
      );
      const counts = pending.rows[0];
      if (Number(counts?.tenant_pending ?? 0) >= 50 || Number(counts?.member_pending ?? 0) >= 5) {
        throw new HttpException("The workspace or member has reached the active scan queue limit", HttpStatus.TOO_MANY_REQUESTS);
      }
      const requestedRef = input.requestedRef?.trim() || defaultBranch || "";
      if (!REF.test(requestedRef) || requestedRef.length > 200) throw new BadRequestException("The requested branch or tag is invalid");
      const created = await run(
        `INSERT INTO app.scan_jobs
          (tenant_id, provider, github_repository_id, gitlab_project_id, repository_id, requested_by, requested_ref)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, status, requested_ref, created_at`,
        [context.workspaceId, provider, githubRepositoryId, gitlabProjectId, repositoryId, context.identityId, requestedRef],
      );
      const job = created.rows[0];
      await run(
        `INSERT INTO app.audit_log (tenant_id, actor_id, action, detail)
         VALUES ($1, $2, 'scan.requested', jsonb_build_object('scan_job_id', $3::text, 'provider', $4))`,
        [context.workspaceId, context.identityId, job.id, provider],
      );
      return { id: String(job.id), provider, status: String(job.status), requestedRef: String(job.requested_ref), createdAt: job.created_at };
    });
  }

  /** Queue a fresh scan using the exact repository and ref from a prior terminal scan. */
  async rescan(context: WorkspaceAuthContext, jobId: string) {
    if (!UUID.test(jobId)) throw new BadRequestException("A valid scan job ID is required");
    const previous = await this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      const result = await run(
        `SELECT provider, github_repository_id, gitlab_project_id, requested_ref, status
         FROM app.scan_jobs WHERE tenant_id = $1 AND id = $2 LIMIT 1`,
        [context.workspaceId, jobId],
      );
      const row = result.rows[0];
      if (!row) throw new NotFoundException("Scan job not found in this workspace");
      if (![ "completed", "failed", "cancelled" ].includes(String(row.status))) {
        throw new ConflictException("A scan can only be repeated after the previous job reaches a terminal state");
      }
      return { ...(row.provider === 'gitlab' ? { gitlabProjectId: String(row.gitlab_project_id) } : { githubRepositoryId: String(row.github_repository_id) }), requestedRef: String(row.requested_ref) };
    });
    // Reuse normal admission, quota, active-repository and ref validation.
    return this.create(context, previous);
  }

  async list(context: WorkspaceAuthContext) {
    return this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      const result = await run(
        `SELECT j.id, j.status, j.requested_ref, j.attempts, j.error_code,
                j.created_at, j.started_at, j.finished_at, j.policy_status, j.provider, j.commit_sha,\n                COALESCE(gr.full_name, gp.path_with_namespace) AS full_name,
                COUNT(DISTINCT f.id)::int AS finding_count
         FROM app.scan_jobs j
         LEFT JOIN app.github_repositories gr
           ON gr.tenant_id = j.tenant_id AND gr.id = j.github_repository_id
         LEFT JOIN app.gitlab_projects gp
           ON gp.tenant_id = j.tenant_id AND gp.id = j.gitlab_project_id
         LEFT JOIN app.scans s ON s.tenant_id = j.tenant_id AND s.scan_job_id = j.id
         LEFT JOIN app.findings f ON f.tenant_id = s.tenant_id AND f.scan_id = s.id
         WHERE j.tenant_id = $1
         GROUP BY j.id, gr.full_name, gp.path_with_namespace
         ORDER BY j.created_at DESC
         LIMIT 100`,
        [context.workspaceId],
      );
      return result.rows.map((row) => ({
        id: String(row.id), provider: String(row.provider), repository: String(row.full_name), status: String(row.status),
        requestedRef: String(row.requested_ref), commitSha: row.commit_sha ? String(row.commit_sha) : null, attempts: Number(row.attempts),
        findingCount: Number(row.finding_count), policyStatus: String(row.policy_status), errorCode: row.error_code ? String(row.error_code) : null,
        createdAt: row.created_at, startedAt: row.started_at, finishedAt: row.finished_at,
      }));
    });
  }
  async findings(context: WorkspaceAuthContext, jobId: string) {
    if (!UUID.test(jobId)) throw new BadRequestException("A valid scan job ID is required");
    return this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      const result = await run(
        `SELECT f.id, f.tool, f.external_id, f.title, f.description, f.severity,
                cf.state, f.file_path, f.detected_at, cf.resolved_at,
                cf.id AS canonical_finding_id
         FROM app.findings f
         JOIN app.scans s ON s.tenant_id = f.tenant_id AND s.id = f.scan_id
         JOIN app.canonical_findings cf
           ON cf.tenant_id = f.tenant_id AND cf.id = f.canonical_finding_id
         WHERE f.tenant_id = $1 AND s.scan_job_id = $2
         ORDER BY CASE f.severity
           WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3
           WHEN 'low' THEN 4 ELSE 5 END, f.detected_at DESC
         LIMIT 1000`,
        [context.workspaceId, jobId],
      );
      return result.rows.map((row) => ({
        id: String(row.id), tool: String(row.tool), externalId: String(row.external_id),
        title: String(row.title), description: row.description ? String(row.description) : null,
        severity: String(row.severity), state: String(row.state),
        filePath: row.file_path ? String(row.file_path) : null,
        detectedAt: row.detected_at, resolvedAt: row.resolved_at,
      }));
    });
  }

  async triage(context: WorkspaceAuthContext, jobId: string, findingId: string, state: string) {
    if (!["owner", "admin", "member"].includes(context.role)) {
      throw new ForbiddenException("Viewer access cannot change finding state");
    }
    if (!UUID.test(jobId) || !UUID.test(findingId) ||
        !["triaged", "in_progress", "resolved", "false_positive"].includes(state)) {
      throw new BadRequestException("Invalid finding triage request");
    }
    return this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      const updated = await run(
        `UPDATE app.canonical_findings cf
         SET state = $4,
             resolved_at = CASE WHEN $4 = 'resolved' THEN now() ELSE NULL END,
             updated_at = now()
         WHERE cf.tenant_id = $1
           AND cf.id = (
             SELECT f.canonical_finding_id
             FROM app.findings f
             JOIN app.scans s ON s.tenant_id = f.tenant_id AND s.id = f.scan_id
             WHERE f.tenant_id = $1 AND f.id = $3 AND s.scan_job_id = $2
           )
         RETURNING cf.id, cf.state, cf.resolved_at`,
        [context.workspaceId, jobId, findingId, state],
      );
      const row = updated.rows[0];
      if (!row) throw new NotFoundException("Finding not found in this scan");
      await run(
        `INSERT INTO app.audit_log (tenant_id, actor_id, action, detail)
         VALUES ($1, $2, 'finding.state_changed',
           jsonb_build_object('finding_id', $3::text, 'scan_job_id', $4::text, 'state', $5))`,
        [context.workspaceId, context.identityId, findingId, jobId, state],
      );
      return { id: String(row.id), state: String(row.state), resolvedAt: row.resolved_at };
    });
  }

  async getPolicy(context: WorkspaceAuthContext) {
    return this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      const result = await run(
        "SELECT enabled,fail_on_severity,fail_on_scanner_error,updated_at FROM app.scan_policies WHERE tenant_id=$1 LIMIT 1",
        [context.workspaceId],
      );
      const row = result.rows[0];
      return row ? {
        configured: true, enabled: row.enabled === true,
        failOnSeverity: String(row.fail_on_severity),
        failOnScannerError: row.fail_on_scanner_error === true,
        updatedAt: row.updated_at,
      } : { configured: false, enabled: false, failOnSeverity: "high", failOnScannerError: true, updatedAt: null };
    });
  }

  async updatePolicy(context: WorkspaceAuthContext, input: { enabled: boolean; failOnSeverity: string; failOnScannerError: boolean }) {
    if (context.role !== "owner" && context.role !== "admin") throw new ForbiddenException("Workspace owner or admin access is required to change scan policy");
    if (typeof input.enabled !== "boolean" || typeof input.failOnScannerError !== "boolean" ||
        !["critical","high","medium","low","info"].includes(input.failOnSeverity)) {
      throw new BadRequestException("Scan policy settings are invalid");
    }
    return this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      const result = await run(
        "INSERT INTO app.scan_policies (tenant_id,enabled,fail_on_severity,fail_on_scanner_error,created_by,updated_by) " +
        "VALUES ($1,$2,$3,$4,$5,$5) ON CONFLICT (tenant_id) DO UPDATE SET " +
        "enabled=EXCLUDED.enabled,fail_on_severity=EXCLUDED.fail_on_severity,fail_on_scanner_error=EXCLUDED.fail_on_scanner_error,updated_by=EXCLUDED.updated_by,updated_at=now() " +
        "RETURNING enabled,fail_on_severity,fail_on_scanner_error,updated_at",
        [context.workspaceId,input.enabled,input.failOnSeverity,input.failOnScannerError,context.identityId],
      );
      await run(
        "INSERT INTO app.audit_log (tenant_id,actor_id,action,detail) VALUES ($1,$2,'scan.policy.updated',$3::jsonb)",
        [context.workspaceId,context.identityId,JSON.stringify(input)],
      );
      const row=result.rows[0];
      return { configured:true,enabled:row.enabled,failOnSeverity:row.fail_on_severity,failOnScannerError:row.fail_on_scanner_error,updatedAt:row.updated_at };
    });
  }

  async policyEvaluation(context: WorkspaceAuthContext, jobId: string) {
    if (!UUID.test(jobId)) throw new BadRequestException("A valid scan job ID is required");
    return this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      const result = await run(
        "SELECT j.id AS scan_job_id,j.policy_status,e.status,e.blocking_finding_count,e.scanner_failure_count,e.detail,e.evaluated_at " +
        "FROM app.scan_jobs j LEFT JOIN app.scan_policy_evaluations e ON e.tenant_id=j.tenant_id AND e.scan_job_id=j.id " +
        "WHERE j.tenant_id=$1 AND j.id=$2",
        [context.workspaceId,jobId],
      );
      const row=result.rows[0];
      if (!row) throw new NotFoundException("Scan job not found in this workspace");
      return { scanJobId:String(row.scan_job_id),status:String(row.status ?? row.policy_status),blockingFindingCount:Number(row.blocking_finding_count ?? 0),scannerFailureCount:Number(row.scanner_failure_count ?? 0),detail:row.detail ?? {},evaluatedAt:row.evaluated_at ?? null };
    });
  }

}
