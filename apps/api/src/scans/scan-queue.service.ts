import { BadRequestException, ForbiddenException, Injectable, NotFoundException, TooManyRequestsException } from "@nestjs/common";
import { DatabaseService } from "../database/database.service";
import { WorkspaceAuthContext } from "../auth/workspace-auth.guard";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const REF = /^(?![-.])(?!.*\.\.)(?!.*\/$)(?!.*\\)(?!.*[\s~^:?*\[])(?!.*\.lock$)[A-Za-z0-9._/-]{1,200}$/;

@Injectable()
export class ScanQueueService {
  constructor(private readonly db: DatabaseService) {}

  async create(context: WorkspaceAuthContext, input: { githubRepositoryId: string; requestedRef?: string }) {
    if (!["owner", "admin", "member"].includes(context.role)) {
      throw new ForbiddenException("Viewer access cannot start scans");
    }
    if (!UUID.test(input.githubRepositoryId)) throw new BadRequestException("A valid repository ID is required");

    return this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      const repository = await run(
        `SELECT id, scan_repository_id, default_branch
         FROM app.github_repositories
         WHERE tenant_id = $1 AND id = $2 AND disconnected_at IS NULL
           AND archived = false AND scan_repository_id IS NOT NULL
         LIMIT 1`,
        [context.workspaceId, input.githubRepositoryId],
      );
      const row = repository.rows[0];
      if (!row) throw new NotFoundException("Active GitHub repository not found in this workspace");
      const pending = await run(
        `SELECT COUNT(*)::int AS tenant_pending,
                COUNT(*) FILTER (WHERE requested_by = $2)::int AS member_pending
         FROM app.scan_jobs
         WHERE tenant_id = $1 AND status IN ('queued', 'running')`,
        [context.workspaceId, context.identityId],
      );
      const counts = pending.rows[0];
      if (Number(counts?.tenant_pending ?? 0) >= 50 || Number(counts?.member_pending ?? 0) >= 5) {
        throw new TooManyRequestsException("The workspace or member has reached the active scan queue limit");
      }
      const requestedRef = input.requestedRef?.trim() || String(row.default_branch);
      if (!REF.test(requestedRef) || requestedRef.length > 200) {
        throw new BadRequestException("The requested branch or tag is invalid");
      }
      const created = await run(
        `INSERT INTO app.scan_jobs
          (tenant_id, github_repository_id, repository_id, requested_by, requested_ref)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, status, requested_ref, created_at`,
        [context.workspaceId, row.id, row.scan_repository_id, context.identityId, requestedRef],
      );
      const job = created.rows[0];
      await run(
        `INSERT INTO app.audit_log (tenant_id, actor_id, action, detail)
         VALUES ($1, $2, 'scan.requested', jsonb_build_object('scan_job_id', $3::text))`,
        [context.workspaceId, context.identityId, job.id],
      );
      return { id: String(job.id), status: String(job.status), requestedRef: String(job.requested_ref), createdAt: job.created_at };
    });
  }

  async list(context: WorkspaceAuthContext) {
    return this.db.withMembership(context.identityId, context.workspaceId, async (run) => {
      const result = await run(
        `SELECT j.id, j.status, j.requested_ref, j.attempts, j.error_code,
                j.created_at, j.started_at, j.finished_at, gr.full_name,
                COUNT(DISTINCT f.id)::int AS finding_count
         FROM app.scan_jobs j
         JOIN app.github_repositories gr
           ON gr.tenant_id = j.tenant_id AND gr.id = j.github_repository_id
         LEFT JOIN app.scans s ON s.tenant_id = j.tenant_id AND s.scan_job_id = j.id
         LEFT JOIN app.findings f ON f.tenant_id = s.tenant_id AND f.scan_id = s.id
         WHERE j.tenant_id = $1
         GROUP BY j.id, gr.full_name
         ORDER BY j.created_at DESC
         LIMIT 100`,
        [context.workspaceId],
      );
      return result.rows.map((row) => ({
        id: String(row.id), repository: String(row.full_name), status: String(row.status),
        requestedRef: String(row.requested_ref), attempts: Number(row.attempts),
        findingCount: Number(row.finding_count), errorCode: row.error_code ? String(row.error_code) : null,
        createdAt: row.created_at, startedAt: row.started_at, finishedAt: row.finished_at,
      }));
    });
  }
}
