export const API_BASE_URL = process.env.NEXT_PUBLIC_API_BASE_URL ?? "";

export class ApiRequestError extends Error {
  constructor(message: string, public readonly status: number) {
    super(message);
    this.name = "ApiRequestError";
  }
}

export async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  if (init?.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  const res = await fetch(`${API_BASE_URL}${path}`, {
    ...init, headers, credentials: "include", cache: "no-store",
  });
  if (!res.ok) {
    let message = `Request failed with status ${res.status}`;
    try {
      const parsed = (await res.json()) as { message?: unknown };
      if (typeof parsed?.message === "string") message = parsed.message;
    } catch { /* retain status-based fallback */ }
    throw new ApiRequestError(message, res.status);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export type ApiHealth = { status: string; service: string; database: "connected" | "unavailable" };
export type AuthSession =
  | { authenticated: false }
  | { authenticated: true; identityId: string; expiresAt: string };
export type Workspace = {
  workspaceId: string;
  workspaceName: string;
  accountType: "personal" | "team" | "enterprise";
  role: "owner" | "admin" | "member" | "viewer";
};
export type GithubRepository = {
  id: string;
  fullName: string;
  htmlUrl: string;
  defaultBranch: string;
  visibility: "public" | "private" | "internal";
  archived: boolean;
  disconnectedAt: string | null;
  syncedAt: string;
};

export type ScanJob = {
  id: string;
  provider?: "github" | "gitlab";
  repository: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  policyStatus?: "not_evaluated" | "passed" | "failed" | "warning";
  requestedRef: string;
  commitSha?: string | null;
  attempts: number;
  findingCount: number;
  errorCode: string | null;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
};

export type ScanFinding = {
  id: string;
  tool: "semgrep" | "osv-scanner" | "gitleaks";
  externalId: string;
  title: string;
  description: string | null;
  severity: "critical" | "high" | "medium" | "low" | "info";
  state: "open" | "triaged" | "in_progress" | "resolved" | "false_positive";
  filePath: string | null;
  detectedAt: string;
  resolvedAt: string | null;
};

export type GitlabProject = { id:string; name:string; path_with_namespace:string; web_url:string; default_branch:string|null; visibility:"private"|"internal"|"public"; archived:boolean; last_activity_at:string|null; disconnected_at:string|null; };

export type ScanPolicy = { configured:boolean; enabled:boolean; failOnSeverity:"critical"|"high"|"medium"|"low"|"info"; failOnScannerError:boolean; updatedAt:string|null; };
