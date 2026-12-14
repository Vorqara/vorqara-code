"use client";

import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { API_BASE_URL, apiFetch, type AuthSession, type Workspace, type GithubRepository, type ScanJob, type ScanFinding, type GitlabProject, type ScanPolicy } from "../lib/api";

type View = "checking" | "email" | "code" | "workspaces" | "dashboard";
type AiFindingAnalysis = {
  id: string;
  createdAt: string;
  advisory: true;
  result: {
    summary: string;
    evidence: string[];
    attack_scenario: string;
    business_impact: string;
    remediation: string[];
    confidence: "low" | "medium" | "high";
    assumptions: string[];
  };
};

export default function HomePage() {
  const [view, setView] = useState<View>("checking");
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [challengeId, setChallengeId] = useState("");
  const [workspaces, setWorkspaces] = useState<Workspace[]>([]);
  const [activeWorkspace, setActiveWorkspace] = useState<Workspace | null>(null);
  const [repositories, setRepositories] = useState<GithubRepository[]>([]);
  const [gitlabProjects, setGitlabProjects] = useState<GitlabProject[]>([]);
  const [refreshingGitlab, setRefreshingGitlab] = useState(false);
  const [scanJobs, setScanJobs] = useState<ScanJob[]>([]);
  const [scanPolicy, setScanPolicy] = useState<ScanPolicy>({configured:false,enabled:false,failOnSeverity:"high",failOnScannerError:true,updatedAt:null});
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [startingScan, setStartingScan] = useState<string | null>(null);
  const [refreshingRepositories, setRefreshingRepositories] = useState(false);
  const [selectedJobId, setSelectedJobId] = useState<string | null>(null);
  const [findings, setFindings] = useState<ScanFinding[]>([]);
  const [aiAnalyses, setAiAnalyses] = useState<Record<string, AiFindingAnalysis>>({});
  const [analyzingFindingId, setAnalyzingFindingId] = useState<string | null>(null);
  const [identityId, setIdentityId] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const loadScanPolicy = useCallback(async () => {
    try { setScanPolicy(await apiFetch<ScanPolicy>("/api/scans/policy")); }
    catch { setScanPolicy({configured:false,enabled:false,failOnSeverity:"high",failOnScannerError:true,updatedAt:null}); }
  }, []);

  const loadScanJobs = useCallback(async () => {
    try {
      const result = await apiFetch<ScanJob[]>("/api/scans");
      setScanJobs(result);
    } catch {
      setScanJobs([]);
    }
  }, []);

  const loadGitlabProjects = useCallback(async () => { try { setGitlabProjects(await apiFetch<GitlabProject[]>("/api/integrations/gitlab/projects")); } catch { setGitlabProjects([]); } }, []);

  const loadRepositories = useCallback(async () => {
    try {
      const result = await apiFetch<GithubRepository[]>("/api/integrations/github/repositories");
      setRepositories(result);
      await loadScanJobs();
    } catch (cause) {
      setRepositories([]);
      setError(cause instanceof Error ? cause.message : "Repository inventory is not available yet.");
    }
  }, [loadScanJobs]);

  const loadWorkspaces = useCallback(async () => {
    const session = await apiFetch<AuthSession>("/api/auth/session");
    if (!session.authenticated) { setView("email"); return; }
    setIdentityId(session.identityId);
    const available = await apiFetch<Workspace[]>("/api/auth/workspaces");
    setWorkspaces(available);
    let selected = await apiFetch<Workspace | null>("/api/auth/active-workspace");
    if (!selected && available.length === 1) {
      const only = available[0];
      if (only) {
        await apiFetch<{ selected: true }>("/api/auth/select-workspace", {
          method: "POST", body: JSON.stringify({ workspaceId: only.workspaceId }),
        });
        selected = only;
      }
    }
    setActiveWorkspace(selected);
    if (selected) {
      await loadRepositories();
      await loadGitlabProjects();
      await loadScanPolicy();
      setView("dashboard");
    } else {
      setView("workspaces");
    }
  }, [loadRepositories, loadGitlabProjects, loadScanPolicy]);

  useEffect(() => {
    let mounted = true;
    loadWorkspaces().catch((cause) => {
      if (mounted) {
        setError(cause instanceof Error ? cause.message : "Unable to load your account.");
        setView("email");
      }
    });
    return () => { mounted = false; };
  }, [loadWorkspaces]);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (params.get("github") === "connected") {
      const count = Number(params.get("repositories") ?? "0");
      setNotice(`GitHub connected successfully. ${count} repositories were imported into this workspace.`);
      window.history.replaceState({}, "", window.location.pathname);
      void loadRepositories();
    }
    if (params.get("gitlab") === "connected") {
      const count = Number(params.get("projects") ?? "0");
      setNotice(`GitLab connected successfully. ${count} projects were imported into this workspace.` + (params.get("complete") === "false" ? " Inventory is incomplete; unseen projects were retained." : ""));
      window.history.replaceState({}, "", window.location.pathname);
      void loadGitlabProjects();
    }
  }, [loadRepositories, loadGitlabProjects]);

  useEffect(() => {
    if (view !== "dashboard") return;
    const interval = window.setInterval(() => { void loadScanJobs(); }, 5000);
    return () => window.clearInterval(interval);
  }, [view, loadScanJobs]);

  async function sendCode() {
    setBusy(true); setError(""); setNotice("");
    try {
      const result = await apiFetch<{ message: string; challengeId: string }>("/api/auth/request-code", {
        method: "POST", body: JSON.stringify({ email }),
      });
      setChallengeId(result.challengeId); setNotice(result.message); setCode(""); setView("code");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to send a verification code right now.");
    } finally { setBusy(false); }
  }
  async function requestCode(event: FormEvent<HTMLFormElement>) { event.preventDefault(); await sendCode(); }

  async function verifyCode(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError(""); setNotice("");
    try {
      await apiFetch<{ authenticated: true; identityId: string }>("/api/auth/verify", {
        method: "POST", body: JSON.stringify({ challengeId, email, code }),
      });
      await loadWorkspaces();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The code could not be verified.");
    } finally { setBusy(false); }
  }

  async function chooseWorkspace(workspace: Workspace) {
    setBusy(true); setError(""); setNotice("");
    try {
      await apiFetch<{ selected: true }>("/api/auth/select-workspace", {
        method: "POST", body: JSON.stringify({ workspaceId: workspace.workspaceId }),
      });
      setActiveWorkspace(workspace);
      await loadRepositories();
      await loadGitlabProjects();
      await loadScanPolicy();
      setView("dashboard");
      setNotice(`${workspace.workspaceName} is now your active workspace.`);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to select this workspace.");
    } finally { setBusy(false); }
  }

  async function loadFindings(jobId: string) {
    setSelectedJobId(jobId); setError("");
    try {
      const result = await apiFetch<ScanFinding[]>(`/api/scans/${jobId}/findings`);
      setFindings(result);
    } catch (cause) {
      setFindings([]);
      setError(cause instanceof Error ? cause.message : "Unable to load findings.");
    }
  }

  async function updateFinding(jobId: string, findingId: string, state: ScanFinding["state"]) {
    try {
      await apiFetch(`/api/scans/${jobId}/findings/${findingId}`, {
        method: "PATCH", body: JSON.stringify({ state }),
      });
      await loadFindings(jobId);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to update finding state.");
    }
  }

  async function loadAiAnalysis(findingId: string) {
    setError("");
    try {
      const analysis = await apiFetch<AiFindingAnalysis | null>("/api/ai/findings/" + encodeURIComponent(findingId) + "/latest");
      if (analysis) setAiAnalyses((current) => ({ ...current, [findingId]: analysis }));
      else setNotice("No saved AI analysis exists for this finding yet.");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to load the saved AI analysis.");
    }
  }

  async function analyzeFinding(findingId: string) {
    setAnalyzingFindingId(findingId); setError(""); setNotice("");
    try {
      const analysis = await apiFetch<AiFindingAnalysis>(`/api/ai/findings/${encodeURIComponent(findingId)}/analyze`, {
        method: "POST", body: JSON.stringify({}),
      });
      setAiAnalyses((current) => ({ ...current, [findingId]: analysis }));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "AI analysis is not available right now. Your finding remains unchanged.");
    } finally {
      setAnalyzingFindingId(null);
    }
  }

  async function requestScan(repository: GithubRepository) {
    setStartingScan(repository.id); setError(""); setNotice("");
    try {
      const job = await apiFetch<ScanJob>("/api/scans", {
        method: "POST",
        body: JSON.stringify({ githubRepositoryId: repository.id }),
      });
      setNotice(`Scan request queued for ${repository.fullName} (${job.requestedRef}). The request is queued for analysis. Results will appear here when the worker completes the scan.`);
      await loadScanJobs();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to queue this scan.");
    } finally {
      setStartingScan(null);
    }
  }

  async function requestGitlabScan(project: GitlabProject) {
    setStartingScan(project.id); setError(""); setNotice("");
    try {
      const job = await apiFetch<ScanJob>("/api/scans", {
        method: "POST",
        body: JSON.stringify({ gitlabProjectId: project.id }),
      });
      setNotice(`GitLab scan request queued for ${project.path_with_namespace} (${job.requestedRef}). Results will appear in scan activity when the worker completes the scan.`);
      await loadScanJobs();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to queue this GitLab scan.");
    } finally {
      setStartingScan(null);
    }
  }

  async function requestRescan(job: ScanJob) {
    setStartingScan(job.id); setError(""); setNotice("");
    try {
      const next = await apiFetch<ScanJob>(`/api/scans/${job.id}/rescan`, { method: "POST", body: JSON.stringify({}) });
      setNotice(`A new scan was queued for ${job.repository} on ${job.requestedRef}.`);
      await loadScanJobs();
      return next;
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to queue a rescan.");
    } finally {
      setStartingScan(null);
    }
  }

  async function connectGitHub() {
    setBusy(true); setError("");
    try {
      const result = await apiFetch<{ url: string }>("/api/integrations/github/install-url");
      window.location.assign(result.url);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to start GitHub connection.");
      setBusy(false);
    }
  }

  async function saveScanPolicy() {
    setSavingPolicy(true); setError(""); setNotice("");
    try {
      const saved = await apiFetch<ScanPolicy>("/api/scans/policy", { method:"PUT", body:JSON.stringify({enabled:scanPolicy.enabled,failOnSeverity:scanPolicy.failOnSeverity,failOnScannerError:scanPolicy.failOnScannerError}) });
      setScanPolicy(saved); setNotice("Workspace scan policy saved. New scan results will use this policy.");
    } catch (cause) { setError(cause instanceof Error ? cause.message : "Unable to save scan policy."); }
    finally { setSavingPolicy(false); }
  }

  async function connectGitLab() { setBusy(true); setError(""); window.location.assign(`${API_BASE_URL}/api/integrations/gitlab/authorize`); }

  async function refreshGitlabProjects() { setRefreshingGitlab(true); setError(""); setNotice(""); try { const result=await apiFetch<{projectCount:number;complete:boolean}>("/api/integrations/gitlab/projects/refresh",{method:"POST"}); await loadGitlabProjects(); setNotice(`GitLab project inventory refreshed: ${result.projectCount} projects.`+(result.complete?"":" Inventory incomplete; unseen projects were retained.")); } catch(cause) { setError(cause instanceof Error?cause.message:"Unable to refresh GitLab projects."); } finally { setRefreshingGitlab(false); } }

  async function refreshGitHubRepositories() {
    setRefreshingRepositories(true); setError(""); setNotice("");
    try {
      const result = await apiFetch<{
        installationCount: number; repositoryCount: number; complete: boolean;
      }>("/api/integrations/github/repositories/refresh", { method: "POST" });
      await loadRepositories();
      setNotice(
        `Repository inventory refreshed: ${result.repositoryCount} repositories across ${result.installationCount} GitHub installations.` +
        (result.complete ? "" : " Some installations were suspended or exceeded the safe pagination limit; repositories not seen in a complete inventory were left connected."),
      );
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to refresh GitHub repositories.");
    } finally {
      setRefreshingRepositories(false);
    }
  }

  async function signOut() {
    setBusy(true); setError("");
    try {
      await apiFetch<void>("/api/auth/logout", { method: "POST" });
      setIdentityId(""); setWorkspaces([]); setActiveWorkspace(null);
      setRepositories([]); setGitlabProjects([]); setCode(""); setChallengeId("");
      setView("email"); setNotice("You have been signed out.");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to sign out.");
    } finally { setBusy(false); }
  }

  return (
    <div className="auth-shell">
      <header className="auth-topbar">
        <a className="wordmark" href="/" aria-label="Vorqara Code home">
          <img src="/branding/vorqara-code-icon.svg" alt="" width="38" height="38" />
          <span className="wordmark-type"><span className="wordmark-name">VORQARA</span><span className="wordmark-product">CODE</span></span>
        </a>
        <span className="topbar-caption">Application Security Platform</span>
      </header>
      <main className="auth-main">
        <section className="auth-intro">
          <div className="eyebrow"><span className="eyebrow-line" /> SECURITY THAT SCALES WITH YOU</div>
          <h1>Ship secure software.<br /><span>Stay ahead of risk.</span></h1>
          <p>Bring code security, dependency risk and secrets detection into one focused workspace — whether you build independently or with a team.</p>
          <div className="intro-points">
            <div><span className="point-icon">01</span><span>Find vulnerabilities before they reach production.</span></div>
            <div><span className="point-icon">02</span><span>Keep personal projects and client work separate.</span></div>
            <div><span className="point-icon">03</span><span>Turn verified findings into clear, actionable fixes.</span></div>
          </div>
          <div className="intro-footnote">A product by Vorqara Technologies</div>
        </section>
        <section className="auth-panel" aria-live="polite">
          {view === "checking" && <div className="panel-content"><div className="loading-indicator" /><h2>Checking your session</h2><p className="muted">Securely checking whether you are already signed in.</p></div>}
          {view === "email" && (
            <div className="panel-content">
              <div className="panel-kicker">YOUR SECURE WORKSPACE</div><h2>Sign in or create an account</h2>
              <p className="muted">Use your email address. We’ll send you a one-time verification code. No password to remember.</p>
              <form className="auth-form" onSubmit={requestCode}>
                <label htmlFor="email">Work or personal email</label>
                <input id="email" type="email" autoComplete="email" placeholder="you@example.com" value={email}
                  onChange={(event) => setEmail(event.target.value)} required maxLength={320} disabled={busy} />
                <button className="primary-button" type="submit" disabled={busy || !email.trim()}>{busy ? "Sending code…" : "Continue with email"}<span aria-hidden="true">→</span></button>
              </form>
              {notice && <div className="notice-message">{notice}</div>}
              <p className="privacy-note">By continuing, you agree to use Vorqara Code in accordance with your organisation’s security policies and applicable terms.</p>
            </div>
          )}
          {view === "code" && (
            <div className="panel-content">
              <button className="back-link" type="button" onClick={() => { setView("email"); setError(""); setNotice(""); }} disabled={busy}>← Change email</button>
              <div className="panel-kicker">EMAIL VERIFICATION</div><h2>Check your inbox</h2>
              <p className="muted">Enter the eight-digit code sent to <strong className="email-highlight">{email}</strong>. The code expires after ten minutes.</p>
              {notice && <div className="notice-message">{notice}</div>}
              <form className="auth-form" onSubmit={verifyCode}>
                <label htmlFor="code">Verification code</label>
                <input id="code" className="code-input" type="text" inputMode="numeric" autoComplete="one-time-code"
                  pattern="[0-9]{8}" placeholder="00000000" value={code}
                  onChange={(event) => setCode(event.target.value.replace(/\D/g, "").slice(0, 8))}
                  required minLength={8} maxLength={8} disabled={busy} />
                <button className="primary-button" type="submit" disabled={busy || code.length !== 8}>{busy ? "Verifying…" : "Verify and continue"}<span aria-hidden="true">→</span></button>
              </form>
              <button className="secondary-button" type="button" onClick={() => void sendCode()} disabled={busy}>{busy ? "Please wait…" : "Send a new code"}</button>
            </div>
          )}
          {view === "workspaces" && (
            <div className="panel-content workspace-content">
              <div className="panel-kicker">ACCOUNT READY</div><h2>Choose your workspace</h2>
              <p className="muted">Select the workspace you want to work in. Your personal projects and each client or company workspace remain isolated.</p>
              <div className="workspace-list">
                {workspaces.map((workspace) => {
                  const selected = activeWorkspace?.workspaceId === workspace.workspaceId;
                  return (
                    <button className="workspace-card" key={workspace.workspaceId} type="button"
                      onClick={() => void chooseWorkspace(workspace)} disabled={busy}
                      aria-pressed={selected} style={{ textAlign: "left", width: "100%", cursor: busy ? "wait" : "pointer" }}>
                      <span className="workspace-symbol" aria-hidden="true">{workspace.accountType === "personal" ? "P" : workspace.accountType === "enterprise" ? "E" : "T"}</span>
                      <span className="workspace-details"><strong>{workspace.workspaceName}</strong><span>{workspace.accountType} workspace · {workspace.role}</span></span>
                      <span className="workspace-state">{selected ? "Active" : "Select"}</span>
                    </button>
                  );
                })}
                {workspaces.length === 0 && <div className="notice-message">Your account is verified, but no active workspace is linked yet. Contact support before proceeding.</div>}
              </div>
              <button className="secondary-button signout-button" type="button" onClick={signOut} disabled={busy}>Sign out</button>
              <p className="identity-reference">Account reference: {identityId.slice(0, 8)}…</p>
            </div>
          )}
          {view === "dashboard" && activeWorkspace && (
            <div className="panel-content workspace-content">
              <div className="panel-kicker">WORKSPACE OVERVIEW</div>
              <h2>{activeWorkspace.workspaceName}</h2>
              <p className="muted">{activeWorkspace.accountType} workspace · {activeWorkspace.role} access</p>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap", margin: "18px 0" }}>
                <button className="primary-button" type="button" onClick={() => void connectGitHub()} disabled={busy}>
                  {busy ? "Connecting…" : "Connect GitHub"} <span aria-hidden="true">↗</span>
                </button>
                <button className="secondary-button" type="button" onClick={() => setView("workspaces")} disabled={busy}>Switch workspace</button>
              </div>
              <div style={{ borderTop: "1px solid rgba(148,163,184,.2)", paddingTop: 18 }}>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
                  <strong>Connected repositories</strong>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span className="workspace-state">{repositories.length} found</span>
                    {(activeWorkspace.role === "owner" || activeWorkspace.role === "admin") && repositories.length > 0 && (
                      <button className="secondary-button" type="button"
                        onClick={() => void refreshGitHubRepositories()}
                        disabled={busy || refreshingRepositories}>
                        {refreshingRepositories ? "Refreshing…" : "Refresh repositories"}
                      </button>
                    )}
                  </div>
                </div>
                {repositories.length === 0 ? (
                  <div className="notice-message" style={{ marginTop: 14 }}>
                    No repositories are connected yet. Connect your GitHub account to import repositories you explicitly select during installation.
                  </div>
                ) : (
                  <div className="workspace-list" style={{ marginTop: 12 }}>
                    {repositories.map((repository) => (
                      <div key={repository.id} className="workspace-card" style={{ display: "flex", alignItems: "center", gap: 12, cursor: "default" }}>
                        <span className="workspace-symbol" aria-hidden="true">GH</span>
                        <span className="workspace-details" style={{ minWidth: 0 }}>
                          <strong>{repository.fullName}</strong>
                          <span>{repository.visibility} · {repository.defaultBranch} · {repository.archived ? "Archived" : "Active"}</span>
                        </span>
                        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                          <button className="secondary-button" type="button"
                            onClick={() => void requestScan(repository)}
                            disabled={busy || startingScan !== null || repository.archived || Boolean(repository.disconnectedAt) || activeWorkspace.role === "viewer"}>
                            {startingScan === repository.id ? "Queueing…" : "Request scan"}
                          </button>
                          <a className="workspace-state" href={repository.htmlUrl} target="_blank" rel="noreferrer">Open ↗</a>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
              <div style={{ borderTop: "1px solid rgba(148,163,184,.2)", paddingTop: 18, marginTop: 18 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                  <strong>GitLab projects</strong><span className="workspace-state">{gitlabProjects.filter(p => !p.disconnected_at).length} found</span>
                  {(activeWorkspace.role === "owner" || activeWorkspace.role === "admin") && gitlabProjects.length > 0 && <button className="secondary-button" type="button" onClick={() => void refreshGitlabProjects()} disabled={busy || refreshingGitlab}>{refreshingGitlab ? "Refreshing…" : "Refresh GitLab"}</button>}
                </div>
                {gitlabProjects.length === 0 ? <p className="muted" style={{ marginTop: 12 }}>No GitLab projects imported yet. Connect GitLab to import projects available to your account.</p> : <div className="workspace-list" style={{ marginTop: 12 }}>{gitlabProjects.map(project => <div key={project.id} className="workspace-card" style={{ display:"flex",alignItems:"center",gap:12,cursor:"default" }}><span className="workspace-symbol" aria-hidden="true">GL</span><span className="workspace-details" style={{minWidth:0}}><strong>{project.path_with_namespace}</strong><span>{project.visibility} · {project.default_branch ?? "No default branch"} · {project.archived ? "Archived" : project.disconnected_at ? "Disconnected" : "Active"}</span></span><div style={{display:"flex",gap:8,alignItems:"center"}}><button className="secondary-button" type="button" onClick={() => void requestGitlabScan(project)} disabled={busy || startingScan !== null || project.archived || Boolean(project.disconnected_at) || !project.default_branch || activeWorkspace.role === "viewer"}>{startingScan === project.id ? "Queueing…" : "Request scan"}</button><a className="workspace-state" href={project.web_url} target="_blank" rel="noreferrer">Open ↗</a></div></div>)}</div>}
                <p className="muted" style={{ marginTop: 10 }}>GitLab projects can now be queued through the shared scan pipeline. Only active projects with a default branch can be scanned from this dashboard.</p>
              </div>
              <div className="workspace-card" style={{ marginTop: 18, cursor: "default" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
                  <strong>Scan policy gate</strong><span className="workspace-state">{scanPolicy.enabled ? "Enabled" : "Disabled"}</span>
                </div>
                <p className="muted" style={{ marginTop: 8 }}>The severity threshold is inclusive: High blocks High and Critical findings.</p>
                <label style={{ display:"flex",alignItems:"center",gap:8,marginTop:12 }}>
                  <input type="checkbox" checked={scanPolicy.enabled} disabled={activeWorkspace.role !== "owner" && activeWorkspace.role !== "admin"} onChange={event=>setScanPolicy({...scanPolicy,enabled:event.target.checked})}/>
                  Enable policy gate
                </label>
                <label style={{ display:"flex",alignItems:"center",gap:8,marginTop:12 }}>
                  <span style={{minWidth:180}}>Fail on severity</span>
                  <select value={scanPolicy.failOnSeverity} disabled={activeWorkspace.role !== "owner" && activeWorkspace.role !== "admin"} onChange={event=>setScanPolicy({...scanPolicy,failOnSeverity:event.target.value as ScanPolicy["failOnSeverity"]})}>
                    <option value="critical">Critical and above</option><option value="high">High and above</option><option value="medium">Medium and above</option><option value="low">Low and above</option><option value="info">All findings</option>
                  </select>
                </label>
                <label style={{ display:"flex",alignItems:"center",gap:8,marginTop:12 }}>
                  <input type="checkbox" checked={scanPolicy.failOnScannerError} disabled={activeWorkspace.role !== "owner" && activeWorkspace.role !== "admin"} onChange={event=>setScanPolicy({...scanPolicy,failOnScannerError:event.target.checked})}/>
                  Treat scanner execution errors as gate failures
                </label>
                {(activeWorkspace.role === "owner" || activeWorkspace.role === "admin") && <button className="secondary-button" type="button" style={{marginTop:14}} onClick={()=>void saveScanPolicy()} disabled={savingPolicy}>{savingPolicy?"Saving policy…":"Save scan policy"}</button>}
                <p className="muted" style={{marginTop:10}}>Each completed scan records a separate evaluation. No enabled policy is shown as Not evaluated, never as passed.</p>
              </div>
              <div style={{ borderTop: "1px solid rgba(148,163,184,.2)", paddingTop: 18, marginTop: 18 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
                  <strong>Scan activity</strong><span className="workspace-state">{scanJobs.length} recent</span>
                </div>
                {scanJobs.length === 0 ? (
                  <p className="muted" style={{ marginTop: 12 }}>No scan requests yet. Request a scan from a connected GitHub repository or GitLab project to add it to the queue.</p>
                ) : (
                  <div className="workspace-list" style={{ marginTop: 12 }}>
                    {scanJobs.map((job) => (
                      <div className="workspace-card" key={job.id} style={{ display: "flex", justifyContent: "space-between", gap: 12 }}>
                        <span className="workspace-details" style={{ minWidth: 0 }}>
                          <strong>{job.repository}</strong>
                          <span>{job.requestedRef} · {new Date(job.createdAt).toLocaleString()}</span>
                          {job.commitSha && <span title={job.commitSha}>Source commit · {job.commitSha.slice(0, 12)}</span>}
                        </span>
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <span className="workspace-state">{job.status} · {job.findingCount} findings · policy {job.policyStatus ?? "not_evaluated"}</span>
                          {job.findingCount > 0 && <button className="secondary-button" type="button" onClick={() => void loadFindings(job.id)}>View</button>}
                          {["completed", "failed", "cancelled"].includes(job.status) && <button className="secondary-button" type="button" disabled={startingScan !== null} onClick={() => void requestRescan(job)}>{startingScan === job.id ? "Queueing…" : "Rescan"}</button>}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
                {selectedJobId && (
                  <div className="workspace-list" style={{ marginTop: 14 }}>
                    <strong>Findings for selected scan</strong>
                    {findings.length === 0 ? <p className="muted">No findings were returned for this scan.</p> : findings.map((finding) => (
                      <div className="workspace-card" key={finding.id} style={{ display: "block" }}>
                        <div style={{ display: "flex", justifyContent: "space-between", gap: 10 }}>
                          <strong>{finding.title}</strong>
                          <span className="workspace-state">{finding.severity} · {finding.state}</span>
                        </div>
                        {finding.filePath && <span className="muted">{finding.filePath}</span>}
                        {finding.description && <p className="muted">{finding.description}</p>}
                        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                          {(["triaged", "in_progress", "resolved", "false_positive"] as const).map((state) => (
                            <button className="secondary-button" key={state} type="button"
                              disabled={activeWorkspace.role === "viewer" || finding.state === state}
                              onClick={() => void updateFinding(selectedJobId, finding.id, state)}>
                              {state.replace("_", " ")}
                            </button>
                          ))}
                          <button className="secondary-button" type="button"
                            disabled={analyzingFindingId !== null}
                            onClick={() => void analyzeFinding(finding.id)}>
                            {analyzingFindingId === finding.id ? "Analysing…" : "Analyse with AI"}
                          </button>
                          <button className="secondary-button" type="button"
                            disabled={analyzingFindingId !== null}
                            onClick={() => void loadAiAnalysis(finding.id)}>
                            Load saved analysis
                          </button>
                        </div>
                        {(() => {
                          const analysis = aiAnalyses[finding.id];
                          if (!analysis) return null;
                          return (
                            <div className="notice-message" style={{ marginTop: 12 }}>
                              <strong>AI Security Intelligence · Advisory only · {analysis.result.confidence} confidence</strong>
                              <p>{analysis.result.summary}</p>
                              <p><strong>Evidence</strong></p>
                              <ul>{analysis.result.evidence.map((item, index) => <li key={index}>{item}</li>)}</ul>
                              <p><strong>Attack scenario</strong><br />{analysis.result.attack_scenario}</p>
                              <p><strong>Business impact</strong><br />{analysis.result.business_impact}</p>
                              <p><strong>Recommended remediation</strong></p>
                              <ul>{analysis.result.remediation.map((item, index) => <li key={index}>{item}</li>)}</ul>
                              {analysis.result.assumptions.length > 0 && <>
                                <p><strong>Assumptions and limitations</strong></p>
                                <ul>{analysis.result.assumptions.map((item, index) => <li key={index}>{item}</li>)}</ul>
                              </>}
                              <small>This is an AI-generated advisory. It does not change finding status or severity and has not modified your repository.</small>
                            </div>
                          );
                        })()}
                      </div>
                    ))}
                  </div>
                )}
              <div className="workspace-next" style={{ marginTop: 18 }}>
                <span className="status-dot" /><span>Scan requests are queued for the isolated worker. Results appear here after the worker is configured and completes analysis.</span>
              </div>
              {notice && <div className="notice-message">{notice}</div>}
              <button className="secondary-button signout-button" type="button" onClick={signOut} disabled={busy}>Sign out</button>
              <p className="identity-reference">Account reference: {identityId.slice(0, 8)}…</p>
            </div>
          )}
          {error && <div className="error-message" role="alert">{error}</div>}
        </section>
      </main>
      <footer className="auth-footer"><span>© Vorqara Technologies</span><a href="https://vorqara.com" target="_blank" rel="noreferrer">vorqara.com ↗</a><span>Security and infrastructure, connected.</span></footer>
    </div>
  );
}
