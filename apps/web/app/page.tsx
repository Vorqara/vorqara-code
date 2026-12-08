"use client";

import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import {
  ApiRequestError,
  apiFetch,
  type AuthSession,
  type Workspace,
} from "../lib/api";

type View = "checking" | "email" | "code" | "workspaces";

export default function HomePage() {
  const [view, setView] = useState<View>("checking");
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [challengeId, setChallengeId] = useState("");
  const [workspaces, setWorkspaces] = useState<Workspace[]>([]);
  const [identityId, setIdentityId] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const loadWorkspaces = useCallback(async () => {
    const session = await apiFetch<AuthSession>("/api/auth/session");
    if (!session.authenticated) {
      setView("email");
      return;
    }
    setIdentityId(session.identityId);
    const available = await apiFetch<Workspace[]>("/api/auth/workspaces");
    setWorkspaces(available);
    setView("workspaces");
  }, []);

  useEffect(() => {
    let active = true;
    loadWorkspaces().catch(() => {
      if (active) setView("email");
    });
    return () => {
      active = false;
    };
  }, [loadWorkspaces]);

  async function sendCode() {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const result = await apiFetch<{ message: string; challengeId: string }>(
        "/api/auth/request-code",
        { method: "POST", body: JSON.stringify({ email }) },
      );
      setChallengeId(result.challengeId);
      setNotice(result.message);
      setCode("");
      setView("code");
    } catch (cause) {
      if (cause instanceof ApiRequestError && cause.status === 503) {
        setError(
          "Email verification delivery is not configured yet. Sign-in is built, but access cannot open until the transactional email provider is connected.",
        );
      } else {
        setError(cause instanceof Error ? cause.message : "Unable to request a code.");
      }
    } finally {
      setBusy(false);
    }
  }

  async function requestCode(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    await sendCode();
  }

  async function verifyCode(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await apiFetch<{ authenticated: true; identityId: string }>("/api/auth/verify", {
        method: "POST",
        body: JSON.stringify({ challengeId, email, code }),
      });
      await loadWorkspaces();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The code could not be verified.");
    } finally {
      setBusy(false);
    }
  }

  async function signOut() {
    setBusy(true);
    setError("");
    try {
      await apiFetch<void>("/api/auth/logout", { method: "POST" });
      setIdentityId("");
      setWorkspaces([]);
      setCode("");
      setChallengeId("");
      setView("email");
      setNotice("You have been signed out.");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to sign out.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-shell">
      <header className="auth-topbar">
        <a className="wordmark" href="/" aria-label="Vorqara Code home">
          <img src="/branding/vorqara-code-icon.svg" alt="" width="38" height="38" />
          <span className="wordmark-type">
            <span className="wordmark-name">VORQARA</span>
            <span className="wordmark-product">CODE</span>
          </span>
        </a>
        <span className="topbar-caption">Application Security Platform</span>
      </header>

      <main className="auth-main">
        <section className="auth-intro">
          <div className="eyebrow"><span className="eyebrow-line" /> SECURITY THAT SCALES WITH YOU</div>
          <h1>Ship secure software.<br /><span>Stay ahead of risk.</span></h1>
          <p>
            Bring code security, dependency risk and secrets detection into one
            focused workspace — whether you build independently or with a team.
          </p>
          <div className="intro-points">
            <div><span className="point-icon">01</span><span>Find vulnerabilities before they reach production.</span></div>
            <div><span className="point-icon">02</span><span>Keep personal projects and client work separate.</span></div>
            <div><span className="point-icon">03</span><span>Turn verified findings into clear, actionable fixes.</span></div>
          </div>
          <div className="intro-footnote">A product by Vorqara Technologies</div>
        </section>

        <section className="auth-panel" aria-live="polite">
          {view === "checking" && (
            <div className="panel-content">
              <div className="loading-indicator" />
              <h2>Checking your session</h2>
              <p className="muted">Securely checking whether you are already signed in.</p>
            </div>
          )}

          {view === "email" && (
            <div className="panel-content">
              <div className="panel-kicker">YOUR SECURE WORKSPACE</div>
              <h2>Sign in or create an account</h2>
              <p className="muted">
                Use your email address. We’ll send you a one-time verification code.
                No password to remember.
              </p>
              <form className="auth-form" onSubmit={requestCode}>
                <label htmlFor="email">Work or personal email</label>
                <input
                  id="email"
                  type="email"
                  autoComplete="email"
                  placeholder="you@example.com"
                  value={email}
                  onChange={(event) => setEmail(event.target.value)}
                  required
                  maxLength={320}
                  disabled={busy}
                />
                <button className="primary-button" type="submit" disabled={busy || !email.trim()}>
                  {busy ? "Sending code…" : "Continue with email"}
                  <span aria-hidden="true">→</span>
                </button>
              </form>
              {notice && <div className="notice-message">{notice}</div>}
              <p className="privacy-note">
                By continuing, you agree to use Vorqara Code in accordance with
                your organisation’s security policies and applicable terms.
              </p>
            </div>
          )}

          {view === "code" && (
            <div className="panel-content">
              <button
                className="back-link"
                type="button"
                onClick={() => { setView("email"); setError(""); setNotice(""); }}
                disabled={busy}
              >
                ← Change email
              </button>
              <div className="panel-kicker">EMAIL VERIFICATION</div>
              <h2>Check your inbox</h2>
              <p className="muted">
                Enter the eight-digit code sent to <strong className="email-highlight">{email}</strong>.
                The code expires after ten minutes.
              </p>
              {notice && <div className="notice-message">{notice}</div>}
              <form className="auth-form" onSubmit={verifyCode}>
                <label htmlFor="code">Verification code</label>
                <input
                  id="code"
                  className="code-input"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  pattern="[0-9]{8}"
                  placeholder="00000000"
                  value={code}
                  onChange={(event) => setCode(event.target.value.replace(/\D/g, "").slice(0, 8))}
                  required
                  minLength={8}
                  maxLength={8}
                  disabled={busy}
                />
                <button className="primary-button" type="submit" disabled={busy || code.length !== 8}>
                  {busy ? "Verifying…" : "Verify and continue"}
                  <span aria-hidden="true">→</span>
                </button>
              </form>
              <button className="secondary-button" type="button" onClick={() => void sendCode()} disabled={busy}>
                {busy ? "Please wait…" : "Send a new code"}
              </button>
            </div>
          )}

          {view === "workspaces" && (
            <div className="panel-content workspace-content">
              <div className="panel-kicker">ACCOUNT READY</div>
              <h2>Your workspaces</h2>
              <p className="muted">
                Your verified account can belong to multiple separate workspaces.
                Personal projects and client or company repositories remain isolated.
              </p>
              <div className="workspace-list">
                {workspaces.map((workspace) => (
                  <article className="workspace-card" key={workspace.workspaceId}>
                    <div className="workspace-symbol" aria-hidden="true">
                      {workspace.accountType === "personal" ? "P" : workspace.accountType === "enterprise" ? "E" : "T"}
                    </div>
                    <div className="workspace-details">
                      <h3>{workspace.workspaceName}</h3>
                      <p>{workspace.accountType} workspace · {workspace.role}</p>
                    </div>
                    <span className="workspace-state">Active</span>
                  </article>
                ))}
                {workspaces.length === 0 && (
                  <div className="notice-message">
                    Your account is verified, but no active workspace is linked yet.
                    Contact support before proceeding.
                  </div>
                )}
              </div>
              <div className="workspace-next">
                <span className="status-dot" />
                <span>Repository connections and security scanning are the next product stage.</span>
              </div>
              <button className="secondary-button signout-button" type="button" onClick={signOut} disabled={busy}>
                {busy ? "Signing out…" : "Sign out"}
              </button>
              <p className="identity-reference">Account reference: {identityId.slice(0, 8)}…</p>
            </div>
          )}

          {error && <div className="error-message" role="alert">{error}</div>}
        </section>
      </main>

      <footer className="auth-footer">
        <span>© Vorqara Technologies</span>
        <a href="https://vorqara.com" target="_blank" rel="noreferrer">vorqara.com ↗</a>
        <span>Security and infrastructure, connected.</span>
      </footer>
    </div>
  );
}
