"use client";

import { useEffect, useState } from "react";
import { apiFetch, type ApiHealth } from "../lib/api";

const CAPABILITIES = [
  {
    title: "GitHub Integration",
    body: "Connect repositories, trigger scans on pushes and pull requests.",
  },
  {
    title: "SAST",
    body: "Static application security testing powered by Semgrep.",
  },
  {
    title: "SCA",
    body: "Open-source dependency risk via OSV-Scanner.",
  },
  {
    title: "Secrets Detection",
    body: "Find leaked credentials with Gitleaks before attackers do.",
  },
  {
    title: "Vulnerability Management",
    body: "Centralised triage, prioritisation and remediation tracking.",
  },
  {
    title: "Policies & Release Gates",
    body: "Configurable rules that block risky releases.",
  },
];

export default function HomePage() {
  const [health, setHealth] = useState<ApiHealth | null>(null);
  const [status, setStatus] = useState<"loading" | "ok" | "down">("loading");

  useEffect(() => {
    let cancelled = false;
    apiFetch<ApiHealth>("/api/health")
      .then((data) => {
        if (cancelled) return;
        setHealth(data);
        setStatus(data.database === "connected" ? "ok" : "down");
      })
      .catch(() => {
        if (!cancelled) setStatus("down");
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand">
          <img
            className="brand-logo"
            src="/assets/vorqara-code-logo-stacked-dark.svg"
            alt="Vorqara Code"
          />
        </div>
      </header>

      <main className="main">
        <h1 className="hero-title">Application security, end to end.</h1>
        <p className="hero-sub">
          Vorqara Code combines static analysis, dependency auditing and secrets
          detection with centralised vulnerability management and release gates
          — built by Vorqara Technologies for teams that ship securely.
        </p>

        <h2 className="section-title">Platform status</h2>
        <div className="status-row">
          <span
            className={`dot ${status === "ok" ? "ok" : status === "down" ? "down" : "loading"}`}
          />
          {status === "loading" && <>Checking API connection…</>}
          {status === "ok" && (
            <>
              API operational — database {health?.database}. Service:{" "}
              {health?.service}
            </>
          )}
          {status === "down" && (
            <>API unavailable. The platform is not yet connected to its API.</>
          )}
        </div>

        <div style={{ height: 40 }} />

        <h2 className="section-title">Capabilities</h2>
        <div className="grid">
          {CAPABILITIES.map((c) => (
            <div className="card" key={c.title}>
              <h3>{c.title}</h3>
              <p>{c.body}</p>
            </div>
          ))}
        </div>

        <h2 className="section-title">Vulnerabilities</h2>
        <div className="empty">
          No vulnerability data yet. Findings will appear here once real scans
          have been run.
        </div>
      </main>

      <footer className="footer">
        <span>Vorqara Technologies</span>
        <a href="https://vorqara.com" target="_blank" rel="noreferrer">
          vorqara.com
        </a>
      </footer>
    </div>
  );
}
