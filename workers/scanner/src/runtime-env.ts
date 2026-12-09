const BASE_KEYS = ["PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL"] as const;

function copyBaseEnvironment(source: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const result: NodeJS.ProcessEnv = {};
  for (const key of BASE_KEYS) {
    const value = source[key];
    if (value) result[key] = value;
  }
  if (!result.PATH) result.PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
  if (!result.HOME) result.HOME = "/tmp";
  if (!result.TMPDIR) result.TMPDIR = "/tmp";
  return result;
}

/**
 * Build a deliberately small environment for untrusted-repository scanner tools.
 * Never pass the worker's API token, repository token, provider OAuth credentials,
 * or unrelated deployment configuration to Semgrep, OSV-Scanner, or Gitleaks.
 */
export function buildScannerProcessEnv(source: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  return {
    ...copyBaseEnvironment(source),
    CI: "1",
    NO_COLOR: "1",
    PYTHONDONTWRITEBYTECODE: "1",
    PYTHONNOUSERSITE: "1",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
  };
}

/**
 * Git receives only the small base environment plus the one-job checkout
 * credential. The worker API token and all other process secrets are excluded.
 */
export function buildGitProcessEnv(
  source: NodeJS.ProcessEnv,
  checkout: { askpass: string; provider: "github" | "gitlab"; repositoryToken: string },
): NodeJS.ProcessEnv {
  return {
    ...copyBaseEnvironment(source),
    GIT_ASKPASS: checkout.askpass,
    GIT_TERMINAL_PROMPT: "0",
    SCANNER_GIT_PROVIDER: checkout.provider,
    REPOSITORY_ACCESS_TOKEN: checkout.repositoryToken,
  };
}
