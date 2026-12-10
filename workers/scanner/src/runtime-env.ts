const BASE_KEYS = ["PATH", "LANG", "LC_ALL"] as const;

type IsolatedDirectories = { home: string; temp: string };

function copyBaseEnvironment(source: NodeJS.ProcessEnv, directories: IsolatedDirectories): NodeJS.ProcessEnv {
  const result: NodeJS.ProcessEnv = {};
  for (const key of BASE_KEYS) {
    const value = source[key];
    if (value) result[key] = value;
  }
  if (!result.PATH) result.PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
  // Never expose the worker's HOME or temp paths to repository-controlled tools.
  result.HOME = directories.home;
  result.TMPDIR = directories.temp;
  result.TEMP = directories.temp;
  result.TMP = directories.temp;
  return result;
}

/**
 * Build a deliberately small environment for untrusted-repository scanner tools.
 * Never pass the worker's API token, repository token, provider OAuth credentials,
 * or unrelated deployment configuration to Semgrep, OSV-Scanner, or Gitleaks.
 */
export function buildScannerProcessEnv(
  source: NodeJS.ProcessEnv,
  directories: IsolatedDirectories,
): NodeJS.ProcessEnv {
  return {
    ...copyBaseEnvironment(source, directories),
    CI: "1",
    NO_COLOR: "1",
    PYTHONDONTWRITEBYTECODE: "1",
    PYTHONNOUSERSITE: "1",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
  };
}

/**
 * Git receives a minimal environment and the one-job checkout credential only.
 * Global and system Git configuration are disabled to avoid inherited helpers.
 */
export function buildGitProcessEnv(
  source: NodeJS.ProcessEnv,
  directories: IsolatedDirectories,
  checkout: { askpass: string; provider: "github" | "gitlab"; repositoryToken: string },
): NodeJS.ProcessEnv {
  return {
    ...copyBaseEnvironment(source, directories),
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_ASKPASS: checkout.askpass,
    GIT_TERMINAL_PROMPT: "0",
    SCANNER_GIT_PROVIDER: checkout.provider,
    REPOSITORY_ACCESS_TOKEN: checkout.repositoryToken,
  };
}
