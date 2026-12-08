export type CheckoutProvider = "github" | "gitlab";

export function validateCloneUrl(provider: CheckoutProvider, cloneUrl: string, gitlabBaseUrl = "https://gitlab.com"): string {
  let target: URL;
  try { target = new URL(cloneUrl); } catch { throw new Error("Claimed repository URL is invalid"); }
  if (target.protocol !== "https:" || target.username || target.password || target.search || target.hash) {
    throw new Error("Claimed repository URL failed validation");
  }
  if (provider === "github") {
    if (target.origin !== "https://github.com" ||
        !/^\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\.git$/.test(target.pathname)) {
      throw new Error("Claimed GitHub repository URL failed validation");
    }
  } else if (provider === "gitlab") {
    let configured: URL;
    try { configured = new URL(gitlabBaseUrl); } catch { throw new Error("SCANNER_GITLAB_BASE_URL is invalid"); }
    if (configured.protocol !== "https:" || configured.username || configured.password ||
        configured.pathname !== "/" || configured.search || configured.hash || target.origin !== configured.origin ||
        !/^\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)+\.git$/.test(target.pathname)) {
      throw new Error("Claimed GitLab repository URL failed validation");
    }
  } else {
    throw new Error("Claimed scan provider is unsupported");
  }
  return target.toString();
}
