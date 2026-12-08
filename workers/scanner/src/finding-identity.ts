import { createHash } from "node:crypto";

/**
 * Stable scanner identity helpers.
 *
 * Semgrep line numbers are deliberately excluded when rule + path + matched
 * source context are available, so moving a finding within a file does not
 * create a new identity. The location fallback is explicitly weaker and is
 * used only when Semgrep supplies no source context.
 */
function digest(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function normalizeContext(value: unknown): string {
  if (typeof value !== "string") return "";
  return value.replace(/\r\n?/g, "\n").split("\n").map((line) => line.trim()).filter(Boolean).join("\n").slice(0, 12000);
}

export function semgrepFindingIdentity(input: {
  ruleId: string;
  filePath: string;
  matchedLines?: unknown;
  line?: number;
}): string {
  const ruleId = input.ruleId.trim().slice(0, 500);
  const filePath = input.filePath.replace(/\\/g, "/").replace(/^\.\//, "").slice(0, 1000);
  const context = normalizeContext(input.matchedLines);
  const material = context
    ? ["semgrep", ruleId, filePath, context].join("\0")
    : ["semgrep-location-fallback", ruleId, filePath, String(input.line ?? 0)].join("\0");
  return digest(material);
}

export function osvFindingIdentity(input: {
  vulnerabilityId: string;
  packageName: string;
  manifestPath: string;
}): string {
  return digest([
    "osv",
    input.vulnerabilityId.trim().toUpperCase(),
    input.packageName.trim().toLowerCase(),
    input.manifestPath.replace(/\\/g, "/").replace(/^\.\//, ""),
  ].join("\0"));
}
