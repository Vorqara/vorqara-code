export type GitTreeBudget = { files: number; bytes: number };

export function parseGitTreeBudget(
  output: string,
  maxFiles = 50_000,
  maxBytes = 512 * 1024 * 1024,
): GitTreeBudget {
  if (!Number.isSafeInteger(maxFiles) || maxFiles < 1 ||
      !Number.isSafeInteger(maxBytes) || maxBytes < 1) {
    throw new Error("Repository size limits are invalid");
  }
  const budget: GitTreeBudget = { files: 0, bytes: 0 };
  for (const record of output.split("\0")) {
    if (!record) continue;
    const separator = record.indexOf("\t");
    if (separator < 0) throw new Error("Git tree metadata is malformed");
    const metadata = record.slice(0, separator).trim().split(/\s+/);
    if (metadata.length !== 4) throw new Error("Git tree metadata is malformed");
    const mode = metadata[0] ?? "";
    const type = metadata[1] ?? "";
    const rawSize = metadata[3] ?? "";
    if (type !== "blob") {
      throw new Error("Repository contains unsupported Git submodules or tree entries");
    }
    if (!/^(100644|100755|120000)$/.test(mode) || !/^\d+$/.test(rawSize)) {
      throw new Error("Repository contains an unsupported Git object");
    }
    const size = Number(rawSize);
    if (!Number.isSafeInteger(size) || size < 0) {
      throw new Error("Repository contains an invalid file size");
    }
    budget.files += 1;
    budget.bytes += size;
    if (budget.files > maxFiles || budget.bytes > maxBytes) {
      throw new Error("Repository exceeds the scanner source size limits");
    }
  }
  return budget;
}
