export function parseGitTreeFileCount(output: string, maxFiles = 50_000): number {
  if (!Number.isSafeInteger(maxFiles) || maxFiles < 1) {
    throw new Error("Repository file-count limit is invalid");
  }
  let files = 0;
  for (const record of output.split("\0")) {
    if (!record) continue;
    const separator = record.indexOf("\t");
    if (separator < 0) throw new Error("Git tree metadata is malformed");
    const metadata = record.slice(0, separator).trim().split(/\s+/);
    if (metadata.length !== 3) throw new Error("Git tree metadata is malformed");
    const mode = metadata[0] ?? "";
    const type = metadata[1] ?? "";
    if (type !== "blob") {
      throw new Error("Repository contains unsupported Git submodules or tree entries");
    }
    if (!/^(100644|100755|120000)$/.test(mode)) {
      throw new Error("Repository contains an unsupported Git object");
    }
    files += 1;
    if (files > maxFiles) {
      throw new Error("Repository exceeds the scanner file-count limit");
    }
  }
  return files;
}
