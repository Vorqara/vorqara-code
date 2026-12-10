export type ScanFailureCode =
  | "checkout_failed"
  | "resource_limit_exceeded"
  | "scanner_execution_failed";

/**
 * Convert internal worker errors to the API's small, non-sensitive failure
 * vocabulary. Never forward raw exception messages or repository-controlled text.
 */
export function classifyScanFailure(error: unknown): ScanFailureCode {
  const message = error instanceof Error ? error.message : "";

  if (/^Repository checkout failed(?:$|:)/.test(message)) {
    return "checkout_failed";
  }

  if (/Repository exceeds the scanner (?:file-count|source size) limit/i.test(message)) {
    return "resource_limit_exceeded";
  }

  return "scanner_execution_failed";
}
