import { randomUUID } from "node:crypto";

/** A lease identity belongs to one worker process lifetime, never a reusable deployment name. */
export function createWorkerIdentity(): string {
  return `scanner-${randomUUID()}`;
}
