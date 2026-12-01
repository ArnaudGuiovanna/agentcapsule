// Private inputs and outputs of the acceptance client: credentials stay in
// files only their owner can read, and never reach a log or a report.
import { closeSync, constants, openSync, readFileSync, statSync, writeSync } from "node:fs";

/** Reads a secret (password, provisioning token) from a file only its owner can read. */
export function readPrivate(path: string): string {
  if (process.platform !== "win32" && (statSync(path).mode & 0o077) !== 0) {
    throw new Error(`${path} must be private (mode 0600)`);
  }
  const text = readFileSync(path, "utf8").trim();
  if (text === "") throw new Error(`${path} is empty`);
  return text;
}

/**
 * The provisioning token from the private output of `agentcapsule app
 * register --output-file` (the CLI's envelope, `.data.provisioning_token`),
 * or from a file holding the token alone.
 */
export function readProvisioningToken(path: string): string {
  const text = readPrivate(path);
  if (!text.startsWith("{")) return text;
  const doc = JSON.parse(text) as { data?: { provisioning_token?: unknown }; provisioning_token?: unknown };
  const token = doc.data?.provisioning_token ?? doc.provisioning_token;
  if (typeof token !== "string" || token === "") throw new Error(`${path} holds no provisioning_token`);
  return token;
}

export function readJson(path: string): unknown {
  return JSON.parse(readFileSync(path, "utf8"));
}

/** Writes a new file with mode 0600; refuses to replace an existing one. */
export function writeNewPrivate(path: string, text: string): void {
  const fd = openSync(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o600);
  try {
    writeSync(fd, text);
  } finally {
    closeSync(fd);
  }
}
