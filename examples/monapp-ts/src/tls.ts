// Trust a private installation CA for this process. The SDK uses the
// platform's fetch and has no per-client CA (README, "TLS with a private
// CA"): an application trusts the CA process-wide, as this test does.
import { readFileSync } from "node:fs";
import * as tls from "node:tls";

interface DefaultCertificates {
  getCACertificates?: (type?: "default" | "system" | "bundled" | "extra") => string[];
  setDefaultCACertificates?: (certs: string[]) => void;
}

/**
 * Adds the PEM certificates of these files to the default CA store of this
 * process (Node.js 22.19 or 24.5 and later), used by fetch.
 */
export function trustCertificates(paths: readonly string[]): void {
  const files = paths.filter((p) => p !== "");
  if (files.length === 0) return;
  const api = tls as unknown as DefaultCertificates;
  if (typeof api.setDefaultCACertificates !== "function" || typeof api.getCACertificates !== "function") {
    throw new Error("this Node.js cannot add a CA at run time: use Node.js 22.19 or later, or start it with NODE_EXTRA_CA_CERTS");
  }
  const added: string[] = [];
  for (const file of files) {
    const pem = readFileSync(file, "utf8");
    if (/PRIVATE KEY/.test(pem)) throw new Error(`${file} holds a private key: give the public certificate only`);
    const certs = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g);
    if (!certs) throw new Error(`${file} holds no PEM certificate`);
    added.push(...certs);
  }
  api.setDefaultCACertificates([...api.getCACertificates("default"), ...added]);
}
