import { randomBytes, webCrypto } from "./encoding.js";
import { AgentCapsuleError } from "./errors.js";

/** The contract's Idempotency-Key: 1 to 200 visible ASCII characters. */
const KEY = /^[!-~]{1,200}$/;

/**
 * A new random idempotency key, a version 4 UUID. One key names one intent:
 * send the same key again, with the same body, to resume it after a lost
 * answer; the API then replays the first answer for 24 hours.
 */
export function newIdempotencyKey(): string {
  const crypto = webCrypto();
  if (typeof crypto.randomUUID === "function") return crypto.randomUUID();
  const b = randomBytes(16);
  b[6] = (b[6]! & 0x0f) | 0x40;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const hex = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** Throws unless the key is one the API accepts. */
export function checkIdempotencyKey(key: string): string {
  if (!KEY.test(key)) {
    throw new AgentCapsuleError("invalid_argument", "an Idempotency-Key is 1 to 200 visible ASCII characters, without spaces");
  }
  return key;
}
