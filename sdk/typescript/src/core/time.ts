import { AgentCapsuleError } from "./errors.js";

const RFC3339 = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$/i;

/**
 * Parses a time the API gives: RFC 3339 with the API host's offset and up to
 * microseconds (`2026-11-30T22:47:17.437592+01:00`). Fractions past the
 * millisecond are dropped, the same way in every JavaScript engine. Compare
 * the Dates, never the strings. Send times as `date.toISOString()` (UTC).
 */
export function parseTimestamp(text: string): Date {
  const m = typeof text === "string" ? RFC3339.exec(text) : null;
  const fraction = m?.[2] === undefined ? "" : `.${m[2].slice(0, 3).padEnd(3, "0")}`;
  const time = m ? Date.parse(`${m[1]}${fraction}${m[3]!.toUpperCase()}`) : Number.NaN;
  if (Number.isNaN(time)) throw new AgentCapsuleError("invalid_response", "not an RFC 3339 time with an offset");
  return new Date(time);
}
