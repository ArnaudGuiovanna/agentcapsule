/**
 * Versions. The SDK speaks API major version 1 (GET /v1/version, `api_major`);
 * within it the contract only grows. The package's own version is set by the
 * release, which versions the SDK like the platform; see the README.
 */
import { FeatureUnavailableError } from "./errors.js";

/** The API major version this SDK speaks. */
export const SUPPORTED_API_MAJOR = 1;

/**
 * The release assumed for an installation whose GET /v1/version gives no
 * `release`: those answers predate the field, which v0.1.18 lacks.
 */
export const BASELINE_RELEASE = "v0.1.18";

interface Release {
  core: [number, number, number];
  pre: string[];
}

const RELEASE = /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$/;

function parseRelease(text: string): Release | undefined {
  const m = RELEASE.exec(text);
  if (!m) return undefined;
  return { core: [Number(m[1]), Number(m[2]), Number(m[3])], pre: m[4] ? m[4].split(".") : [] };
}

/**
 * Compares two releases (`v0.1.19`, `0.1.19-rc.1`) by semantic versioning
 * precedence: negative, zero or positive. Undefined when one does not parse.
 */
export function compareReleases(a: string, b: string): number | undefined {
  const x = parseRelease(a);
  const y = parseRelease(b);
  if (!x || !y) return undefined;
  for (let i = 0; i < 3; i++) {
    const d = x.core[i]! - y.core[i]!;
    if (d !== 0) return Math.sign(d);
  }
  if (x.pre.length === 0 || y.pre.length === 0) return Math.sign(y.pre.length - x.pre.length);
  for (let i = 0; i < Math.max(x.pre.length, y.pre.length); i++) {
    const p = x.pre[i];
    const q = y.pre[i];
    if (p === undefined) return -1;
    if (q === undefined) return 1;
    const pn = /^\d+$/.test(p);
    const qn = /^\d+$/.test(q);
    if (pn && qn) {
      const d = Number(p) - Number(q);
      if (d !== 0) return Math.sign(d);
    } else if (pn !== qn) {
      return pn ? -1 : 1;
    } else if (p !== q) {
      return p < q ? -1 : 1;
    }
  }
  return 0;
}

/**
 * Throws FeatureUnavailableError when the installation's release is older
 * than `since`, the release that first serves an operation (its `x-since`).
 * An installation without `release` counts as BASELINE_RELEASE. A release
 * candidate or a rehearsal (`v0.1.26-rc.1`) counts as the release it
 * prepares: its contract is that release's (`info.version` 0.1.26), so it
 * serves that release's operations. A release that does not parse (a
 * development build) is let through: the API stays the judge.
 */
export function requireRelease(serverRelease: string | undefined, since: string): void {
  if (!parseRelease(since)) throw new FeatureUnavailableError(since, serverRelease, "this operation names a release that does not parse");
  const effective = serverRelease ?? BASELINE_RELEASE;
  const parsed = parseRelease(effective);
  const order = compareReleases(parsed ? parsed.core.join(".") : effective, since);
  if (order !== undefined && order < 0) throw new FeatureUnavailableError(since, serverRelease);
}
