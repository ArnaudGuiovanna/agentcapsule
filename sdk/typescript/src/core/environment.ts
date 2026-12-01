/**
 * True in a browser page or worker: `window` and `document` are defined, or
 * the global scope is a WorkerGlobalScope. Node.js, Deno, Bun and server
 * runtimes are not browser-like.
 */
export function isBrowserLike(): boolean {
  const scope = globalThis as { window?: unknown; document?: unknown; WorkerGlobalScope?: unknown };
  if (typeof scope.window !== "undefined" && typeof scope.document !== "undefined") return true;
  return typeof scope.WorkerGlobalScope === "function" && globalThis instanceof (scope.WorkerGlobalScope as abstract new () => unknown);
}
