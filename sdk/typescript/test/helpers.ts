// A local node:http server that stands in for the AgentCapsule API in tests.
import { createServer, type IncomingHttpHeaders, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

export interface Recorded {
  method: string;
  url: string;
  headers: IncomingHttpHeaders;
  body: string;
}

export type Handler = (request: Recorded, response: ServerResponse, index: number) => unknown;

export interface MockServer {
  /** http://127.0.0.1:<port> */
  url: string;
  /** Every request but GET /v1/version, in arrival order. */
  requests: Recorded[];
  /** The GET /v1/version requests. */
  versionRequests: Recorded[];
  close(): Promise<void>;
}

export interface MockOptions {
  /** The body of GET /v1/version; null lets the handler answer it. */
  version?: Record<string, unknown> | null;
}

export async function startServer(handler: Handler, options: MockOptions = {}): Promise<MockServer> {
  const requests: Recorded[] = [];
  const versionRequests: Recorded[] = [];
  const version = options.version === undefined ? { api_major: 1, cli_protocol: 1 } : options.version;
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const recorded: Recorded = {
        method: req.method ?? "",
        url: req.url ?? "",
        headers: req.headers,
        body: Buffer.concat(chunks).toString("utf8"),
      };
      if (version !== null && recorded.method === "GET" && recorded.url === "/v1/version") {
        versionRequests.push(recorded);
        json(res, 200, version);
        return;
      }
      requests.push(recorded);
      Promise.resolve(handler(recorded, res, requests.length - 1)).catch((error: unknown) => {
        res.destroy(error instanceof Error ? error : new Error(String(error)));
      });
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    versionRequests,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

export function json(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  res.writeHead(status, { "Content-Type": "application/json", "X-Request-ID": "0123456789abcdef", ...headers });
  res.end(JSON.stringify(body));
}

export function problem(res: ServerResponse, status: number, code: string, headers: Record<string, string> = {}, extra: Record<string, unknown> = {}): void {
  res.writeHead(status, { "Content-Type": "application/problem+json", "X-Request-ID": "feedfacecafebeef", ...headers });
  res.end(JSON.stringify({ type: "about:blank", title: "Problem", status, code, ...extra }));
}

export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Fast retries for tests. */
export const quickRetry = { maxRetries: 3, baseDelayMs: 1, maxDelayMs: 5 };
