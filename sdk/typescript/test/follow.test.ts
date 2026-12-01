// follow(): the frame scripts of the audit's SDK-07, against a fake API.
import assert from "node:assert/strict";
import type { ServerResponse } from "node:http";
import { afterEach, describe, it } from "node:test";
import {
  AccessRevokedError,
  ActivationRequiredError,
  AgentCapsule,
  AgentCapsuleError,
  ApiError,
  isApiError,
  type InvocationEvent,
  type TokenRequest,
} from "@agentcapsule/sdk";
import { delay, json, problem, startServer, type Recorded } from "./helpers.js";

const INV = `op_${"c".repeat(32)}`;
const EVENTS = `/v1/invocations/${INV}/events`;
const RESULT = `/v1/invocations/${INV}/result`;

type Script = (req: Recorded, res: ServerResponse, connection: number) => unknown;

function open(res: ServerResponse): void {
  res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store", "X-Accel-Buffering": "no", "X-Request-ID": "stream" });
  res.flushHeaders();
}

/** One frame as events.go writes it. */
function frame(type: string, data: unknown, id?: string): string {
  return `event: ${type}\n${id ? `id: ${id}\n` : ""}data: ${JSON.stringify(data)}\n\n`;
}

const state = (s: string, attempt = 1) => frame("state", { attempt, state: s });
const deltaFrame = (attempt: number, seq: number, text: string) => frame("delta", { seq, text }, `${attempt}:${seq}`);
const end = (data: Record<string, unknown>) => frame("end", { attempt: 1, state: "completed", ...data });

/** Assertions that failed inside a script: a reconnection must not hide them. */
const scriptFailures: unknown[] = [];

afterEach(() => {
  const failures = scriptFailures.splice(0);
  if (failures.length > 0) throw failures[0];
});

async function fake(script: Script) {
  let connection = 0;
  return startServer(async (req, res) => {
    if (req.url === RESULT) return json(res, 200, { content: [{ type: "text", text: "a long answer" }] });
    if (req.url !== EVENTS) return problem(res, 404, "not_found");
    try {
      return await script(req, res, connection++);
    } catch (error) {
      scriptFailures.push(error);
      throw error;
    }
  });
}

/** A token function that hands out t1, then t2, t3... on each refresh. */
function rotatingToken() {
  const asked: TokenRequest[] = [];
  let n = 1;
  const provider = (request: TokenRequest) => {
    asked.push(request);
    if (request.refresh) n++;
    return `t${n}`;
  };
  return { asked, provider };
}

function capsule(url: string, token: ConstructorParameters<typeof AgentCapsule>[0]["token"] = "t1"): AgentCapsule {
  return new AgentCapsule({ baseUrl: url, token, allowInsecureLoopback: true });
}

const quick = { reconnect: { initialDelayMs: 1, maxDelayMs: 2 } };

async function readAll(stream: AsyncIterable<InvocationEvent>): Promise<InvocationEvent[]> {
  const events: InvocationEvent[] = [];
  for await (const event of stream) events.push(event);
  return events;
}

describe("follow", { timeout: 20_000 }, () => {
  it("yields typed state, delta, step and end events, and keeps the text", async () => {
    const server = await fake((_req, res) => {
      open(res);
      res.write(state("working"));
      res.write(": heartbeat\n\n");
      res.write(deltaFrame(1, 1, "Hel"));
      res.write(frame("step", { label: "Echo", seq: 2, state: "started", step: "echo.stream" }, "1:2"));
      res.write(deltaFrame(1, 3, "lo"));
      res.end(end({ result: { content: [{ type: "text", text: "Hello" }] } }));
    });
    try {
      let heartbeats = 0;
      const stream = capsule(server.url).follow(INV, { onHeartbeat: () => heartbeats++ });
      const events = await readAll(stream);
      assert.deepEqual(events, [
        { type: "state", state: "working", attempt: 1 },
        { type: "delta", id: "1:1", seq: 1, text: "Hel" },
        { type: "step", id: "1:2", seq: 2, step: "echo.stream", state: "started", label: "Echo" },
        { type: "delta", id: "1:3", seq: 3, text: "lo" },
        { type: "end", state: "completed", attempt: 1, result: { content: [{ type: "text", text: "Hello" }] } },
      ]);
      assert.equal(stream.text, "Hello");
      assert.equal(stream.steps.length, 1);
      assert.equal(stream.lastEventId, "1:3");
      assert.equal(heartbeats, 1);
      const [req] = server.requests;
      assert.equal(req!.headers.accept, "text/event-stream");
      assert.equal(req!.headers.authorization, "Bearer t1");
      assert.equal(req!.headers["last-event-id"], undefined);
    } finally {
      await server.close();
    }
  });

  it("drops earlier deltas on reset", async () => {
    const server = await fake((req, res, connection) => {
      open(res);
      if (connection === 0) {
        res.write(state("working", 1));
        res.write(deltaFrame(1, 1, "old "));
        res.write(deltaFrame(1, 2, "answer"));
        res.end(); // closed without end
        return;
      }
      assert.equal(req.headers["last-event-id"], "1:2");
      res.write(state("working", 2));
      res.write(frame("reset", { attempt: 2 }, "2:0"));
      res.write(deltaFrame(2, 1, "new"));
      res.end(frame("end", { attempt: 2, result: { content: [] }, state: "completed" }));
    });
    try {
      const stream = capsule(server.url).follow(INV, quick);
      const events = await readAll(stream);
      assert.deepEqual(events.map((e) => e.type), ["state", "delta", "delta", "state", "reset", "delta", "end"]);
      assert.deepEqual(events[4], { type: "reset", id: "2:0", attempt: 2 });
      assert.equal(stream.text, "new");
      assert.equal(server.requests.length, 2);
    } finally {
      await server.close();
    }
  });

  it("reads a large result from /result when end says result_available", async () => {
    const server = await fake((_req, res) => {
      open(res);
      res.write(state("working"));
      res.end(end({ result_available: true }));
    });
    try {
      const outcome = await capsule(server.url).follow(INV).collect();
      assert.equal(outcome.end.state, "completed");
      assert.equal(outcome.end.result_available, true);
      assert.deepEqual(outcome.end.result, { content: [{ type: "text", text: "a long answer" }] });
      assert.deepEqual(server.requests.map((r) => r.url), [EVENTS, RESULT]);
      assert.equal(server.requests[1]!.headers.authorization, "Bearer t1");
    } finally {
      await server.close();
    }
  });

  it("leaves the large result unread when asked", async () => {
    const server = await fake((_req, res) => {
      open(res);
      res.end(end({ result_available: true }));
    });
    try {
      const outcome = await capsule(server.url).follow(INV, { fetchResult: false }).collect();
      assert.equal(outcome.end.result, undefined);
      assert.equal(server.requests.length, 1);
    } finally {
      await server.close();
    }
  });

  it("resumes with the last id after a close without end, and after a cut connection", async () => {
    const server = await fake((req, res, connection) => {
      open(res);
      if (connection === 0) {
        res.write(state("working"));
        res.write(deltaFrame(1, 1, "a"));
        res.end();
        return;
      }
      if (connection === 1) {
        assert.equal(req.headers["last-event-id"], "1:1");
        res.write(state("working"));
        res.write(deltaFrame(1, 2, "b"));
        setTimeout(() => res.socket?.destroy(), 20);
        return;
      }
      assert.equal(req.headers["last-event-id"], "1:2");
      res.write(state("working"));
      res.write(deltaFrame(1, 2, "b")); // a duplicate is dropped
      res.write(deltaFrame(1, 3, "c"));
      res.end(end({ result: { content: [] } }));
    });
    try {
      const stream = capsule(server.url).follow(INV, quick);
      const events = await readAll(stream);
      assert.equal(stream.text, "abc");
      assert.deepEqual(events.map((e) => e.type), ["state", "delta", "delta", "delta", "end"], "repeated state frames are not repeated");
      assert.equal(server.requests.length, 3);
    } finally {
      await server.close();
    }
  });

  it("yields truncated and goes on to the end", async () => {
    const server = await fake((_req, res) => {
      open(res);
      res.write(deltaFrame(1, 1, "partial"));
      res.write(frame("truncated", { attempt: 1 }));
      res.end(end({ result: { content: [{ type: "text", text: "full" }] } }));
    });
    try {
      const events = await readAll(capsule(server.url).follow(INV));
      assert.deepEqual(events.map((e) => e.type), ["delta", "truncated", "end"]);
      assert.deepEqual(events[1], { type: "truncated", attempt: 1 });
    } finally {
      await server.close();
    }
  });

  it("refreshes the token once after revoked and resumes with the last id", async () => {
    const { asked, provider } = rotatingToken();
    const server = await fake((req, res, connection) => {
      open(res);
      if (connection === 0) {
        assert.equal(req.headers.authorization, "Bearer t1");
        res.write(state("working"));
        res.write(deltaFrame(1, 1, "a"));
        res.write(frame("revoked", {}));
        return; // the server closes after revoked; the reader stops first
      }
      assert.equal(req.headers.authorization, "Bearer t2");
      assert.equal(req.headers["last-event-id"], "1:1");
      res.write(state("working"));
      res.write(deltaFrame(1, 2, "b"));
      res.end(end({ result: { content: [] } }));
    });
    try {
      const stream = capsule(server.url, provider).follow(INV, quick);
      const events = await readAll(stream);
      assert.equal(stream.text, "ab");
      assert.ok(!events.some((e) => (e.type as string) === "revoked"), "revoked is handled, not yielded");
      assert.deepEqual(asked.filter((r) => r.refresh), [{ refresh: true, reason: "rejected" }]);
      assert.equal(server.requests.length, 2);
    } finally {
      await server.close();
    }
  });

  it("raises AccessRevokedError on a second revoked", async () => {
    const { provider } = rotatingToken();
    const server = await fake((_req, res, connection) => {
      if (connection > 1) {
        scriptFailures.push(new Error("the stream was reopened after a second revoked"));
        return problem(res, 404, "not_found");
      }
      open(res);
      res.write(state("working"));
      res.write(deltaFrame(1, connection + 1, "x"));
      res.write(frame("revoked", {}));
    });
    try {
      const stream = capsule(server.url, provider).follow(INV, quick);
      const events: InvocationEvent[] = [];
      await assert.rejects(
        async () => {
          for await (const event of stream) events.push(event);
        },
        (e: unknown) => {
          assert.ok(e instanceof AccessRevokedError);
          assert.equal(e.code, "access_revoked");
          assert.equal(e.reason, undefined);
          assert.equal(e.invocationId, INV);
          assert.equal(e.lastEventId, "1:2");
          assert.ok(!e.message.includes("t1") && !e.message.includes("t2"));
          return true;
        },
      );
      assert.equal(events.filter((e) => e.type === "delta").length, 2);
      assert.equal(server.requests.length, 2);
    } finally {
      await server.close();
    }
  });

  it("raises AccessRevokedError at once when access changed, without refreshing", async () => {
    const { asked, provider } = rotatingToken();
    const server = await fake((_req, res) => {
      open(res);
      res.write(state("working"));
      res.write(frame("revoked", { reason: "access_changed" }));
    });
    try {
      await assert.rejects(readAll(capsule(server.url, provider).follow(INV, quick)), (e: unknown) => e instanceof AccessRevokedError && e.reason === "access_changed");
      assert.equal(server.requests.length, 1);
      assert.equal(asked.filter((r) => r.refresh).length, 0);
    } finally {
      await server.close();
    }
  });

  it("reopens after each credential_expired with a fresh token", async () => {
    const { asked, provider } = rotatingToken();
    const server = await fake((req, res, connection) => {
      open(res);
      assert.equal(req.headers.authorization, `Bearer t${connection + 1}`);
      res.write(state("working"));
      if (connection < 2) {
        res.write(deltaFrame(1, connection + 1, String(connection)));
        res.write(frame("revoked", { reason: "credential_expired" }));
        return;
      }
      res.end(end({ result: { content: [] } }));
    });
    try {
      const stream = capsule(server.url, provider).follow(INV, quick);
      await readAll(stream);
      assert.equal(stream.text, "01");
      assert.equal(asked.filter((r) => r.refresh).length, 2);
      assert.equal(server.requests.length, 3);
    } finally {
      await server.close();
    }
  });

  it("follows an hour of work across the API's 15-minute deadlines and a token's expiry", async () => {
    // A task of up to an hour: the API ends each subscription after 15
    // minutes without end (events.go eventLifetime), and the person's token
    // expires once on the way. Each subscription resumes after the last id.
    const { asked, provider } = rotatingToken();
    const server = await fake((req, res, connection) => {
      open(res);
      assert.equal(req.headers["last-event-id"], connection === 0 ? undefined : `1:${connection}`);
      res.write(state("working"));
      res.write(": heartbeat\n\n");
      res.write(deltaFrame(1, connection + 1, `part${connection + 1} `));
      if (connection === 2) {
        res.write(frame("revoked", { reason: "credential_expired" }));
        return;
      }
      if (connection < 4) {
        res.end(); // the subscription's deadline
        return;
      }
      res.end(end({ result: { content: [{ type: "text", text: "done" }] } }));
    });
    try {
      const stream = capsule(server.url, provider).follow(INV, quick);
      const events = await readAll(stream);
      assert.equal(stream.text, "part1 part2 part3 part4 part5 ");
      assert.deepEqual(events.map((e) => e.type), ["state", "delta", "delta", "delta", "delta", "delta", "end"]);
      assert.equal(server.requests.length, 5);
      assert.equal(asked.filter((r) => r.refresh).length, 1);
      assert.deepEqual(server.requests.slice(3).map((r) => r.headers.authorization), ["Bearer t2", "Bearer t2"]);
    } finally {
      await server.close();
    }
  });

  it("raises AccessRevokedError when credential_expired comes back without a new token", async () => {
    const server = await fake((_req, res) => {
      open(res);
      res.write(state("working"));
      res.write(frame("revoked", { reason: "credential_expired" }));
    });
    try {
      await assert.rejects(readAll(capsule(server.url, "fixed-token").follow(INV, quick)), (e: unknown) => e instanceof AccessRevokedError && e.reason === "credential_expired");
      assert.equal(server.requests.length, 2);
    } finally {
      await server.close();
    }
  });

  it("raises AccessRevokedError when the reopening is refused", async () => {
    for (const [status, code] of [[404, "not_found"], [403, "forbidden"], [401, "authentication_required"]] as const) {
      const { provider } = rotatingToken();
      const server = await fake((_req, res, connection) => {
        if (connection > 0) return problem(res, status, code);
        open(res);
        res.write(state("working"));
        res.write(frame("revoked", {}));
      });
      try {
        await assert.rejects(readAll(capsule(server.url, provider).follow(INV, quick)), (e: unknown) => {
          assert.ok(e instanceof AccessRevokedError, `${status}`);
          assert.ok(e.cause instanceof ApiError && e.cause.status === status);
          return true;
        });
      } finally {
        await server.close();
      }
    }
  });

  it("reports a stream the person may not read as the API's answer", async () => {
    const server = await fake((_req, res) => problem(res, 404, "not_found"));
    try {
      await assert.rejects(readAll(capsule(server.url).follow(INV, quick)), (e: unknown) => isApiError(e, "not_found") && !(e instanceof AccessRevokedError));
      assert.equal(server.requests.length, 1);
    } finally {
      await server.close();
    }
  });

  it("maps activation_required on the stream", async () => {
    const server = await fake((_req, res) => problem(res, 403, "activation_required"));
    try {
      await assert.rejects(readAll(capsule(server.url).follow(INV)), ActivationRequiredError);
    } finally {
      await server.close();
    }
  });

  it("stops on close(), and collect() then reports the stream closed", async () => {
    const server = await fake((_req, res) => {
      open(res);
      res.write(state("working"));
      res.write(deltaFrame(1, 1, "a"));
    });
    try {
      const stream = capsule(server.url).follow(INV);
      const seen: string[] = [];
      for await (const event of stream) {
        seen.push(event.type);
        if (event.type === "delta") stream.close();
      }
      assert.deepEqual(seen, ["state", "delta"]);
      const other = capsule(server.url).follow(INV);
      setTimeout(() => other.close(), 30);
      await assert.rejects(other.collect(), (e: unknown) => e instanceof AgentCapsuleError && e.code === "stream_closed");
      await delay(1);
    } finally {
      await server.close();
    }
  });

  it("resumes from a given last event id", async () => {
    const server = await fake((req, res) => {
      assert.equal(req.headers["last-event-id"], "3:7");
      open(res);
      res.end(end({ attempt: 3, result: { content: [] } }));
    });
    try {
      const outcome = await capsule(server.url).follow(INV, { lastEventId: "3:7" }).collect();
      assert.equal(outcome.end.attempt, 3);
    } finally {
      await server.close();
    }
  });
});
