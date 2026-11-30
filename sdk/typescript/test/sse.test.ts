import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { ServerResponse } from "node:http";
import { ApiError, EventStreamParser, InvalidResponseError, NetworkError, Transport, type ServerSentEvent } from "@agentcapsule/sdk";
import { delay, problem, startServer, type Recorded } from "./helpers.js";

const TOKEN = "test-token-4"; // gitleaks:allow test fixture, not a credential

function parseAll(chunks: string[], comments: string[] = []): { events: ServerSentEvent[]; parser: EventStreamParser } {
  const parser = new EventStreamParser({ onComment: (text) => comments.push(text) });
  const events = chunks.flatMap((chunk) => parser.push(chunk));
  parser.end();
  return { events, parser };
}

describe("event stream parser", () => {
  it("parses event, id, data and the default type", () => {
    const { events, parser } = parseAll(['event: state\ndata: {"state":"working","attempt":1}\n\n', 'id: 1:1\nevent: delta\ndata: {"seq":1,"text":"Hi"}\n\n', "data: plain\n\n"]);
    assert.deepEqual(events, [
      { type: "state", data: '{"state":"working","attempt":1}', lastEventId: "" },
      { type: "delta", data: '{"seq":1,"text":"Hi"}', lastEventId: "1:1" },
      { type: "message", data: "plain", lastEventId: "1:1" },
    ]);
    assert.equal(parser.lastEventId, "1:1");
  });

  it("accepts LF, CRLF and CR line ends, split anywhere", () => {
    const text = "event: a\r\ndata: one\r\n\r\nevent: b\rdata: two\r\rdata: three\n\n";
    const whole = parseAll([text]).events;
    assert.deepEqual(whole.map((e) => [e.type, e.data]), [["a", "one"], ["b", "two"], ["message", "three"]]);
    for (let size = 1; size <= 7; size++) {
      const chunks: string[] = [];
      for (let i = 0; i < text.length; i += size) chunks.push(text.slice(i, i + size));
      assert.deepEqual(parseAll(chunks).events, whole, `chunks of ${size}`);
    }
  });

  it("joins data lines, keeps spaces after the first, and reads fields without a colon", () => {
    const { events } = parseAll(["data: line one\ndata:  two spaces\ndata\ndata:\n\n"]);
    assert.deepEqual(events, [{ type: "message", data: "line one\n two spaces\n\n", lastEventId: "" }]);
  });

  it("reports comments, skips unknown fields and events without data", () => {
    const comments: string[] = [];
    const { events } = parseAll([": heartbeat\n\n", "event: nothing\n\n", "foo: bar\ndata: x\n\n", ":no space\n\n"], comments);
    assert.deepEqual(comments, ["heartbeat", "no space"]);
    assert.deepEqual(events, [{ type: "message", data: "x", lastEventId: "" }]);
  });

  it("reads retry, ignores a bad retry and an id with NUL", () => {
    const { parser, events } = parseAll(["retry: 2500\n", "retry: soon\n", "id: 3:4\n", "id: bad\u0000id\ndata: x\n\n"]);
    assert.equal(parser.retryMs, 2500);
    assert.equal(events[0]!.lastEventId, "3:4");
  });

  it("keeps the last id of a dispatched event only", () => {
    const parser = new EventStreamParser();
    parser.push("id: 1:1\ndata: a\n\nid: 1:2\ndata: b\n");
    assert.equal(parser.lastEventId, "1:1", "an event cut by the connection does not count");
    parser.end();
    assert.equal(parser.lastEventId, "1:1");
  });

  it("strips a leading byte order mark and splits multi-byte characters correctly", () => {
    const { events } = parseAll(["﻿data: é\n\n"]);
    assert.equal(events[0]!.data, "é");
    const bytes = new TextEncoder().encode("data: 日本\n\n");
    const decoder = new TextDecoder();
    const parser = new EventStreamParser();
    const out: ServerSentEvent[] = [];
    for (const byte of bytes) out.push(...parser.push(decoder.decode(new Uint8Array([byte]), { stream: true })));
    assert.equal(out[0]!.data, "日本");
  });
});

interface Script {
  (req: Recorded, res: ServerResponse, connection: number): unknown;
}

function eventStream(res: ServerResponse): void {
  res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8", "X-Request-ID": "stream" });
  res.flushHeaders();
}

async function startStream(script: Script) {
  let connection = 0;
  return startServer((req, res) => script(req, res, connection++));
}

function client(url: string): Transport {
  return new Transport({ baseUrl: url, token: TOKEN, allowInsecureLoopback: true });
}

const terminal = (e: ServerSentEvent) => e.type === "end" || e.type === "revoked";

describe("event stream reader", () => {
  it("reads events and heartbeats, then reconnects with Last-Event-ID", async () => {
    const server = await startStream(async (_req, res, connection) => {
      eventStream(res);
      if (connection === 0) {
        res.write('retry: 20\nevent: state\ndata: {"state":"working","attempt":1}\n\n');
        res.write(": heartbeat\n\n");
        res.write('id: 1:1\nevent: delta\ndata: {"seq":1,"text":"Hel"}\n\n');
        await delay(20);
        res.write('id: 1:2\nevent: delta\ndata: {"seq":2,"text":"lo"}\n\nid: 1:3\nevent: del');
        res.end();
        return;
      }
      res.write('event: state\ndata: {"state":"working","attempt":1}\n\n');
      res.write('id: 1:3\nevent: delta\ndata: {"seq":3,"text":"!"}\n\n');
      res.end('event: end\ndata: {"state":"completed","attempt":1}\n\n');
    });
    try {
      const comments: string[] = [];
      const stream = client(server.url).events({ path: "/v1/invocations/inv_1/events", isTerminal: terminal, onComment: (c) => comments.push(c) });
      const seen: string[] = [];
      for await (const event of stream) seen.push(`${event.type}:${event.lastEventId}`);
      assert.deepEqual(seen, ["state:", "delta:1:1", "delta:1:2", "state:1:2", "delta:1:3", "end:1:3"]);
      assert.deepEqual(comments, ["heartbeat"]);
      assert.equal(stream.lastEventId, "1:3");
      assert.equal(server.requests.length, 2);
      const [first, second] = server.requests;
      assert.equal(first!.headers["last-event-id"], undefined);
      assert.equal(first!.headers.accept, "text/event-stream");
      assert.equal(first!.headers.authorization, `Bearer ${TOKEN}`);
      assert.equal(second!.headers["last-event-id"], "1:2");
    } finally {
      await server.close();
    }
  });

  it("resumes from a given Last-Event-ID and stops at a terminal event", async () => {
    const server = await startStream((_req, res) => {
      eventStream(res);
      res.write('event: revoked\ndata: {}\n\n');
      // The connection stays open: the terminal event alone ends the reading.
    });
    try {
      const events: ServerSentEvent[] = [];
      for await (const event of client(server.url).events({ path: "/v1/invocations/inv_1/events", lastEventId: "2:7", isTerminal: terminal })) {
        events.push(event);
      }
      assert.deepEqual(events.map((e) => e.type), ["revoked"]);
      assert.equal(server.requests[0]!.headers["last-event-id"], "2:7");
    } finally {
      await server.close();
    }
  });

  it("does not reconnect after an API refusal", async () => {
    const server = await startStream((_req, res) => problem(res, 404, "not_found"));
    try {
      const stream = client(server.url).events({ path: "/v1/invocations/inv_x/events", isTerminal: terminal });
      await assert.rejects(async () => {
        for await (const _ of stream) assert.fail("no event expected");
      }, (e: unknown) => e instanceof ApiError && e.code === "not_found");
      assert.equal(server.requests.length, 1);
    } finally {
      await server.close();
    }
  });

  it("refuses an answer that is not an event stream", async () => {
    const server = await startStream((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end("{}");
    });
    try {
      await assert.rejects(async () => {
        for await (const _ of client(server.url).events({ path: "/v1/invocations/inv_1/events" })) assert.fail("no event expected");
      }, InvalidResponseError);
    } finally {
      await server.close();
    }
  });

  it("reconnects after a server error and gives up after maxRetries", async () => {
    const server = await startStream((_req, res) => problem(res, 503, "stream_capacity"));
    try {
      await assert.rejects(async () => {
        const stream = client(server.url).events({ path: "/v1/invocations/inv_1/events", reconnect: { maxRetries: 2, initialDelayMs: 1, maxDelayMs: 2 } });
        for await (const _ of stream) assert.fail("no event expected");
      }, (e: unknown) => e instanceof ApiError && e.code === "stream_capacity");
      assert.equal(server.requests.length, 3);
    } finally {
      await server.close();
    }
  });

  it("reconnects after a stream limit, which comes without Retry-After", async () => {
    const server = await startStream((_req, res, connection) => {
      if (connection === 0) return problem(res, 429, "too_many_streams");
      eventStream(res);
      res.end('event: end\ndata: {}\n\n');
    });
    try {
      const events: ServerSentEvent[] = [];
      for await (const event of client(server.url).events({ path: "/v1/invocations/inv_1/events", isTerminal: terminal, reconnect: { initialDelayMs: 1 } })) {
        events.push(event);
      }
      assert.deepEqual(events.map((e) => e.type), ["end"]);
      assert.equal(server.requests.length, 2);
    } finally {
      await server.close();
    }
  });

  it("ends without reconnecting when reconnect is off", async () => {
    const server = await startStream((_req, res) => {
      eventStream(res);
      res.end("data: only\n\n");
    });
    try {
      const events: ServerSentEvent[] = [];
      for await (const event of client(server.url).events({ path: "/v1/x/events", reconnect: false })) events.push(event);
      assert.deepEqual(events.map((e) => e.data), ["only"]);
      assert.equal(server.requests.length, 1);
    } finally {
      await server.close();
    }
  });

  it("reconnects when the stream stays silent past the idle timeout", async () => {
    const server = await startStream((_req, res, connection) => {
      eventStream(res);
      if (connection === 0) {
        res.write("id: 1:1\ndata: first\n\n");
        return; // then silence
      }
      res.end('event: end\ndata: {}\n\n');
    });
    try {
      const events: ServerSentEvent[] = [];
      for await (const event of client(server.url).events({ path: "/v1/x/events", idleTimeoutMs: 100, isTerminal: terminal, reconnect: { initialDelayMs: 1 } })) {
        events.push(event);
      }
      assert.deepEqual(events.map((e) => e.type), ["message", "end"]);
      assert.equal(server.requests[1]!.headers["last-event-id"], "1:1");
    } finally {
      await server.close();
    }
  });

  it("stops on abort with the signal's reason", async () => {
    const server = await startStream((_req, res) => {
      eventStream(res);
      res.write("data: first\n\n");
    });
    try {
      const controller = new AbortController();
      const seen: string[] = [];
      await assert.rejects(async () => {
        for await (const event of client(server.url).events({ path: "/v1/x/events", signal: controller.signal })) {
          seen.push(event.data);
          setTimeout(() => controller.abort(), 10);
        }
      }, (e: unknown) => e instanceof Error && e.name === "AbortError");
      assert.deepEqual(seen, ["first"]);
      assert.equal(server.requests.length, 1);
    } finally {
      await server.close();
    }
  });

  it("closes quietly on close() and on break", async () => {
    const server = await startStream((_req, res) => {
      eventStream(res);
      res.write("data: a\n\ndata: b\n\n");
    });
    try {
      const stream = client(server.url).events({ path: "/v1/x/events" });
      const seen: string[] = [];
      for await (const event of stream) {
        seen.push(event.data);
        stream.close();
      }
      assert.deepEqual(seen, ["a"]);
      for await (const _ of client(server.url).events({ path: "/v1/x/events" })) break;
      assert.equal(server.requests.length, 2);
    } finally {
      await server.close();
    }
  });

  it("reports a connection that keeps failing as a network error", async () => {
    const server = await startStream((_req, res) => {
      res.socket?.destroy();
    });
    try {
      await assert.rejects(async () => {
        for await (const _ of client(server.url).events({ path: "/v1/x/events", reconnect: { maxRetries: 1, initialDelayMs: 1 } })) assert.fail();
      }, NetworkError);
      assert.equal(server.requests.length, 2);
    } finally {
      await server.close();
    }
  });
});
