import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { InvalidResponseError, Transport, paginate, paginatePages, toPage, type PageQuery, type PageResponse } from "@agentcapsule/sdk";
import { json, startServer } from "./helpers.js";

const TOKEN = "test-token-3"; // gitleaks:allow test fixture, not a credential

interface Agent {
  id: string;
}

async function collect<T>(items: AsyncIterable<T>): Promise<T[]> {
  const out: T[] = [];
  for await (const item of items) out.push(item);
  return out;
}

describe("pagination", () => {
  it("walks a keyset route with after and limit until a short page", async () => {
    const ids = ["agt_1", "agt_2", "agt_3", "agt_4", "agt_5"];
    const server = await startServer((req, res) => {
      const url = new URL(req.url, "http://x");
      const after = url.searchParams.get("after");
      const limit = Number(url.searchParams.get("limit"));
      const start = after ? ids.indexOf(after) + 1 : 0;
      json(res, 200, { items: ids.slice(start, start + limit).map((id) => ({ id })) });
    });
    try {
      const transport = new Transport({ baseUrl: server.url, token: TOKEN, allowInsecureLoopback: true });
      const agents = paginate((query: PageQuery) => transport.json<PageResponse<Agent>>({ method: "GET", path: "/v1/agents", query: { ...query } }), { pageSize: 2 });
      assert.deepEqual((await collect(agents)).map((a) => a.id), ids);
      assert.deepEqual(
        server.requests.map((r) => r.url),
        ["/v1/agents?limit=2", "/v1/agents?after=agt_2&limit=2", "/v1/agents?after=agt_4&limit=2"],
      );
    } finally {
      await server.close();
    }
  });

  it("asks once more after an exactly full page, and starts after a given cursor", async () => {
    const pages: Record<string, Agent[]> = { "": [{ id: "a" }, { id: "b" }], b: [] };
    const queries: PageQuery[] = [];
    const items = await collect(
      paginate(async (query) => {
        queries.push(query);
        return { items: pages[query.after ?? ""] ?? [] };
      }, { pageSize: 2 }),
    );
    assert.deepEqual(items, [{ id: "a" }, { id: "b" }]);
    assert.deepEqual(queries, [{ limit: 2 }, { after: "b", limit: 2 }]);
    const resumed: PageQuery[] = [];
    await collect(paginate(async (query) => (resumed.push(query), { items: [] }), { after: "z" }));
    assert.deepEqual(resumed, [{ after: "z", limit: 100 }]);
  });

  it("follows the next cursor of routes that give one", async () => {
    const queries: PageQuery[] = [];
    const items = await collect(
      paginate(
        async (query) => {
          queries.push(query);
          if (!query.after) return { items: [1, 2], next: "c1" };
          if (query.after === "c1") return { items: [3], next: "c2" };
          return { items: [] };
        },
        { cursor: "next", pageSize: 2 },
      ),
    );
    assert.deepEqual(items, [1, 2, 3]);
    assert.deepEqual(queries, [{ limit: 2 }, { after: "c1", limit: 2 }, { after: "c2", limit: 2 }]);
  });

  it("stops a next-cursor route when next is absent, even on a full page", async () => {
    let calls = 0;
    const items = await collect(paginate(async () => (calls++, { items: ["x", "y"] }), { cursor: "next", pageSize: 2 }));
    assert.deepEqual(items, ["x", "y"]);
    assert.equal(calls, 1);
  });

  it("derives the cursor with a custom function", async () => {
    const queries: PageQuery[] = [];
    const items = await collect(
      paginate(
        async (query) => {
          queries.push(query);
          return query.after ? { items: [] } : { items: [{ request: "r1" }] };
        },
        { pageSize: 1, cursor: (item: { request: string }) => item.request },
      ),
    );
    assert.equal(items.length, 1);
    assert.deepEqual(queries[1], { after: "r1", limit: 1 });
  });

  it("refuses a cursor that does not advance and a page without items", async () => {
    await assert.rejects(collect(paginate(async () => ({ items: [{ id: "same" }] }), { pageSize: 1 })), InvalidResponseError);
    await assert.rejects(collect(paginate(async () => ({ items: [{ name: "no id" }] }), { pageSize: 1 })), InvalidResponseError);
    await assert.rejects(collect(paginate(async () => ({}) as PageResponse<unknown>)), InvalidResponseError);
  });

  it("checks the page size", () => {
    for (const pageSize of [0, 201, 1.5]) {
      assert.throws(() => paginate(async () => ({ items: [] }), { pageSize }), /page size/);
    }
  });

  it("gives whole pages with the cursor of the next one", async () => {
    const pages = await collect(
      paginatePages(async (query) => (query.after ? { items: [{ id: "c" }] } : { items: [{ id: "a" }, { id: "b" }] }), { pageSize: 2 }),
    );
    assert.deepEqual(pages, [
      { items: [{ id: "a" }, { id: "b" }], nextCursor: "b" },
      { items: [{ id: "c" }], nextCursor: undefined },
    ]);
    assert.deepEqual(toPage({ items: [{ id: "a" }] }, 1), { items: [{ id: "a" }], nextCursor: "a" });
    assert.deepEqual(toPage({ items: [{ id: "a" }] }, 2), { items: [{ id: "a" }], nextCursor: undefined });
    assert.deepEqual(toPage({ items: [1], next: "n" }, 5, "next"), { items: [1], nextCursor: "n" });
  });
});
