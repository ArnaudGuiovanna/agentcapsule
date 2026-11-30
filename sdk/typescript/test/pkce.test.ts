import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  AgentCapsuleError,
  base64UrlDecode,
  base64UrlEncode,
  createCodeChallenge,
  createCodeVerifier,
  createNonce,
  createPkcePair,
  createState,
  newIdempotencyKey,
  parseTimestamp,
} from "@agentcapsule/sdk";
import { UUID } from "./helpers.js";

const bytes = (text: string) => new TextEncoder().encode(text);

describe("base64url", () => {
  it("matches the RFC 4648 test vectors, without padding", () => {
    const vectors: Array<[string, string]> = [
      ["", ""],
      ["f", "Zg"],
      ["fo", "Zm8"],
      ["foo", "Zm9v"],
      ["foob", "Zm9vYg"],
      ["fooba", "Zm9vYmE"],
      ["foobar", "Zm9vYmFy"],
    ];
    for (const [plain, encoded] of vectors) {
      assert.equal(base64UrlEncode(bytes(plain)), encoded);
      assert.deepEqual(base64UrlDecode(encoded), bytes(plain));
    }
  });

  it("uses the URL-safe alphabet and round-trips every byte", () => {
    assert.equal(base64UrlEncode(new Uint8Array([0xfb, 0xff, 0xfe])), "-__-");
    const all = new Uint8Array(256).map((_, i) => i);
    assert.deepEqual(base64UrlDecode(base64UrlEncode(all)), all);
  });

  it("refuses text that is not base64url", () => {
    for (const bad of ["Zg=", "Z", "Zm9v+", "Zm9v/", "Zm 9v", "Zh"]) {
      assert.throws(() => base64UrlDecode(bad), AgentCapsuleError, bad);
    }
  });
});

describe("PKCE", () => {
  it("computes the S256 challenge of RFC 7636 appendix B", async () => {
    const octets = new Uint8Array([
      116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212, 37, 77, 105, 214, 191, 240, 91, 88, 5, 88, 83, 132, 141, 121,
    ]);
    const verifier = base64UrlEncode(octets);
    assert.equal(verifier, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    assert.equal(await createCodeChallenge(verifier), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  });

  it("creates verifiers of 43 to 128 unreserved characters", () => {
    const verifier = createCodeVerifier();
    assert.match(verifier, /^[A-Za-z0-9_-]{43}$/);
    assert.notEqual(createCodeVerifier(), verifier);
    assert.match(createCodeVerifier(96), /^[A-Za-z0-9_-]{128}$/);
    assert.throws(() => createCodeVerifier(31), AgentCapsuleError);
    assert.throws(() => createCodeVerifier(97), AgentCapsuleError);
  });

  it("refuses a verifier outside RFC 7636", async () => {
    for (const bad of ["short", "x".repeat(129), "a".repeat(42) + "+", "é".repeat(43)]) {
      await assert.rejects(createCodeChallenge(bad), AgentCapsuleError);
    }
    assert.match(await createCodeChallenge("a-._~".repeat(9)), /^[A-Za-z0-9_-]{43}$/);
  });

  it("creates a pair and random state and nonce values", async () => {
    const pair = await createPkcePair();
    assert.equal(pair.method, "S256");
    assert.equal(pair.challenge, await createCodeChallenge(pair.verifier));
    const values = new Set([createState(), createState(), createNonce(), createNonce()]);
    assert.equal(values.size, 4);
    for (const value of values) assert.match(value, /^[A-Za-z0-9_-]{43}$/);
  });
});

describe("idempotency keys", () => {
  it("are random version 4 UUIDs", () => {
    const keys = new Set(Array.from({ length: 50 }, () => newIdempotencyKey()));
    assert.equal(keys.size, 50);
    for (const key of keys) assert.match(key, UUID);
  });
});

describe("timestamps", () => {
  it("parse the API's offsets and microseconds the same way everywhere", () => {
    assert.equal(parseTimestamp("2026-11-30T22:47:17.437592+01:00").toISOString(), "2026-11-30T21:47:17.437Z");
    assert.equal(parseTimestamp("2026-11-30T21:47:17Z").toISOString(), "2026-11-30T21:47:17.000Z");
    assert.equal(parseTimestamp("2026-11-30T21:47:17.4z").toISOString(), "2026-11-30T21:47:17.400Z");
    for (const bad of ["2026-11-30 22:47:17", "2026-11-30T22:47:17", "yesterday", "2026-13-40T99:00:00Z"]) {
      assert.throws(() => parseTimestamp(bad), AgentCapsuleError, bad);
    }
  });
});
