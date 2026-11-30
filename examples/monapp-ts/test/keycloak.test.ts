import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { TestBrowser, attributes, decodeEntities, parseLoginForm, type BrowserFetch } from "../src/keycloak.js";

const page = readFileSync(new URL("../../test/fixtures/keycloak-login.html", import.meta.url), "utf8");
const ISSUER = "https://idp.acme.test:9444/realms/agentcapsule";
const AUTHORIZE = `${ISSUER}/protocol/openid-connect/auth?client_id=monapp&response_type=code&state=S1`;
const ACTION = `${ISSUER}/login-actions/authenticate?session_code=SESSIONCODE&execution=4f1a2b3c-0000-4000-8000-000000000001&client_id=monapp&tab_id=TAB123&client_data=e30`;
const CALLBACK = "https://monapp.acme.test/sdk-acceptance/callback";
const RETURNED = `${CALLBACK}?state=S1&session_state=x&iss=${encodeURIComponent(ISSUER)}&code=C1`;
const CREDENTIALS = { username: "sdk-alice", password: "test-only-password" }; // gitleaks:allow test fixture, not a credential

interface Seen {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string | undefined;
  redirect: string | undefined;
}

/** A fake issuer: one handler per request, in order; records what it was sent. */
function issuer(...handlers: Array<(seen: Seen) => Response>): { fetch: BrowserFetch; seen: Seen[] } {
  const seen: Seen[] = [];
  const fetch: BrowserFetch = async (url, init) => {
    const request: Seen = {
      url,
      method: init.method ?? "GET",
      headers: { ...(init.headers as Record<string, string>) },
      body: typeof init.body === "string" ? init.body : undefined,
      redirect: init.redirect,
    };
    seen.push(request);
    const handler = handlers[seen.length - 1];
    assert.ok(handler, `unexpected request ${seen.length}: ${request.method} ${url}`);
    return handler(request);
  };
  return { fetch, seen };
}

function html(body: string, cookies: string[] = []): Response {
  const headers = new Headers({ "Content-Type": "text/html;charset=utf-8" });
  for (const c of cookies) headers.append("Set-Cookie", c);
  return new Response(body, { status: 200, headers });
}

function redirect(location: string, cookies: string[] = []): Response {
  const headers = new Headers({ Location: location });
  for (const c of cookies) headers.append("Set-Cookie", c);
  return new Response(null, { status: 302, headers });
}

test("decodes the character references of attribute values", () => {
  assert.equal(decodeEntities("a&amp;b&#x3D;c&#61;&quot;&#39;&lt;&gt;&unknown;"), `a&b=c="'<>&unknown;`);
  const attrs = attributes(`<input type="hidden" name='credentialId' value=abc&amp;d disabled />`);
  assert.equal(attrs.get("type"), "hidden");
  assert.equal(attrs.get("name"), "credentialId");
  assert.equal(attrs.get("value"), "abc&d");
  assert.equal(attrs.get("disabled"), "");
});

test("finds the realm's password form, its decoded action and hidden inputs", () => {
  const form = parseLoginForm(page, AUTHORIZE);
  assert.ok(form);
  assert.equal(form.action, ACTION);
  assert.deepEqual(form.hidden, [["credentialId", ""]]);
  assert.equal(parseLoginForm("<html><form id='other' action='/x'></form></html>", AUTHORIZE), undefined);
});

test("signs in with the password form and returns the callback unfollowed", async () => {
  const fake = issuer(
    () => html(page, ["AUTH_SESSION_ID=a1;Version=1;Path=/realms/agentcapsule/;Secure;HttpOnly;SameSite=None", "KC_RESTART=r1;Version=1;Path=/realms/agentcapsule/;Secure;HttpOnly"]),
    () => redirect(RETURNED, ["KC_RESTART=;Version=1;Max-Age=0;Path=/realms/agentcapsule/", "KEYCLOAK_SESSION=s1;Path=/realms/agentcapsule/"]),
  );
  const browser = new TestBrowser(ISSUER, CALLBACK, { fetch: fake.fetch });
  assert.equal(await browser.authorize(AUTHORIZE, CREDENTIALS), RETURNED);
  assert.equal(fake.seen.length, 2, "the callback is never requested");
  const [get, post] = fake.seen as [Seen, Seen];
  assert.equal(get.url, AUTHORIZE);
  assert.equal(get.redirect, "manual");
  assert.equal(get.headers.Cookie, undefined);
  assert.equal(post.url, ACTION);
  assert.equal(post.method, "POST");
  assert.equal(post.redirect, "manual");
  assert.equal(post.headers["Content-Type"], "application/x-www-form-urlencoded");
  assert.equal(post.headers.Cookie, "AUTH_SESSION_ID=a1; KC_RESTART=r1");
  const form = new URLSearchParams(post.body);
  assert.deepEqual([...form.keys()], ["credentialId", "username", "password"]);
  assert.equal(form.get("username"), CREDENTIALS.username);
  assert.equal(form.get("password"), CREDENTIALS.password);
  assert.equal(form.get("credentialId"), "");
});

test("follows redirects on the issuer's origin with its cookies, and ends at the callback of an existing session", async () => {
  const login = `${ISSUER}/login-actions/restart?client_id=monapp`;
  const fake = issuer(
    () => redirect("/realms/agentcapsule/login-actions/restart?client_id=monapp", ["AUTH_SESSION_ID=a2;Path=/realms/agentcapsule/"]),
    () => html(page),
    () => redirect(RETURNED),
  );
  const browser = new TestBrowser(ISSUER, CALLBACK, { fetch: fake.fetch });
  assert.equal(await browser.authorize(AUTHORIZE, CREDENTIALS), RETURNED);
  assert.equal(fake.seen[1]!.url, login);
  assert.equal(fake.seen[1]!.headers.Cookie, "AUTH_SESSION_ID=a2");

  const sso = issuer(() => redirect(RETURNED));
  assert.equal(await new TestBrowser(ISSUER, CALLBACK, { fetch: sso.fetch }).authorize(AUTHORIZE, CREDENTIALS), RETURNED);
  assert.equal(sso.seen.length, 1);
});

test("refuses to leave the issuer's origin, before and after the form", async () => {
  const away = issuer(() => redirect("https://elsewhere.acme.test/login"));
  await assert.rejects(new TestBrowser(ISSUER, CALLBACK, { fetch: away.fetch }).authorize(AUTHORIZE, CREDENTIALS), /leave the issuer's origin/);
  assert.equal(away.seen.length, 1);

  const foreignForm = page.replace(`action="https://idp.acme.test:9444/`, `action="https://elsewhere.acme.test/`);
  const posting = issuer(() => html(foreignForm));
  await assert.rejects(new TestBrowser(ISSUER, CALLBACK, { fetch: posting.fetch }).authorize(AUTHORIZE, CREDENTIALS), /posts to another origin/);
  assert.equal(posting.seen.length, 1, "the password is never sent elsewhere");

  await assert.rejects(new TestBrowser(ISSUER, CALLBACK).authorize("https://elsewhere.acme.test/auth", CREDENTIALS), /leave the issuer's origin/);
});

test("reports a refused password or another page without their content", async () => {
  const refused = issuer(() => html(page), () => html(page));
  const error = await new TestBrowser(ISSUER, CALLBACK, { fetch: refused.fetch }).authorize(AUTHORIZE, CREDENTIALS).catch((e: Error) => e);
  assert.ok(error instanceof Error);
  assert.match(error.message, /did not accept the test member's credentials/);
  assert.ok(!error.message.includes(CREDENTIALS.password));

  const profile = `<html><body id="keycloak-bg" data-page-id="login-login-update-profile"><form id="kc-update-profile-form" action="/x"></form></body></html>`;
  const action = issuer(() => html(page), () => redirect(`${ISSUER}/login-actions/required-action?execution=UPDATE_PROFILE`), () => html(profile));
  await assert.rejects(new TestBrowser(ISSUER, CALLBACK, { fetch: action.fetch }).authorize(AUTHORIZE, CREDENTIALS), /stopped at the page login-login-update-profile/);

  const noForm = issuer(() => html("<html><body data-page-id='error'>Invalid parameter: redirect_uri</body></html>"));
  await assert.rejects(new TestBrowser(ISSUER, CALLBACK, { fetch: noForm.fetch }).authorize(AUTHORIZE, CREDENTIALS), /did not show the realm's password form but the page error/);

  const failing = issuer(() => new Response("busy", { status: 503 }));
  await assert.rejects(new TestBrowser(ISSUER, CALLBACK, { fetch: failing.fetch }).authorize(AUTHORIZE, CREDENTIALS), /HTTP 503/);

  const loop = issuer(...Array.from({ length: 8 }, () => () => redirect(AUTHORIZE)));
  await assert.rejects(new TestBrowser(ISSUER, CALLBACK, { fetch: loop.fetch }).authorize(AUTHORIZE, CREDENTIALS), /too many times/);
});

test("needs an HTTPS issuer", () => {
  assert.throws(() => new TestBrowser("http://idp.acme.test/realms/agentcapsule", CALLBACK), /HTTPS/);
});
