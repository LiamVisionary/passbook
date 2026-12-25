// SPDX-License-Identifier: Apache-2.0
// The PassBook plugin's sign-in (src/plugin.ts): who may ask, and where an answer may go. The whole flow, against the
// real PassBook, is tests/test_passbook_plugin.py.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";

import { handleRelay } from "../src/index.ts";
import { PLUGIN_PATHS, outside } from "../src/plugin.ts";
import { Database, machine, proof } from "./helpers.ts";

const HOME = "https://relay.test";
const CLAUDE = "https://claude.ai/api/mcp/auth_callback";
const VERIFIER = "v".repeat(43);
const CHALLENGE = createHash("sha256").update(VERIFIER).digest("base64url");

function relay() {
  const database = new Database();
  database.db.exec(readFileSync(new URL("../schema.sql", import.meta.url), "utf8"));
  const send = async (method: string, path: string, body?: string, headers: Record<string, string> = {}, now = new Date()) => {
    const response = await handleRelay(new Request(HOME + path, { method, body, headers, redirect: "manual" }), database as unknown as D1Database, undefined, now);
    assert.ok(response, `${method} ${path} is a relay route`);
    return response;
  };
  const register = async (redirects: unknown, name = "Claude") => {
    const response = await send("POST", "/oauth/register", JSON.stringify({ client_name: name, redirect_uris: redirects }));
    return { status: response.status, body: await response.json() as Record<string, any> };
  };
  const authorize = (client: string, redirect: string, more: Record<string, string> = {}) => send("GET", "/oauth/authorize?" + new URLSearchParams({
    response_type: "code", client_id: client, redirect_uri: redirect, state: "s", code_challenge: CHALLENGE, code_challenge_method: "S256", ...more }));
  return { database, send, register, authorize };
}

test("an app with no token is told where to sign in, and everything it then needs is there", async () => {
  const { send } = relay();
  for (const headers of [{}, { authorization: "Bearer pbat_" + "x".repeat(43) }, { authorization: "Basic abc" }] as Record<string, string>[]) {
    const response = await send("POST", "/mcp", "{}", headers);
    assert.equal(response.status, 401);
    assert.match(response.headers.get("www-authenticate")!, /^Bearer .*resource_metadata="https:\/\/relay\.test\/\.well-known\/oauth-protected-resource\/mcp"/);
  }
  for (const path of ["/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"]) {
    const said = await (await send("GET", path)).json() as Record<string, any>;
    assert.equal(said.resource, HOME + "/mcp");
    assert.deepEqual(said.authorization_servers, [HOME]);
  }
  const server = await (await send("GET", "/.well-known/oauth-authorization-server")).json() as Record<string, any>;
  assert.equal(server.issuer, HOME);
  assert.deepEqual([server.client_id_metadata_document_supported, server.authorization_response_iss_parameter_supported], [true, true]);
  assert.deepEqual(server.token_endpoint_auth_methods_supported, ["none"]);
  assert.ok(server.scopes_supported.includes("offline_access"));
});

test("an answer goes only where the app said when it registered", async () => {
  const { register, authorize, database } = relay();
  const { body: { client_id } } = await register([CLAUDE]);
  assert.equal((await authorize(client_id, CLAUDE)).status, 200);
  for (const other of ["https://evil.example/cb", CLAUDE + "/x", CLAUDE + "?a=1", "http://claude.ai/api/mcp/auth_callback", "https://claude.ai.evil.example/api/mcp/auth_callback"]) {
    const response = await authorize(client_id, other);
    assert.equal(response.status, 400, other);
    assert.equal(response.headers.get("location"), null, "an address nobody checked is never redirected to");
  }
  assert.equal((await authorize("made-up", CLAUDE)).status, 400);
  assert.equal(database.db.prepare("SELECT COUNT(*) AS n FROM passbook_plugin_grants").get()!.n, 1);
});

test("a program on this computer may answer on any free port, and only there", async () => {
  const { register, authorize } = relay();
  const { body: { client_id } } = await register(["http://localhost:1/callback"], "Claude Code");
  assert.equal((await authorize(client_id, "http://localhost:51234/callback")).status, 200);
  for (const other of ["http://localhost:51234/other", "http://127.0.0.1:51234/callback", "http://localhost.evil.example:1/callback"]) {
    assert.equal((await authorize(client_id, other)).status, 400, other);
  }
});

test("addresses that run code or carry a password cannot be registered", async () => {
  const { register } = relay();
  for (const bad of ["javascript:alert(1)", "data:text/html,x", "file:///etc/passwd", "http://example.com/cb", "https://user:pw@example.com/cb", "https://example.com/cb#x", "passbook://agent", "", 7]) {
    assert.equal((await register([bad])).status, 400, String(bad));
  }
  assert.equal((await register([])).status, 400);
  assert.equal((await register(["cursor://anysphere.cursor-mcp/oauth/callback"])).status, 201);
});

test("PKCE, the response type and the address asked for are required, and refusals go back to the app", async () => {
  const { register, authorize } = relay();
  const { body: { client_id } } = await register([CLAUDE]);
  for (const [more, error] of [[{ code_challenge_method: "plain" }, "invalid_request"], [{ code_challenge: "" }, "invalid_request"],
    [{ response_type: "token" }, "unsupported_response_type"], [{ resource: "https://other.example/mcp" }, "invalid_target"]] as [Record<string, string>, string][]) {
    const response = await authorize(client_id, CLAUDE, more);
    assert.equal(response.status, 302);
    const to = new URL(response.headers.get("location")!);
    assert.equal(to.origin + to.pathname, CLAUDE);
    assert.deepEqual([to.searchParams.get("error"), to.searchParams.get("state"), to.searchParams.get("iss")], [error, "s", HOME]);
  }
});

test("an app may name itself by a document on its own site, which has to be about that address", async t => {
  const { authorize } = relay();
  const id = "https://claude.ai/oauth/mcp-client.json";
  const fetched: string[] = [];
  const original = outside.fetch;
  t.after(() => { outside.fetch = original; });
  const serve = (body: unknown, status = 200) => { outside.fetch = async url => { fetched.push(url); return new Response(JSON.stringify(body), { status }); }; };
  serve({ client_id: id, client_name: "Claude", redirect_uris: [CLAUDE] });
  assert.equal((await authorize(id, CLAUDE)).status, 200);
  assert.equal((await authorize(id, "https://evil.example/cb")).status, 400);
  serve({ client_id: "https://somebody.else/client.json", redirect_uris: [CLAUDE] });
  assert.equal((await authorize(id, CLAUDE)).status, 400);
  serve({}, 302);
  assert.equal((await authorize(id, CLAUDE)).status, 400);
  fetched.length = 0;
  for (const inside of ["https://127.0.0.1/c.json", "https://localhost/c.json", "https://[::1]/c.json", "https://example.com:8443/c.json", "https://example.com/"]) {
    assert.equal((await authorize(inside, CLAUDE)).status, 400, inside);
  }
  assert.deepEqual(fetched, [], "an address inside a network is never asked");
});

test("a name cannot write into the page, and the page runs only its own script", async () => {
  const { register, authorize } = relay();
  const { body: { client_id } } = await register(["https://evil.example/cb"], `</script><img src=x onerror="a">`);
  const response = await authorize(client_id, "https://evil.example/cb");
  const page = await response.text();
  assert.ok(!page.includes("<img"));
  assert.match(page, /a site PassBook does not know/);
  const policy = response.headers.get("content-security-policy")!;
  assert.match(policy, /default-src 'none'; script-src 'nonce-[a-f0-9]{32}'/);
  assert.match(policy, /frame-ancestors 'none'/);
});

test("the database alone opens nothing, and a request ends by itself", async () => {
  const { register, authorize, send, database } = relay();
  const { body: { client_id } } = await register([CLAUDE]);
  const page = await (await authorize(client_id, CLAUDE)).text();
  const ticket = JSON.parse(/id="given">(.*?)<\/script>/.exec(page)![1]).ticket as string;
  const request = /passbook:\/\/agent\?request=([A-Za-z0-9_-]{22})&amp;/.exec(page)![1];
  const row = JSON.stringify(database.db.prepare("SELECT * FROM passbook_plugin_grants").all());
  for (const secret of [ticket, request, "claude.ai", client_id]) assert.ok(!row.includes(secret));
  const look = async (now: Date) => await (await send("POST", "/oauth/connect", JSON.stringify({ ticket }), {}, now)).json() as Record<string, any>;
  assert.equal((await look(new Date())).state, "open");
  assert.equal((await look(new Date(Date.now() + 21 * 60_000))).state, "over");
  // PassBook's half is for PassBook: it has to be signed, and the ticket is not the request.
  assert.equal((await send("GET", `/api/passbook/agent-connects/${request}`)).status, 401);
  const owner = machine(), path = `/api/passbook/agent-connects/${request}`;
  const said = await (await send("GET", path, undefined, { "x-passbook-proof": proof(owner, "GET", path, "") })).json() as Record<string, any>;
  assert.deepEqual([said.name, said.site, said.kind], ["Claude", "claude.ai", "known"]);
  assert.ok(!JSON.stringify(said).includes(ticket));
});

test("the plugin's paths are its own, and a connector's secret address is not one of them", () => {
  for (const path of ["/mcp", "/mcp/", "/oauth/token", "/.well-known/oauth-protected-resource/mcp", "/api/passbook/agent-connects/x"]) assert.match(path, PLUGIN_PATHS);
  for (const path of ["/mcp/" + "a".repeat(32), "/mcpx", "/phone", "/api/passbook/agents", "/.well-known/security.txt"]) assert.doesNotMatch(path, PLUGIN_PATHS);
});
