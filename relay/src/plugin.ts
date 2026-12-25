// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rizzma, Inc.
//
// The PassBook plugin: one fixed address, /mcp, that an account in Claude, ChatGPT, Codex or any other MCP app connects
// to once. After that every chat in the account can ask to use its owner's keys, and none of them pairs again.
//
// It is the connector of src/connector.ts with a sign-in in front (OAuth 2.1, as MCP asks for it) in place of a secret
// URL, and the sign-in IS the pairing of Give an agent access:
//
//   1. the app calls /mcp, gets 401, and finds this server         GET  /.well-known/oauth-protected-resource/mcp
//                                                                  GET  /.well-known/oauth-authorization-server
//   2. it names itself, by a document on its own site or here      POST /oauth/register
//   3. it opens the Connect page in its user's browser             GET  /oauth/authorize
//   4. the page opens PassBook, passbook://agent?request=&relay=   PassBook reads who is asking and, once its owner has
//      picked the keys, leaves an invite's code for the page        GET, POST /api/passbook/agent-connects/<request>
//   5. the page's connector joins that invite and shows the number; the owner taps it in PassBook and proves it is them
//                                                                  POST /oauth/connect   (the page asks, over and over)
//   6. the page goes back to the app with a code, and the app trades it for tokens
//                                                                  POST /oauth/token
//
// What is secret here is the connector's cid, exactly as in connector.ts: whoever has it is the agent. It is never
// stored. While the page is open it is derived from the page's ticket; afterwards it is sealed inside each token's row
// under a key derived from that token. So whoever holds the database, but no token, can open nothing.
//
// Who is asking is told by where the answer goes, not by what the app calls itself: anyone may register the name
// "Claude", but only claude.ai receives what is sent to claude.ai.

import { CORS, ConnectorError, connected, contextOf, forget, pair, reply, serveMcp, touch, wait, type Context } from "./connector.ts";
import { connectPage, messagePage } from "./plugin-page.ts";
import { ID_SHAPE, b64, json, label, readSigned, sha256hex, unb64 } from "./proof.ts";

const MINUTE = 60_000, DAY = 86_400_000;
const CONNECT_MS = 20 * MINUTE;       // an invite lasts 15 of them
const CODE_MS = 5 * MINUTE;
const ACCESS_MS = DAY;
const REFRESH_MS = 90 * DAY;          // from its last use; connector.ts UNUSED_DAYS
const SCOPE = "passbook offline_access";
const MAX_FORM = 16 * 1024;
const PREFIX = "pbpg1.";
const TICKET = /^[A-Za-z0-9_-]{43}$/;
const CODE_IN_TEXT = /pba1\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{22}(?:\.[A-Za-z0-9_-]{4,200})?/;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** Fetches an app's own description of itself. Tests put their own here. */
export const outside = { fetch: (url: string, init: RequestInit) => fetch(url, init) };

const secret = () => b64(crypto.getRandomValues(new Uint8Array(32)));
const changes = (result: { meta?: { changes?: number } }) => Number(result.meta?.changes ?? 0);

async function digest(text: string) {
  return b64(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(text))));
}

// ── rows only their own secret opens ───────────────────────────────────────

type Kind = "connect" | "code" | "access" | "refresh";
type Connect = {
  client: string; redirect: string; appState: string; challenge: string; app: App;
  code?: string;       // the invite PassBook answered with
  joined?: boolean;    // …and the page's connector has joined it
};
type Grant = { cid: string; client: string; app: App };
type Code = Grant & { redirect: string; challenge: string };
/** `older` is the refresh token this one took the place of: it stops working once the new one is seen in use. */
type Token = Grant & { older?: string; refresh?: string };

const hashOf = (kind: Kind, key: string) => sha256hex(`${kind}:${key}`);

async function rowKey(kind: Kind, key: string) {
  const material = await crypto.subtle.importKey("raw", encoder.encode(key), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: encoder.encode("passbook-plugin:v1\n" + kind) },
    material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

async function sealRow(kind: Kind, key: string, value: unknown) {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, await rowKey(kind, key), encoder.encode(JSON.stringify(value)));
  return PREFIX + b64(nonce) + "." + b64(new Uint8Array(sealed));
}

async function put(database: D1Database, kind: Kind, key: string, value: unknown, now: Date, lasts: number) {
  await database.prepare("INSERT INTO passbook_plugin_grants (id_hash, kind, state, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)")
    .bind(await hashOf(kind, key), kind, await sealRow(kind, key, value), now.toISOString(), new Date(now.getTime() + lasts).toISOString()).run();
}

async function get<T>(database: D1Database, kind: Kind, key: string, now: Date): Promise<{ value: T; row: string; expiresAt: string } | null> {
  const found = await database.prepare("SELECT state, expires_at FROM passbook_plugin_grants WHERE id_hash = ?1 AND kind = ?2 AND expires_at > ?3 LIMIT 1")
    .bind(await hashOf(kind, key), kind, now.toISOString()).first<{ state: string; expires_at: string }>();
  if (!found) return null;
  const [nonce, sealed] = found.state.slice(PREFIX.length).split(".");
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(nonce) }, await rowKey(kind, key), unb64(sealed));
  return { value: JSON.parse(decoder.decode(plain)) as T, row: found.state, expiresAt: found.expires_at };
}

/** Change a row only if it is still as it was read: of two calls at once, one wins. */
async function swap(database: D1Database, kind: Kind, key: string, was: string, value: unknown) {
  return changes(await database.prepare("UPDATE passbook_plugin_grants SET state = ?3 WHERE id_hash = ?1 AND state = ?2")
    .bind(await hashOf(kind, key), was, await sealRow(kind, key, value)).run()) > 0;
}

const drop = async (database: D1Database, idHash: string) =>
  changes(await database.prepare("DELETE FROM passbook_plugin_grants WHERE id_hash = ?1").bind(idHash).run()) > 0;

// ── which app is asking ────────────────────────────────────────────────────

/** `known`: the site is that app's own. `local`: the answer goes to a program on the computer the page is open on, and
 *  the name is what that program calls itself. `other`: a site PassBook does not know, so its address is its name, here
 *  and on every request it ever makes; `called` is what it says of itself. */
export type App = { name: string; site: string; kind: "known" | "local" | "other"; called?: string };

const SITES: Record<string, string> = {
  "claude.ai": "Claude", "claude.com": "Claude", "chatgpt.com": "ChatGPT", "www.cursor.com": "Cursor", "cursor.com": "Cursor",
  "vscode.dev": "VS Code", "insiders.vscode.dev": "VS Code",
};
const APP_SCHEMES = new Set(["cursor:", "vscode:", "vscode-insiders:", "windsurf:"]);
const loopback = (url: URL) => url.protocol === "http:" && ["127.0.0.1", "localhost", "[::1]"].includes(url.hostname);

function parsed(text: unknown): URL | null {
  if (typeof text !== "string" || text.length > 500) return null;
  try { return new URL(text); } catch { return null; }
}

/** May an answer be sent there at all? A web site over https, a program on this computer, or an app by its own scheme. */
function sendable(text: unknown): text is string {
  const url = parsed(text);
  return !!url && !url.hash && !url.username && !url.password
    && (url.protocol === "https:" || loopback(url) || APP_SCHEMES.has(url.protocol) || /^[a-z][a-z0-9+-]*(\.[a-z0-9+-]+)+:$/.test(url.protocol));
}

/** The one asked for is one of those registered. A program on this computer takes whatever port is free (RFC 8252). */
function registered(asked: string, all: string[]) {
  if (all.includes(asked)) return true;
  const url = parsed(asked);
  if (!url || !loopback(url)) return false;
  return all.some(text => {
    const one = parsed(text);
    return !!one && loopback(one) && one.hostname === url.hostname && one.pathname === url.pathname && one.search === url.search;
  });
}

function appOf(redirect: string, called: string): App {
  const url = new URL(redirect);
  if (url.protocol !== "https:") return { name: label(called, "An app"), site: "", kind: "local" };
  const known = url.port ? undefined : SITES[url.hostname];
  return known ? { name: known, site: url.hostname, kind: "known" } : { name: url.host.slice(0, 60), site: url.host, kind: "other", called: label(called, "") };
}

type Client = { name: string; redirects: string[] };
const REGISTERED = "pbr1.";

/** A client id made here holds what was registered, so registering stores nothing: it is no secret and proves nothing. */
function registeredClient(id: string): Client | null {
  try {
    const said = JSON.parse(decoder.decode(unb64(id.slice(REGISTERED.length)))) as { n?: unknown; r?: unknown };
    if (!Array.isArray(said.r) || !said.r.length || !said.r.every(sendable)) return null;
    return { name: label(said.n, ""), redirects: said.r };
  } catch { return null; }
}

/** A client id that is an address: the app's description of itself, on its own site (Client ID Metadata Documents). */
async function describedClient(id: string): Promise<Client | null> {
  const url = parsed(id);
  if (!url || url.protocol !== "https:" || url.pathname === "/" || url.hash || url.username || url.password || url.port
    || !url.hostname.includes(".") || /^[\d.]+$|^\[/.test(url.hostname)) return null;
  try {
    const response = await outside.fetch(id, { headers: { Accept: "application/json" }, redirect: "manual", signal: AbortSignal.timeout(5000) });
    if (response.status !== 200) return null;
    const text = await response.text();
    if (text.length > 20_000) return null;
    const said = JSON.parse(text) as { client_id?: unknown; client_name?: unknown; redirect_uris?: unknown };
    if (said.client_id !== id || !Array.isArray(said.redirect_uris)) return null;
    const redirects = said.redirect_uris.filter(sendable);
    return redirects.length ? { name: label(said.client_name, ""), redirects } : null;
  } catch { return null; }
}

const clientOf = async (id: string) => id.startsWith(REGISTERED) && id.length <= 4000 ? registeredClient(id)
  : id.startsWith("https://") && id.length <= 500 ? describedClient(id) : null;

// ── the answers ────────────────────────────────────────────────────────────

const oauthError = (error: string, error_description: string, status = 400) => reply({ error, error_description }, status);

function unauthorized(origin: string, had: boolean) {
  const challenge = `Bearer ${had ? 'error="invalid_token", error_description="Connect PassBook again.", ' : ""}`
    + `resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp", scope="${SCOPE}"`;
  return reply({ error: had ? "invalid_token" : "unauthorized", error_description: "Connect this app to PassBook first." }, 401,
    { "WWW-Authenticate": challenge });
}

function goBack(redirect: string, origin: string, fields: Record<string, string>) {
  const url = new URL(redirect);
  for (const [name, value] of Object.entries({ ...fields, iss: origin })) if (value) url.searchParams.set(name, value);
  return url.toString();
}

const metadata = (origin: string) => ({
  issuer: origin, authorization_endpoint: `${origin}/oauth/authorize`, token_endpoint: `${origin}/oauth/token`,
  registration_endpoint: `${origin}/oauth/register`, revocation_endpoint: `${origin}/oauth/revoke`,
  response_types_supported: ["code"], response_modes_supported: ["query"], grant_types_supported: ["authorization_code", "refresh_token"],
  code_challenge_methods_supported: ["S256"], token_endpoint_auth_methods_supported: ["none"],
  revocation_endpoint_auth_methods_supported: ["none"], scopes_supported: SCOPE.split(" "),
  client_id_metadata_document_supported: true, authorization_response_iss_parameter_supported: true,
});

// ── the Connect page ───────────────────────────────────────────────────────

/** The id PassBook is handed, and the connector's cid, both from the page's ticket. Neither leads back to the other. */
const requestIdOf = async (ticket: string) => (await digest("passbook-plugin-request:v1\n" + ticket)).slice(0, 22);
const cidOf = (ticket: string) => digest("passbook-plugin-connector:v1\n" + ticket);

async function authorize(url: URL, database: D1Database, now: Date) {
  const asked = (name: string) => url.searchParams.get(name) || "";
  const client = asked("client_id"), redirect = asked("redirect_uri");
  const known = await clientOf(client);
  // Nothing is ever sent to an address that has not been checked, not even an error.
  if (!known) return messagePage("PassBook does not recognise this app", "Go back to the app and connect again.", 400);
  if (!sendable(redirect) || !registered(redirect, known.redirects)) {
    return messagePage("This link was changed on the way", "It asks PassBook to answer somewhere the app never named. Go back to the app and connect again.", 400);
  }
  const no = (error: string, error_description: string) =>
    new Response(null, { status: 302, headers: { Location: goBack(redirect, url.origin, { error, error_description, state: asked("state") }), "Cache-Control": "no-store" } });
  if (asked("response_type") !== "code") return no("unsupported_response_type", "Only response_type=code.");
  if (asked("code_challenge_method") !== "S256" || !TICKET.test(asked("code_challenge"))) return no("invalid_request", "PKCE with S256 is required.");
  if (asked("resource") && !ours(asked("resource"), url.origin)) return no("invalid_target", "This server is " + url.origin + "/mcp.");
  if (asked("state").length > 4000) return no("invalid_request", "That state is too long.");

  await database.prepare("DELETE FROM passbook_plugin_grants WHERE expires_at <= ?1").bind(now.toISOString()).run();
  const ticket = secret(), request = await requestIdOf(ticket), app = appOf(redirect, known.name);
  const held: Connect = { client, redirect, appState: asked("state"), challenge: asked("code_challenge"), app };
  await put(database, "connect", request, held, now, CONNECT_MS);
  return connectPage({ ticket, app, link: `passbook://agent?request=${request}&relay=${encodeURIComponent(url.origin)}`,
                       cancel: goBack(redirect, url.origin, { error: "access_denied", state: asked("state") }) });
}

const ours = (resource: string, origin: string) => resource.replace(/\/+$/, "") === `${origin}/mcp` || resource.replace(/\/+$/, "") === origin;

/** The Connect page asking where things are, which is also what moves them on. `message` is one pasted by hand. */
async function connectStep(body: Record<string, unknown>, origin: string, database: D1Database, now: Date) {
  const ticket = String(body.ticket || "");
  const over = { state: "over", error: "This page has run out of time." };
  if (!TICKET.test(ticket)) return over;
  const request = await requestIdOf(ticket);
  let found = await get<Connect>(database, "connect", request, now);
  if (!found) return over;
  const ctx = await contextOf(await cidOf(ticket), origin, database, now, true);
  let held = found.value;
  if (typeof body.message === "string" && !held.code) {
    const code = CODE_IN_TEXT.exec(body.message)?.[0];
    if (!code) return { state: "open", error: "That is not a message from PassBook. In PassBook choose Add agent, copy the message, and paste all of it here." };
    if (await swap(database, "connect", request, found.row, { ...held, code })) held = { ...held, code };
    found = await get<Connect>(database, "connect", request, now);
    if (!found?.value.code) return over;
    held = found.value;
  }
  if (!held.code) return { state: "open" };
  try {
    let said: Record<string, unknown>;
    if (!held.joined) {
      if (!await swap(database, "connect", request, found.row, { ...held, joined: true })) return { state: "joining" };
      said = await pair(ctx, held.code, held.app.name);
    } else {
      said = await wait(ctx, 2);
    }
    if (said.state === "connected") {
      const code = secret();
      const value: Code = { cid: ctx.cid, client: held.client, app: held.app, redirect: held.redirect, challenge: held.challenge };
      await put(database, "code", code, value, now, CODE_MS);
      return { state: "connected", back: goBack(held.redirect, origin, { code, state: held.appState }) };
    }
    if (said.state === "waiting-for-owner") {
      return said.number ? { state: "number", number: said.number, computer: said.ownerLabel || "" } : { state: "joining" };
    }
    if (said.state === "connecting") return { state: "joining" };
    return { state: "over", error: said.state === "declined" ? "This was not allowed in PassBook, so nothing was connected."
      : "PassBook did not finish in time, so nothing was connected." };
  } catch (error) {
    if (!(error instanceof ConnectorError)) throw error;
    return { state: "over", error: error.message };
  }
}

/** PassBook's side: who is asking, and the invite its owner answered with. */
async function connects(request: Request, database: D1Database, now: Date): Promise<Response | null> {
  const read = await readSigned(request, ["/api/passbook/agent-connects"], 4096, now);
  if (!read || read instanceof Response) return read;
  const id = read.path.slice("/api/passbook/agent-connects/".length);
  const gone = json({ ok: false, error: "That request has ended. Press Connect again in the app." }, 404);
  if (!ID_SHAPE.test(id)) return gone;
  const found = await get<Connect>(database, "connect", id, now);
  if (!found) return gone;
  const { app, code } = found.value;
  if (request.method === "GET") return code ? gone : json({ ok: true, ...app, expiresAt: found.expiresAt });
  if (request.method !== "POST") return json({ ok: false, error: "Not found." }, 404);
  const offered = String(read.body.code || "");
  if (CODE_IN_TEXT.exec(offered)?.[0] !== offered || !offered) return json({ ok: false, error: "That request could not be read." }, 400);
  if (code || !await swap(database, "connect", id, found.row, { ...found.value, code: offered })) {
    return json({ ok: false, error: "That request was already answered. Press Connect again in the app." }, 409);
  }
  return json({ ok: true });
}

// ── tokens ─────────────────────────────────────────────────────────────────

async function issue(database: D1Database, grant: Grant, now: Date, older?: string) {
  const { cid, client, app } = grant;
  const access = "pbat_" + secret(), refresh = "pbrt_" + secret();
  const held: Token = { cid, client, app, ...(older ? { older } : {}) };
  await put(database, "refresh", refresh, held, now, REFRESH_MS);
  await put(database, "access", access, { ...held, refresh: await hashOf("refresh", refresh) } satisfies Token, now, ACCESS_MS);
  return reply({ access_token: access, token_type: "Bearer", expires_in: ACCESS_MS / 1000, refresh_token: refresh, scope: SCOPE });
}

/** The app has its new tokens, so the refresh token they took the place of is finished. Until then it still works: an
 *  answer lost on the way must not cost its owner another pairing. */
async function settle(database: D1Database, kind: Kind, key: string, found: { value: Token; row: string }) {
  if (!found.value.older) return;
  const { older, ...rest } = found.value;
  await drop(database, older);
  await swap(database, kind, key, found.row, rest);
}

async function token(form: URLSearchParams, origin: string, database: D1Database, now: Date) {
  const said = (name: string) => form.get(name) || "";
  if (said("resource") && !ours(said("resource"), origin)) return oauthError("invalid_target", "This server is " + origin + "/mcp.");
  if (said("grant_type") === "authorization_code") {
    const found = await get<Code>(database, "code", said("code"), now);
    const dead = oauthError("invalid_grant", "That code has expired or was already used. Connect again.");
    if (!found) return dead;
    // Used up whatever comes next: a code gets one try.
    if (!await drop(database, await hashOf("code", said("code")))) return dead;
    const { client, redirect, challenge } = found.value;
    if (said("client_id") !== client || said("redirect_uri") !== redirect || await digest(said("code_verifier")) !== challenge) {
      return oauthError("invalid_grant", "That code was not given to this app.");
    }
    return issue(database, found.value, now);
  }
  if (said("grant_type") === "refresh_token") {
    const key = said("refresh_token");
    const found = await get<Token>(database, "refresh", key, now);
    if (!found || (said("client_id") && said("client_id") !== found.value.client)) return oauthError("invalid_grant", "Connect PassBook again.");
    const ctx = await contextOf(found.value.cid, origin, database, now, true);
    if (!await connected(ctx)) {
      await drop(database, await hashOf("refresh", key));
      return oauthError("invalid_grant", "Its owner ended this connection. Connect PassBook again.");
    }
    await touch(ctx);
    await settle(database, "refresh", key, found);
    return issue(database, found.value, now, await hashOf("refresh", key));
  }
  return oauthError("unsupported_grant_type", "Only authorization_code and refresh_token.");
}

/** The app let go of its tokens: end the pairing too, so PassBook does not list an agent nobody is. */
async function revoke(form: URLSearchParams, origin: string, database: D1Database, now: Date) {
  const key = form.get("token") || "";
  for (const kind of ["refresh", "access"] as const) {
    const found = await get<Token>(database, kind, key, now);
    if (!found) continue;
    await forget(await contextOf(found.value.cid, origin, database, now, true));
    await drop(database, await hashOf(kind, key));
    if (found.value.refresh) await drop(database, found.value.refresh);
  }
  return reply({});
}

function register(body: Record<string, unknown>, now: Date) {
  const redirects = body.redirect_uris;
  if (!Array.isArray(redirects) || !redirects.length || redirects.length > 10 || !redirects.every(sendable)) {
    return oauthError("invalid_redirect_uri", "Give up to 10 redirect_uris: https addresses, or a loopback address.");
  }
  const name = label(body.client_name, "");
  const id = REGISTERED + b64(encoder.encode(JSON.stringify({ n: name, r: redirects })));
  if (id.length > 4000) return oauthError("invalid_redirect_uri", "Those redirect_uris are too long.");
  return reply({ client_id: id, client_id_issued_at: Math.floor(now.getTime() / 1000), client_name: name, redirect_uris: redirects,
                 token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"], response_types: ["code"], scope: SCOPE }, 201);
}

// ── HTTP ───────────────────────────────────────────────────────────────────

/** Every path of the plugin, for a Worker that routes by path. */
export const PLUGIN_PATHS = /^\/(mcp\/?$|oauth\/|\.well-known\/(oauth-protected-resource|oauth-authorization-server|openid-configuration)(\/mcp)?\/?$|api\/passbook\/agent-connects\/)/;

async function mcp(request: Request, origin: string, database: D1Database, now: Date) {
  const key = /^Bearer\s+(pbat_[A-Za-z0-9_-]{43})$/i.exec(request.headers.get("authorization") || "")?.[1];
  if (!key) return unauthorized(origin, request.headers.has("authorization"));
  const found = await get<Token>(database, "access", key, now);
  if (!found) return unauthorized(origin, true);
  const ctx: Context = await contextOf(found.value.cid, origin, database, now, true);
  // Its owner ended it in PassBook: the app is told to connect again, instead of every chat being told no.
  if (!await connected(ctx)) return unauthorized(origin, true);
  await settle(database, "access", key, found);
  return serveMcp(request, ctx);
}

export async function handlePluginRoute(request: Request, database: D1Database, now = new Date()): Promise<Response | null> {
  const url = new URL(request.url);
  if (!PLUGIN_PATHS.test(url.pathname)) return null;
  const path = url.pathname.replace(/\/+$/, ""), { origin } = url;
  if (path.startsWith("/api/")) return connects(request, database, now);
  // The page's own calls are same-origin, so no other site is given a way to make them.
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: path === "/oauth/connect" ? {} : CORS });
  if (path === "/mcp") return mcp(request, origin, database, now);
  if (request.method === "GET") {
    if (path.startsWith("/.well-known/oauth-protected-resource")) {
      return reply({ resource: `${origin}/mcp`, authorization_servers: [origin], scopes_supported: SCOPE.split(" "),
                     bearer_methods_supported: ["header"], resource_name: "PassBook" });
    }
    if (path.startsWith("/.well-known/")) return reply(metadata(origin));
    if (path === "/oauth/authorize") return authorize(url, database, now);
  }
  if (request.method === "POST") {
    if (Number(request.headers.get("content-length") || 0) > MAX_FORM) return oauthError("invalid_request", "That request is too large.", 413);
    const text = await request.text();
    if (text.length > MAX_FORM) return oauthError("invalid_request", "That request is too large.", 413);
    if (path === "/oauth/token") return token(new URLSearchParams(text), origin, database, now);
    if (path === "/oauth/revoke") return revoke(new URLSearchParams(text), origin, database, now);
    if (path === "/oauth/register" || path === "/oauth/connect") {
      let body: unknown;
      try { body = JSON.parse(text); } catch { /* said below */ }
      if (!body || typeof body !== "object" || Array.isArray(body)) return oauthError("invalid_request", "That request could not be read.");
      return path === "/oauth/register" ? register(body as Record<string, unknown>, now)
        : json(await connectStep(body as Record<string, unknown>, origin, database, now));
    }
  }
  return reply({ ok: false, error: "Not found." }, 404);
}
