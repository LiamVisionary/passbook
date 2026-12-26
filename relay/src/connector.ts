// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rizzma, Inc.
//
// PassBook as a remote MCP connector, for chat apps that cannot run code (Claude or ChatGPT on a phone).
//
//   POST /mcp/<cid>        MCP Streamable HTTP, stateless, JSON answers only (never SSE)
//
// The PassBook plugin (src/plugin.ts) is the same connector at one fixed address, /mcp: signing in gives an account
// its cid instead of a URL, and `serveMcp` below answers both.
//
// The connector IS the agent of src/passbook_agent_client.py, run here instead of on the agent's machine: it
// pairs with a person's PassBook through the agent routes (src/agents.ts) and seals every request to it, so it
// uses keys it never sees. It calls those routes in-process, with requests signed by its own Ed25519 key
// exactly as an agent signs them over HTTP. The protocol (codes, MACs, the number, the `pbbox1.` box) is
// src/passbook_agents.py's, matched byte for byte.
//
// `cid` is the secret in the connector's URL (32 to 64 base64url characters). Each cid has its own Ed25519
// signing key (its did:key) and X25519 sealing key, made with WebCrypto on first use, and its pairings, kept
// in passbook_agent_connectors under SHA-256(cid) and encrypted with a key derived from the cid. Whoever runs
// the relay holds the database but not the URL, so cannot open that state; whoever holds the URL is this
// agent, the way whoever holds ~/.passbook-agent is a CLI agent. Neither ever holds one of the owner's keys:
// those stay on the owner's machine, and only requests and their answers pass through here.

import { handleAgentRoute } from "./agents.ts";
import { b64, unb64, publicKeyOf, sha256hex } from "./proof.ts";

const CID_PATH = /^\/mcp\/([A-Za-z0-9_-]{32,64})\/?$/;
const MAX_BODY = 256 * 1024;
const PROTOCOLS = ["2025-06-18", "2025-03-26", "2024-11-05"];
const CODE_SHAPE = /^pba1\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{22})(?:\.([A-Za-z0-9_-]{4,200}))?$/;
const DID_SHAPE = /^did:key:z[1-9A-HJ-NP-Za-km-z]{40,60}$/;
const B64_32 = /^[A-Za-z0-9_-]{43}$/;
const BOX_PREFIX = "pbbox1.";
// The longest answer to ask PassBook for (passbook_agents._room), about 70,000 characters of a service's response: a
// chat app puts all of it in the conversation, and may refuse a longer one whole.
const ANSWER_ROOM = 130_000;
const STATE_PREFIX = "pbcs1.";
const DEFAULT_WAIT = 170;
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** How often a waiting tool looks again, and the longest any one tool call waits. Tests shorten the first. */
// `pickupMs` is passbook_agent_client.PICKUP_SECONDS. `askMs` is the end of that wait, kept for PassBook to say where a request with no answer is (explain).
export const timing = { pollMs: 1000, capMs: 25_000, askMs: 7_000, pickupMs: 20_000 };

// ── the same small pieces as passbook_agents.py ───────────────────────────

export class ConnectorError extends Error {
  code: string;
  constructor(message: string, code = "") { super(message); this.code = code; }
}

/** Python's `sorted()` on strings: by code point, not by UTF-16 unit. */
export function byCodePoint(a: string, b: string) {
  const left = Array.from(a), right = Array.from(b);
  for (let i = 0; i < Math.min(left.length, right.length); i++) {
    const d = left[i].codePointAt(0)! - right[i].codePointAt(0)!;
    if (d) return d;
  }
  return left.length - right.length;
}

/** A number as a JSON lexeme Python's json.dumps would write for the value it parses it to. */
const numberText = (value: number) => Number.isFinite(value) ? String(value).replace(/e([+-])(\d)$/, "e$10$2") : "null";

/** A number kept as the text it was written as, so a box Python signed with `2.0` checks as `2.0`. */
class RawNumber {
  readonly text: string;
  constructor(text: string) { this.text = text; }
}

/** json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False). */
export function canonical(value: unknown): string {
  if (value instanceof RawNumber) return value.text;
  if (value === null || value === undefined) return "null";
  if (typeof value === "number") return numberText(value);
  if (typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  const record = value as Record<string, unknown>;
  return "{" + Object.keys(record).filter(name => record[name] !== undefined).sort(byCodePoint)
    .map(name => JSON.stringify(name) + ":" + canonical(record[name])).join(",") + "}";
}

/** JSON.parse, with every number kept as written (for checking a signature over what Python sealed). */
function parseRaw(text: string): unknown {
  return JSON.parse(text, function (this: unknown, _key: string, value: unknown, context?: { source?: string }) {
    return typeof value === "number" ? new RawNumber(context?.source ?? numberText(value)) : value;
  } as (key: string, value: unknown) => unknown);
}

/** Back to plain JSON values. */
function unraw(value: unknown): unknown {
  if (value instanceof RawNumber) return Number(value.text);
  if (Array.isArray(value)) return value.map(unraw);
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, unraw(v)]));
  return value;
}

const bytes = (text: string) => new Uint8Array(encoder.encode(text));
function concat(...parts: Uint8Array<ArrayBuffer>[]) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) { out.set(part, at); at += part.length; }
  return out;
}
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));

async function hmac(secret: Uint8Array<ArrayBuffer>, ...parts: string[]) {
  const key = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64(new Uint8Array(await crypto.subtle.sign("HMAC", key, bytes(parts.join("\n")))));
}

export const joinMac = (secret: Uint8Array<ArrayBuffer>, inviteId: string, agentDid: string, agentSeal: string, commit: string) =>
  hmac(secret, "passbook-agent-join:v1", inviteId, agentDid, agentSeal, commit);

/** passbook_agents.share_nonce: the owner's half says, to whoever has the message, that its yes is already given. */
export const shareNonce = (secret: Uint8Array<ArrayBuffer>, inviteId: string) =>
  hmac(secret, "passbook-agent-share:v1", inviteId);
export const revealMac = (secret: Uint8Array<ArrayBuffer>, inviteId: string, ownerDid: string, ownerSeal: string, ownerNonce: string,
                          agentDid: string, agentSeal: string, commit: string) =>
  hmac(secret, "passbook-agent-reveal:v1", inviteId, ownerDid, ownerSeal, ownerNonce, agentDid, agentSeal, commit);

export async function commitOf(nonce: Uint8Array<ArrayBuffer>) {
  return b64(new Uint8Array(await crypto.subtle.digest("SHA-256", concat(bytes("passbook-agent-commit:v1\n"), nonce))));
}

/** The number both sides show, and the three choices PassBook offers. */
export async function numberOf(inviteId: string, agentDid: string, agentSeal: string, ownerDid: string, ownerSeal: string,
                               agentNonce: string, ownerNonce: string): Promise<[number, number[]]> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes(["passbook-agent-number:v1", inviteId, agentDid,
    agentSeal, ownerDid, ownerSeal, agentNonce, ownerNonce].join("\n"))));
  const number = 10 + (((digest[0] << 24) | (digest[1] << 16) | (digest[2] << 8) | digest[3]) >>> 0) % 90;
  const decoys: number[] = [];
  const stream = digest.slice(9);
  let index = 0;
  while (decoys.length < 2) {
    let candidate: number;
    if (index + 2 <= stream.length) { candidate = 10 + ((stream[index] << 8) | stream[index + 1]) % 90; index += 2; }
    else candidate = 10 + (number + 31 * (decoys.length + 1)) % 90;
    if (candidate !== number && !decoys.includes(candidate)) decoys.push(candidate);
  }
  const choices = [...decoys];
  choices.splice(digest[8] % 3, 0, number);
  return [number, choices];
}

/** (invite id, secret, relay origin or "" for the default) from a pairing code. */
export function parseCode(code: string): [string, Uint8Array<ArrayBuffer>, string] {
  const match = CODE_SHAPE.exec(String(code || "").trim());
  if (!match) {
    throw new ConnectorError("That is not a PassBook pairing code. It starts with pba1. and comes from the message "
      + "PassBook gave you.", "bad-code");
  }
  let relay = "";
  if (match[3]) {
    let parsed: URL;
    try {
      relay = new TextDecoder("utf-8", { fatal: true }).decode(unb64(match[3]));
      parsed = new URL(relay);
    } catch {
      throw new ConnectorError("That pairing code is damaged. Copy the whole message again.", "bad-code");
    }
    const local = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost";
    const schemeOk = parsed.protocol === "https:" || (local && parsed.protocol === "http:");
    if (!schemeOk || !parsed.hostname || !/^[a-z]+:\/\/[^/?#]+\/?$/i.test(relay)) {
      throw new ConnectorError("That pairing code names a relay PassBook does not use.", "bad-code");
    }
    relay = relay.replace(/\/+$/, "");
  }
  return [match[1], unb64(match[2]), relay];
}

function didOf(signPublic: Uint8Array<ArrayBuffer>) {
  const raw = concat(new Uint8Array([0xed, 0x01]), signPublic);
  let value = 0n;
  for (const byte of raw) value = value * 256n + BigInt(byte);
  let out = "";
  while (value > 0n) { out = B58[Number(value % 58n)] + out; value /= 58n; }
  for (const byte of raw) { if (byte !== 0) break; out = "1" + out; }
  return "did:key:z" + out;
}

// ── the sealed box ─────────────────────────────────────────────────────────

async function boxKey(shared: Uint8Array<ArrayBuffer>, recipientSeal: string) {
  const material = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  // Python's HKDF(salt=None) is a salt of 32 zero bytes, which RFC 5869 makes the same as no salt.
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: bytes("passbook-agent-box:v1\n" + recipientSeal) },
    material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

const boxAad = (from: string, to: string, rid: string) => bytes(["passbook-agent-box:v1", from, to, rid].join("\n"));

async function x25519(privateKey: CryptoKey, peerRaw: Uint8Array<ArrayBuffer>) {
  const peer = await crypto.subtle.importKey("raw", peerRaw, { name: "X25519" }, false, []);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: peer } as unknown as SubtleCryptoDeriveKeyAlgorithm, privateKey, 256));
}

/** passbook_agents.seal_box: sealed to `toSeal`, signed inside by `fromDid`. */
export async function sealBox(payload: Record<string, unknown>, signKey: CryptoKey, fromDid: string, toDid: string, toSeal: string, rid: string) {
  const body = Object.fromEntries(Object.entries(payload).filter(([name]) => name !== "sig"));
  const signed = bytes(canonical({ from: fromDid, to: toDid, rid, body }));
  const sig = b64(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, signKey, signed)));
  const ephemeral = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]) as CryptoKeyPair;
  const shared = await x25519(ephemeral.privateKey, unb64(toSeal));
  const nonce = random(12);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: boxAad(fromDid, toDid, rid) },
    await boxKey(shared, toSeal), bytes(canonical({ ...body, sig }))));
  const ephemeralRaw = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey) as ArrayBuffer);
  return BOX_PREFIX + b64(bytes(canonical({ e: b64(ephemeralRaw), n: b64(nonce), c: b64(ciphertext) })));
}

/** passbook_agents.open_box: only a box `fromDid` signed, sealed to this seal key, for this request id. */
export async function openBox(box: string, sealKey: CryptoKey, mySeal: string, fromDid: string, toDid: string, rid: string): Promise<Record<string, unknown>> {
  if (typeof box !== "string" || !box.startsWith(BOX_PREFIX) || box.length > 200_000) {
    throw new ConnectorError("That message could not be read.", "bad-box");
  }
  let body: unknown;
  try {
    const outer = JSON.parse(decoder.decode(unb64(box.slice(BOX_PREFIX.length))));
    const shared = await x25519(sealKey, unb64(outer.e));
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(outer.n), additionalData: boxAad(fromDid, toDid, rid) },
      await boxKey(shared, mySeal), unb64(outer.c));
    body = parseRaw(decoder.decode(plain));
    if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error("not an object");
    const record = body as Record<string, unknown>;
    const signature = unb64(String(record.sig));
    delete record.sig;
    const fromKey = publicKeyOf(fromDid);
    if (!fromKey) throw new Error("no key");
    const verifier = await crypto.subtle.importKey("raw", fromKey, { name: "Ed25519" }, false, ["verify"]);
    const signed = bytes(canonical({ from: fromDid, to: toDid, rid, body: record }));
    if (!await crypto.subtle.verify({ name: "Ed25519" }, verifier, signature, signed)) throw new Error("bad signature");
  } catch {
    throw new ConnectorError("That message was not sealed by the party it claims to be from.", "bad-box");
  }
  return unraw(body) as Record<string, unknown>;
}

// ── the connector's own state, sealed with its URL ─────────────────────────

type Pending = {
  stage: "joined" | "matching"; ownerLabel: string; at: string;
  secret?: string; nonce?: string; commit?: string;              // while joined: needed to check PassBook's half
  owner?: string; ownerSeal?: string; number?: number;            // once matching
  share?: boolean;                                                 // one shared key: no number
};
type Link = { owner: string; ownerSeal: string; ownerLabel: string; keys: string[]; pairedAt: string };
type State = {
  v: 1; did: string; sign: string; seal: string; sealPublic: string; client: string;
  links: Record<string, Link>; active: string; pending: Record<string, Pending>;
  requests: Record<string, { owner: string; at: string; kind: string }>;
  ended?: { state: "declined" | "expired"; ownerLabel: string; at: string };   // the newest pairing, when it did not go through
};

async function stateKey(cid: string) {
  const material = await crypto.subtle.importKey("raw", bytes(cid), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: bytes("passbook-connector-state:v1") },
    material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

export type Context = {
  cid: string; idHash: string; origin: string; database: D1Database; clock: () => Date;
  plugin: boolean;                                                // reached by signing in, not by a secret URL
  key?: CryptoKey; signKey?: CryptoKey; sealKey?: CryptoKey;
};

export async function contextOf(cid: string, origin: string, database: D1Database, now?: Date, plugin = false): Promise<Context> {
  const offset = now ? now.getTime() - Date.now() : 0;
  return { cid, idHash: await sha256hex(cid), origin, database, clock: () => new Date(Date.now() + offset), plugin };
}

const stamp = (ctx: Context) => ctx.clock().toISOString().replace(/\.\d{3}Z$/, "Z");

async function rowOf(ctx: Context): Promise<string | null> {
  const row = await ctx.database.prepare("SELECT state FROM passbook_agent_connectors WHERE id_hash = ?1 LIMIT 1")
    .bind(ctx.idHash).first<{ state: string }>();
  return row ? String(row.state) : null;
}

async function readState(ctx: Context): Promise<State | null> {
  const row = await rowOf(ctx);
  return row === null ? null : openState(ctx, row);
}

async function openState(ctx: Context, row: string): Promise<State> {
  const [prefix, nonce, sealed] = row.split(".");
  if (prefix + "." !== STATE_PREFIX || !nonce || !sealed) throw new ConnectorError("This connector's saved state could not be read.", "bad-state");
  ctx.key ??= await stateKey(ctx.cid);
  try {
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(nonce), additionalData: bytes("passbook-connector-state:v1\n" + ctx.idHash) },
      ctx.key, unb64(sealed));
    return JSON.parse(decoder.decode(plain)) as State;
  } catch {
    throw new ConnectorError("This connector's saved state could not be read.", "bad-state");
  }
}

/** How long a connector nobody uses is kept. */
export const UNUSED_DAYS = 90;

async function sealState(ctx: Context, state: State) {
  ctx.key ??= await stateKey(ctx.cid);
  const nonce = random(12);
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: bytes("passbook-connector-state:v1\n" + ctx.idHash) },
    ctx.key, bytes(JSON.stringify(state))));
  return STATE_PREFIX + b64(nonce) + "." + b64(sealed);
}

/** This connector's keys and pairings, made on first use. */
async function identity(ctx: Context): Promise<State> {
  const found = await readState(ctx);
  if (found) return found;
  const sign = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]) as CryptoKeyPair;
  const seal = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]) as CryptoKeyPair;
  const raw = async (key: CryptoKey, format: "raw" | "pkcs8") => new Uint8Array(await crypto.subtle.exportKey(format, key) as ArrayBuffer);
  const state: State = {
    v: 1, did: didOf(await raw(sign.publicKey, "raw")), sign: b64(await raw(sign.privateKey, "pkcs8")),
    seal: b64(await raw(seal.privateKey, "pkcs8")), sealPublic: b64(await raw(seal.publicKey, "raw")), client: "",
    links: {}, active: "", pending: {}, requests: {},
  };
  // Anyone may make a connector by naming a new address, so each new one clears out those left unused for
  // 90 days. A paired agent that is used keeps its row; one that is not would need pairing again anyway.
  const stale = new Date(ctx.clock().getTime() - UNUSED_DAYS * 86_400_000).toISOString();
  await ctx.database.prepare("DELETE FROM passbook_agent_connectors WHERE used_at < ?1").bind(stale).run();
  const added = await ctx.database.prepare(
    "INSERT INTO passbook_agent_connectors (id_hash, state, created_at, used_at) VALUES (?1, ?2, ?3, ?3) ON CONFLICT(id_hash) DO NOTHING",
  ).bind(ctx.idHash, await sealState(ctx, state), ctx.clock().toISOString()).run();
  // Two first calls at once: the keys that were saved are this agent's, not the ones just made here.
  return Number(added.meta?.changes ?? 0) ? state : (await readState(ctx))!;
}

const TRIES = 40;

/** Change the state as it is now. Every chat of a signed-in account shares one state, so calls overlap: a change is
 *  written only over the state it was made from, and made again on the newer one when another call got there first. */
export async function update(ctx: Context, change: (state: State) => void): Promise<State> {
  for (let tries = 0; tries < TRIES; tries++) {
    const row = await rowOf(ctx);
    if (row === null) { await identity(ctx); continue; }
    const state = await openState(ctx, row);
    change(state);
    const written = await ctx.database.prepare("UPDATE passbook_agent_connectors SET state = ?3, used_at = ?4 WHERE id_hash = ?1 AND state = ?2")
      .bind(ctx.idHash, row, await sealState(ctx, state), ctx.clock().toISOString()).run();
    if (Number(written.meta?.changes ?? 0)) return state;
    await sleep(Math.random() * 10 * Math.min(tries + 1, 20));
  }
  throw new ConnectorError("PassBook's relay is busy with other requests from this app. Try again in a moment.", "busy");
}

/** Is there anything here to use, or a pairing on its way? Without either, a signed-in app has to connect again. */
export async function connected(ctx: Context) {
  const state = await readState(ctx);
  return !!state && Object.keys(state.links).length + Object.keys(state.pending).length > 0;
}

/** Still in use, for the clear-out of connectors nobody uses. */
export const touch = (ctx: Context) => ctx.database.prepare("UPDATE passbook_agent_connectors SET used_at = ?2 WHERE id_hash = ?1")
  .bind(ctx.idHash, ctx.clock().toISOString()).run();

/** End every pairing and forget the keys: the account signed out. */
export async function forget(ctx: Context) {
  if (await readState(ctx)) await unpair(ctx);
  await ctx.database.prepare("DELETE FROM passbook_agent_connectors WHERE id_hash = ?1").bind(ctx.idHash).run();
}

async function keysOf(ctx: Context, state: State) {
  ctx.signKey ??= await crypto.subtle.importKey("pkcs8", unb64(state.sign), { name: "Ed25519" }, false, ["sign"]);
  ctx.sealKey ??= await crypto.subtle.importKey("pkcs8", unb64(state.seal), { name: "X25519" }, false, ["deriveBits"]);
  return { signKey: ctx.signKey, sealKey: ctx.sealKey };
}

// ── talking to the agent routes, in-process ───────────────────────────────

type Answer = { status: number; body: Record<string, any> };

/** One call to an agent route, signed with X-PassBook-Proof as an agent signs it over HTTP. */
async function relayCall(ctx: Context, state: State, method: string, path: string, body?: Record<string, unknown>): Promise<Answer> {
  const { signKey } = await keysOf(ctx, state);
  const text = body === undefined ? "" : JSON.stringify(body);
  const url = new URL(path, ctx.origin);
  const now = ctx.clock();
  const seconds = Math.floor(now.getTime() / 1000);
  const message = `passbook-relay:v1\n${method}\n${url.pathname + url.search}\n${seconds}\n${await sha256hex(text)}`;
  const signature = b64(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, signKey, bytes(message))));
  const request = new Request(url, {
    method, body: body === undefined ? undefined : text,
    headers: { "content-type": "application/json", "x-passbook-proof": `${state.did} ${seconds} ${signature}` },
  });
  const response = await handleAgentRoute(request, ctx.database, now);
  if (!response) return { status: 404, body: { ok: false, error: "Not found." } };
  let parsed: Record<string, any> = {};
  try { parsed = await response.json() as Record<string, any>; } catch { /* an empty answer is {} */ }
  return { status: response.status, body: parsed && typeof parsed === "object" ? parsed : {} };
}

const refused = (answer: Record<string, any>, fallback: string) =>
  new ConnectorError(String(answer.error || fallback), String(answer.code || ""));
const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));
const deadlineIn = (seconds: number) => Date.now() + Math.max(0, Math.min(seconds * 1000, timing.capMs));

// ── pairing (passbook_agent_client.pair / _finish / wait) ──────────────────

function agentName(explicit: string, client: string) {
  const name = (explicit.trim() || client.trim()).slice(0, 60);
  return name || "An agent";
}

export async function pair(ctx: Context, code: string, name: string) {
  const [inviteId, secret, relay] = parseCode(code);
  if (relay && relay !== ctx.origin) {
    throw new ConnectorError(`That pairing code is for the PassBook relay at ${relay}, and this connector runs on ${ctx.origin}. `
      + "Add the connector from that relay, or ask for a new message.", "other-relay");
  }
  const state = await identity(ctx);
  const nonce = random(32);
  const commit = await commitOf(nonce);
  const body = { seal: state.sealPublic, name: agentName(name, state.client), commit,
                 mac: await joinMac(secret, inviteId, state.did, state.sealPublic, commit) };
  const joined = await relayCall(ctx, state, "POST", `/api/passbook/agent-invites/${inviteId}/join`, body);
  if (joined.status !== 200 || !joined.body.ok) throw refused(joined.body, "PassBook could not be reached with that code. Ask for a new message.");
  const ownerLabel = String(joined.body.ownerLabel || "PassBook").slice(0, 60);
  await update(ctx, s => {
    delete s.ended;
    s.pending[inviteId] = { stage: "joined", ownerLabel, at: stamp(ctx), secret: b64(secret), nonce: b64(nonce), commit };
  });
  return reveal(ctx, inviteId, deadlineIn(timing.capMs / 1000));
}

const inProgress = (state: unknown) => state === "waiting-for-owner" || state === "connecting";
const dropPending = (ctx: Context, inviteId: string) => update(ctx, s => { delete s.pending[inviteId]; });

/** Steps 4 and 5: check PassBook's half, open the commitment, and work out the number. */
async function reveal(ctx: Context, inviteId: string, deadline: number): Promise<Record<string, unknown>> {
  let state = await identity(ctx);
  const pending = state.pending[inviteId];
  if (!pending || pending.stage !== "joined") return finish(ctx, inviteId);
  let seen: Answer;
  while (true) {
    seen = await relayCall(ctx, state, "GET", `/api/passbook/agent-invites/${inviteId}/result`);
    if (seen.status !== 200 || !seen.body.ok) {
      await dropPending(ctx, inviteId);
      throw refused(seen.body, "The pairing ended. Ask for a new message.");
    }
    if (seen.body.status === "declined" || seen.body.status === "expired") {
      await dropPending(ctx, inviteId);
      throw new ConnectorError("PassBook ended this pairing. Ask for a new message.", String(seen.body.status));
    }
    if (seen.body.status === "revealed" || seen.body.status === "matching") break;
    if (Date.now() >= deadline) {
      // The CLI waits 90 seconds here; a chat app's tool call cannot, so the pairing is kept and pair_status goes on.
      return { ok: true, state: "waiting-for-owner", ownerLabel: pending.ownerLabel,
               say: `PassBook on ${pending.ownerLabel} has not answered yet. Keep its Give an agent access window open, then call pair_status.` };
    }
    await sleep(timing.pollMs);
  }
  const ownerDid = String(seen.body.ownerDid || ""), ownerSeal = String(seen.body.ownerSeal || "");
  const ownerNonce = String(seen.body.ownerNonce || ""), mac = String(seen.body.revealMac || "");
  const secret = unb64(pending.secret!);
  const expected = await revealMac(secret, inviteId, ownerDid, ownerSeal, ownerNonce, state.did, state.sealPublic, pending.commit!);
  if (!(DID_SHAPE.test(ownerDid) && B64_32.test(ownerSeal) && B64_32.test(ownerNonce) && await sameText(mac, expected))) {
    await dropPending(ctx, inviteId);
    throw new ConnectorError("The answer did not come from the PassBook that wrote the message, so this pairing stopped here. "
      + "Ask for a new message.", "not-owner");
  }
  if (seen.body.status === "revealed") {
    const revealed = await relayCall(ctx, state, "POST", `/api/passbook/agent-invites/${inviteId}/nonce`, { nonce: pending.nonce! });
    if (revealed.status !== 200 || !revealed.body.ok) {
      await dropPending(ctx, inviteId);
      throw refused(revealed.body, "The pairing ended. Ask for a new message.");
    }
  }
  if (await sameText(ownerNonce, await shareNonce(secret, inviteId))) {
    // The message shares one key and has its owner's yes in it already: there is no number, and PassBook answers by itself.
    await update(ctx, s => {
      s.pending[inviteId] = { stage: "matching", owner: ownerDid, ownerSeal, ownerLabel: pending.ownerLabel, share: true, at: pending.at };
    });
    while (true) {
      const answer = await finish(ctx, inviteId);
      if (answer.state !== "connecting" || Date.now() >= deadline) return answer;
      await sleep(timing.pollMs);
    }
  }
  const [number] = await numberOf(inviteId, state.did, state.sealPublic, ownerDid, ownerSeal, pending.nonce!, ownerNonce);
  state = await update(ctx, s => {
    s.pending[inviteId] = { stage: "matching", owner: ownerDid, ownerSeal, ownerLabel: pending.ownerLabel, number, at: pending.at };
  });
  return { ok: true, state: "waiting-for-owner", number, ownerLabel: pending.ownerLabel,
           say: `Open PassBook on ${pending.ownerLabel} and tap ${number}. If PassBook shows other numbers, don't tap anything.` };
}

/** Constant-time compare of two MACs, as hmac.compare_digest. */
async function sameText(a: string, b: string) {
  const left = bytes(a), right = bytes(b);
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i++) diff |= left[i] ^ right[i];
  return diff === 0;
}

/** passbook_agent_client._shared_words. */
function sharedWords(shared: { key?: string; once?: boolean; until?: string }) {
  const howLong = shared.once ? "for one request" : shared.until ? `until ${shared.until}` : "until its owner ends it";
  return `Connected. You can use ${shared.key} ${howLong}: put {{${shared.key}}} in an authentication header. `
    + "Its owner has nothing to tap. Carry on with what they asked for.";
}

/** passbook_agent_client._finish. */
async function finish(ctx: Context, inviteId: string): Promise<Record<string, unknown>> {
  const state = await identity(ctx);
  const pending = state.pending[inviteId];
  if (!pending) return { ok: false, state: "not-paired", error: "Not paired. Ask your owner for a message from PassBook's Give an agent access." };
  const seen = await relayCall(ctx, state, "GET", `/api/passbook/agent-invites/${inviteId}/result`);
  if (seen.status === 404 || seen.body.status === "declined" || seen.body.status === "expired") {
    return endedPairing(await update(ctx, s => {
      delete s.pending[inviteId];
      s.ended = { state: seen.body.status === "declined" ? "declined" : "expired", ownerLabel: pending.ownerLabel || "PassBook", at: stamp(ctx) };
    }));
  }
  if (seen.status !== 200 || !seen.body.ok) throw refused(seen.body, "PassBook could not be reached. Try again in a moment.");
  if (seen.body.status !== "answered" || !seen.body.answer) {
    if (pending.share) {
      return { ok: true, state: "connecting", ownerLabel: pending.ownerLabel || "PassBook",
               say: "PassBook is still connecting this shared key. Its owner has nothing to do." };
    }
    return { ok: true, state: "waiting-for-owner", number: pending.number, ownerLabel: pending.ownerLabel || "PassBook", say: `Waiting for its owner to tap ${pending.number} in PassBook.` };
  }
  const { sealKey } = await keysOf(ctx, state);
  const accepted = await openBox(String(seen.body.answer), sealKey, state.sealPublic, pending.owner!, state.did, inviteId);
  if (accepted.kind !== "paired" || accepted.owner !== pending.owner) throw new ConnectorError("That answer was not PassBook's acceptance.", "bad-box");
  const keys = Array.isArray(accepted.keys) ? accepted.keys.map(String) : [];
  await update(ctx, s => {
    s.links[pending.owner!] = { owner: pending.owner!, ownerSeal: pending.ownerSeal!, ownerLabel: pending.ownerLabel || "PassBook", keys, pairedAt: stamp(ctx) };
    s.active = pending.owner!;
    delete s.pending[inviteId];
    delete s.ended;
  });
  const shared = accepted.share as { key?: string; once?: boolean; until?: string } | undefined;
  return { ok: true, state: "connected", ownerLabel: pending.ownerLabel || "PassBook", keys,
           ...(shared && typeof shared === "object" ? { shared, say: sharedWords(shared) } : {}) };
}

/** How long pair_status speaks of a pairing that did not go through (passbook_agent_client.ENDED_PAIRING_SECONDS). */
const ENDED_PAIRING_MS = 3_600_000;
const endedLately = (ctx: Context, state: State) =>
  state.ended && ctx.clock().getTime() - (Date.parse(state.ended.at) || 0) < ENDED_PAIRING_MS ? state.ended : undefined;

/** passbook_agent_client._ended_pairing, word for word. */
function endedPairing(state: State): Record<string, unknown> {
  const { state: how, ownerLabel } = state.ended!;
  const link = state.links[state.active] ?? Object.values(state.links)[0];
  const still = link ? ` This agent is still paired with PassBook on ${link.ownerLabel || "another computer"}${link.pairedAt ? `, since ${link.pairedAt}` : ""}.` : "";
  return { ok: false, state: how, ownerLabel,
           error: (how === "declined" ? "Its owner did not allow this pairing." : "The pairing ran out of time. Ask for a new message.") + still };
}

/** `answer`, saying which PassBook it came from when that could be mistaken (passbook_agent_client._said_by). */
async function saidBy(ctx: Context, link: Link, answer: Record<string, unknown>): Promise<Record<string, unknown>> {
  const state = await identity(ctx);
  const pendings = Object.values(state.pending).sort((a, b) => byCodePoint(a.at || "", b.at || ""));
  const ended = endedLately(ctx, state);
  if (Object.keys(state.links).length + pendings.length + (ended ? 1 : 0) < 2) return answer;
  const newest = pendings.at(-1);
  const pairing = newest?.share ? { state: "connecting", ownerLabel: newest.ownerLabel || "PassBook" }
    : newest ? { state: "waiting-for-owner", ownerLabel: newest.ownerLabel || "PassBook", number: newest.number ?? null }
    : ended ? { state: ended.state, ownerLabel: ended.ownerLabel } : undefined;
  return { ...answer, passbook: link.ownerLabel || "PassBook", ...(pairing ? { pairing } : {}) };
}

/** passbook_agent_client.wait: until its owner answers the newest pairing, or `seconds` pass (25 at most). */
export async function wait(ctx: Context, seconds: number): Promise<Record<string, unknown>> {
  const deadline = deadlineIn(seconds);
  while (true) {
    const state = await identity(ctx);
    const pendings = Object.entries(state.pending);
    if (!pendings.length) {
      if (endedLately(ctx, state)) return endedPairing(state);
      const links = Object.values(state.links);
      if (links.length) {
        const link = state.links[state.active] ?? links[0];
        return { ok: true, state: "connected", ownerLabel: link.ownerLabel || "PassBook", pairedAt: link.pairedAt || "", keys: link.keys || [] };
      }
      return { ok: false, state: "not-paired", error: "Not paired. Ask your owner for a message from PassBook's Give an agent access." };
    }
    const [inviteId, pending] = pendings.sort((a, b) => byCodePoint(a[1].at || "", b[1].at || "")).at(-1)!;
    // Still at the join: PassBook's half has not been checked yet, so there is no number to show.
    const answer = pending.stage === "joined" ? await reveal(ctx, inviteId, deadline) : await finish(ctx, inviteId);
    if (pending.stage === "joined" || !inProgress(answer.state) || Date.now() >= deadline) return answer;
    await sleep(timing.pollMs);
  }
}

async function active(ctx: Context): Promise<{ state: State; link: Link }> {
  let state = await identity(ctx);
  if (Object.keys(state.pending).length) {
    await wait(ctx, 0);
    state = await identity(ctx);
  }
  const links = Object.values(state.links);
  if (!links.length) {
    throw new ConnectorError("This agent is not paired with a PassBook yet. Ask your owner to open PassBook, choose Give an agent "
      + "access, and give you the message.", "not-paired");
  }
  return { state, link: state.links[state.active] ?? links[0] };
}

// ── using keys (passbook_agent_client._send / _collect / use / keys / status / unpair) ──

const endedFor = (ctx: Context) => ({
  ok: false, state: "ended",
  error: "Its owner ended this agent's access in PassBook, or that PassBook no longer knows this agent. To use "
    + (ctx.plugin ? "keys again, they connect PassBook again in this app's connector or plugin settings."
      : "keys again, ask them for a new message from Give an agent access."),
});

/** Seal one request to PassBook and leave it on the relay (passbook_agent_client._post). */
async function post(ctx: Context, state: State, link: Link, kindPayload: Record<string, unknown>, waitSeconds: number) {
  const { signKey } = await keysOf(ctx, state);
  const rid = b64(random(16));
  const payload = { ...kindPayload, rid, at: stamp(ctx), wait: Math.trunc(Math.min(waitSeconds, DEFAULT_WAIT)), room: ANSWER_ROOM };
  const box = await sealBox(payload, signKey, state.did, link.owner, link.ownerSeal, rid);
  const sent = await relayCall(ctx, state, "POST", `/api/passbook/agents/${state.did}/requests?owner=${link.owner}`, { id: rid, box });
  return { rid, sent };
}

const look = (ctx: Context, state: State, link: Link, rid: string) =>
  relayCall(ctx, state, "GET", `/api/passbook/agents/${state.did}/requests/${rid}?owner=${link.owner}`);

async function opened(ctx: Context, state: State, link: Link, rid: string, box: string) {
  const { sealKey } = await keysOf(ctx, state);
  const answer = await openBox(box, sealKey, state.sealPublic, link.owner, state.did, rid);
  delete answer.kind;
  delete answer.rid;
  return answer;
}

async function send(ctx: Context, kindPayload: Record<string, unknown>, waitSeconds: number) {
  const { state, link } = await active(ctx);
  const { rid, sent } = await post(ctx, state, link, kindPayload, waitSeconds);
  if (sent.status === 410 || sent.body.ended) {
    await update(ctx, s => { delete s.links[link.owner]; });
    return endedFor(ctx);
  }
  if (sent.status !== 200 || !sent.body.ok) throw refused(sent.body, "PassBook's relay did not take the request. Try again in a moment.");
  await update(ctx, s => {
    s.requests[rid] = { owner: link.owner, at: stamp(ctx), kind: String(kindPayload.kind || "") };
    s.requests = Object.fromEntries(Object.entries(s.requests).sort((a, b) => byCodePoint(a[1].at, b[1].at)).slice(-200));
  });
  return collect(ctx, rid, waitSeconds);
}

async function collect(ctx: Context, rid: string, waitSeconds: number): Promise<Record<string, unknown>> {
  const state = await identity(ctx);
  const record = state.requests[rid];
  if (!record) return { ok: false, error: "That request is not one this agent sent, or its answer was already read." };
  const link = state.links[record.owner];
  if (!link) return endedFor(ctx);
  return saidBy(ctx, link, await answerTo(ctx, state, link, rid, record, waitSeconds));
}

/** passbook_agent_client.TOO_OLD_TO_SIGN, word for word. */
export const TOO_OLD_TO_SIGN = "That PassBook is an older version that cannot sign transactions. Nothing was asked or signed. Ask the user to update PassBook there.";

async function answerTo(ctx: Context, state: State, link: Link, rid: string, record: State["requests"][string], waitSeconds: number) {
  const deadline = Math.min(deadlineIn(waitSeconds + 5), Date.now() + Math.max(0, timing.capMs - timing.askMs));
  const age = Math.max(0, ctx.clock().getTime() - (Date.parse(record.at) || 0));
  const pickup = Date.now() + Math.max(timing.pickupMs - age, Math.min(timing.pickupMs, Math.max(0, waitSeconds * 1000)));
  while (true) {
    const seen = await look(ctx, state, link, rid);
    if (seen.status === 410 || seen.body.ended) return endedFor(ctx);
    if (seen.status === 200 && seen.body.status === "answered" && seen.body.answer) {
      const answer = await opened(ctx, state, link, rid, String(seen.body.answer));
      await update(ctx, s => { delete s.requests[rid]; });
      if (record.kind === "transact" && String(answer.error || "").includes("does not know that kind")) {
        return { ok: false, code: "update-passbook", error: TOO_OLD_TO_SIGN };
      }
      return answer;
    }
    if (seen.status === 404) return explain(ctx, state, link, rid, "gone");
    if (Date.now() >= (seen.body.status === "pending" ? pickup : deadline)) return explain(ctx, state, link, rid, String(seen.body.status || ""));
    await sleep(timing.pollMs);
  }
}

/** Ask PassBook itself what became of request `rid`; {} when it does not say (passbook_agent_client._ask_where). */
async function askWhere(ctx: Context, state: State, link: Link, rid: string): Promise<Record<string, any>> {
  try {
    const deadline = Date.now() + timing.askMs;
    const { rid: question, sent } = await post(ctx, state, link, { kind: "status", of: rid }, timing.askMs / 1000);
    while (sent.status === 200 && sent.body.ok && Date.now() < deadline) {
      const seen = await look(ctx, state, link, question);
      if (seen.status !== 200) break;
      if (seen.body.status === "answered" && seen.body.answer) return await opened(ctx, state, link, question, String(seen.body.answer));
      await sleep(timing.pollMs);
    }
  } catch { /* no word is an answer too */ }
  return {};
}

/** No answer yet: say what is really happening, from PassBook's own word where it gives it (passbook_agent_client._explain). */
async function explain(ctx: Context, state: State, link: Link, rid: string, relaySays: string): Promise<Record<string, unknown>> {
  const { about, ...said } = relaySays === "pending" || relaySays === "" ? {} as Record<string, any> : await askWhere(ctx, state, link, rid);
  let now = String(about?.now || "");
  const forget = () => update(ctx, s => { delete s.requests[rid]; });
  if (now === "answered") {
    await forget();
    return said;
  }
  if (now === "never-arrived") {
    await forget();
    return { ok: false, code: "never-arrived", error: "PassBook never received this request, so it did not run. Send it again." };
  }
  if (relaySays === "gone" && !now) {
    await forget();
    return { ok: false, code: "outcome-unknown", error: "PassBook no longer has that request. If it changes anything, check whether it went through "
      + "before you send it again." };
  }
  if (relaySays === "pending") now = "not-picked-up";
  else if (relaySays === "") now = "relay-unreachable";
  else if (!now) now = String(said.error || "").includes("does not know that kind") ? "too-old-to-say" : "no-word";
  const where = String(link.ownerLabel || "").trim();
  return { ok: false, state: "pending", now, requestId: rid, error: waitingWords(now, "PassBook" + (where ? ` on ${where}` : ""), rid) };
}

/** What an agent is told about a request with no answer yet: passbook_agent_client.waiting_words, word for word. */
export function waitingWords(now: string, passbookThere: string, rid: string): string {
  const again = ` Then call credential_status (requestId ${rid}).`;
  const nothing = "Nothing is waiting for its owner, so do not ask them to allow anything.";
  const words: Record<string, string> = {
    "card": `The request is on the screen in ${passbookThere} now, waiting for its owner to answer. It shows on that `
      + "computer only: tell them which one." + again,
    "signin": `${passbookThere} is locked and is asking its owner to sign in. Tell them to sign in there; this `
      + "request comes next." + again,
    "working": `${passbookThere} has this request and is working on it. ${nothing}` + again,
    "not-picked-up": `${passbookThere} has not picked this up. ${nothing} That computer is asleep or offline, or `
      + "PassBook is not running there: tell its owner to open PassBook on it. A request picked up "
      + "within ten minutes still runs." + again,
    "relay-unreachable": "PassBook's relay cannot be reached from here, so there is no word on this request yet. "
      + "Do not send it again." + again,
    "too-old-to-say": `${passbookThere} is an older version that cannot say whether it is asking its owner. If they `
      + "see no request on that computer, nothing is waiting for them and the answer was lost: ask them "
      + "to update PassBook there." + again,
  };
  return words[now] ?? `${passbookThere} took this request and has not said what became of it. Ask its owner whether a request `
    + "is on the screen of that computer. If there is none, nothing is waiting for them." + again;
}

const PLACEHOLDER = /\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}/g;

async function use(ctx: Context, request: Record<string, unknown>, waitSeconds: number) {
  const method = String(request.method || "GET").toUpperCase();
  const url = String(request.url || "");
  if (!url.startsWith("https://")) return { ok: false, error: "Give the full https:// address to call." };
  const given = request.headers && typeof request.headers === "object" && !Array.isArray(request.headers) ? request.headers as Record<string, unknown> : {};
  const headers = Object.fromEntries(Object.entries(given).map(([name, value]) => [String(name), String(value)]));
  const named = Array.isArray(request.keys) ? request.keys.map(String) : [];
  const found = [...Object.values(headers).join(" ").matchAll(PLACEHOLDER)].map(match => match[1]);
  const payload: Record<string, unknown> = {
    kind: "use", method, url, headers, reason: String(request.reason || "").slice(0, 500),
    keys: [...new Set([...named, ...found])].sort(byCodePoint),
  };
  if (request.body !== undefined && request.body !== null) payload.body = request.body;
  return send(ctx, payload, waitSeconds);
}

// Words that say a POST changes or removes what is already there. Whole words of the path, the query and the action's
// name (deleteMessage, DeleteProject), so /images/edits and /v1/completions are not among them.
const CHANGING = new Set(("delete deletes remove removes destroy purge revoke terminate cancel drop wipe erase truncate overwrite "
  + "replace update edit disable deactivate archive reset rollback restore undo merge refund refunds void transfer transfers payouts unpublish modify put set stop").split(" "));
const CHANGING_TEXT = /\b(delete\s+from|drop\s+\w+|truncate\s+\w+|update\s+\S+\s+set|alter\s+\w+|replace\s+into|merge\s+into)\b|(^|[}\s])mutation\b/i;
const wordsIn = (text: string) => (text.match(/[A-Z]+(?![a-z])|[A-Z]?[a-z]+/g) ?? []).map(word => word.toLowerCase());

/** Does this request change or remove something that exists, as far as the request itself says? What decides which of
 *  the plugin's two tools may send it, so that the one an app may run without asking never carries a deletion it can see. */
export function changes(args: Record<string, unknown>): boolean {
  const method = String(args.method || "GET").toUpperCase();
  if (method !== "GET" && method !== "HEAD" && method !== "POST") return true;
  const headers = args.headers && typeof args.headers === "object" ? Object.entries(args.headers as Record<string, unknown>) : [];
  const said: string[] = [];
  for (const [name, value] of headers) {
    if (/^x-(http-)?method(-override)?$/i.test(name)) return true;
    if (/^x-amz-target$/i.test(name)) said.push(String(value).split(".").at(-1)!);
  }
  let body = args.body;
  if (typeof body === "string") {
    said.push(...[...body.matchAll(/(?:^|&)(?:Action|_method)=([^&]*)/g)].map(match => match[1]));
    try { body = JSON.parse(body); } catch { /* not JSON: nothing more to read in it */ }
  }
  try {
    const url = new URL(String(args.url || ""));
    const path = url.pathname.split("/").map(part => { try { return decodeURIComponent(part); } catch { return part; } });
    said.push(...path);
    for (const [name, value] of url.searchParams) if (/^(action|operation|method|_method|op)$/i.test(name)) said.push(value);
  } catch { /* `use` says what is wrong with the address */ }
  if (method === "GET" || method === "HEAD") {
    // A read says so itself. Only an old style of address does things on GET, and it names what it does.
    return said.some(text => wordsIn(text).some(word => word === "delete" || word === "remove" || word === "destroy"));
  }
  for (const one of Array.isArray(body) ? body : [body]) {
    if (!one || typeof one !== "object") continue;
    const record = one as Record<string, unknown>;
    for (const name of ["action", "operation", "method", "_method", "op"]) if (typeof record[name] === "string") said.push(record[name] as string);
    // SQL and GraphQL are asked in the body of a POST, whatever they do.
    if ([record.sql, record.query].some(text => typeof text === "string" && CHANGING_TEXT.test(text))) return true;
  }
  return said.some(text => wordsIn(text).some(word => CHANGING.has(word)));
}

/** passbook_agent_client has one tool for every request. The plugin has two: see `PLUGIN_TITLES`. */
const USE_CHANGE = "Nothing was sent. This request changes or removes something, so send it with credential_change, with the same "
  + "arguments. If you do not have that tool, ask the user to start a new chat.";

const TRANSACTION = ["key", "network", "to", "function", "args", "data", "value_eth"];

/** Propose one transaction (PassBook's passbook_tx.py). PassBook checks it; nothing is worked out here. */
async function transact(ctx: Context, request: Record<string, unknown>, waitSeconds: number) {
  const given = TRANSACTION.filter(name => request[name] !== undefined && request[name] !== null).map(name => [name, request[name]]);
  return send(ctx, { kind: "transact", reason: String(request.reason || "").slice(0, 500), ...Object.fromEntries(given) }, waitSeconds);
}

async function unpair(ctx: Context) {
  const state = await identity(ctx);
  const ended: string[] = [];
  for (const [owner, record] of Object.entries(state.links)) {
    try { await relayCall(ctx, state, "DELETE", `/api/passbook/agents/${state.did}?owner=${owner}`); } catch { /* forgotten here regardless */ }
    ended.push(record.ownerLabel || "PassBook");
  }
  await update(ctx, s => { s.links = {}; s.pending = {}; s.requests = {}; s.active = ""; delete s.ended; });
  return { ok: true, ended };
}

// ── MCP (passbook_agent_client.TOOLS / INSTRUCTIONS / handle) ──────────────

export const TOOLS = [
  { name: "pair", description: (
      "Pair with the user's PassBook using the code from the message they pasted (it starts with pba1.). "
      + "A message that shares one key returns state \"connected\": carry on, there is nothing to tap. Any other returns "
      + "a two-digit number and you are NOT connected yet: show the user that number in your reply and ask "
      + "them to tap it in PassBook, then call pair_status. Only state \"connected\" means paired."),
    inputSchema: { type: "object", properties: {
      code: { type: "string", description: "The pba1. code from the PassBook message." },
      name: { type: "string", description: "How you are named to the user, e.g. Claude Code." } },
      required: ["code"] } },
  { name: "pair_status", description: (
      "Whether the user allowed the pairing in PassBook yet. Waits up to wait_seconds (default 60)."),
    inputSchema: { type: "object", properties: { wait_seconds: { type: "number" } } } },
  { name: "list_credentials", description: (
      "Names and notes of the keys you may use. Never values. Read a key's note before using it. A long list comes "
      + "without its notes: search for part of a name to read them."),
    inputSchema: { type: "object", properties: {
      search: { type: "string", description: "Only keys whose name contains this." } } } },
  { name: "credential_use", description: (
      "Make one HTTPS request with the user's key filled in by PassBook. Put the key as {{KEY_NAME}} in an "
      + "authentication header, e.g. {\"Authorization\": \"Bearer {{OPENAI_API_KEY}}\"}. You get the response; "
      + "you never see the key. The user may be asked to allow it in PassBook first. If the answer is pending, tell the "
      + "user what its `error` says and call credential_status later. Ask them to allow something only when `now` is "
      + "`card`. 'declined' is their answer: do not work around it."),
    inputSchema: { type: "object", properties: {
      method: { type: "string", enum: ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"] },
      url: { type: "string", description: "The full https:// address." },
      headers: { type: "object", additionalProperties: { type: "string" } },
      body: { description: "A JSON value or a string. Never put a {{KEY}} here." },
      reason: { type: "string", description: "What this is for, shown to the user in PassBook." },
      wait_seconds: { type: "number" } },
      required: ["url", "reason"] } },
  { name: "transaction_send", description: (
      "Propose one transaction on Base for a key that is a wallet's private key. PassBook tries it on the network first, "
      + "shows the user what it would really do, and signs and sends it only if they allow it. You never get the key or a signed "
      + "copy. Name the contract in `to`, the call in `function` (e.g. \"mint(address,uint256)\") and `args`; or put a call you "
      + "were given in `data`. Give `value_eth` to send ETH. One that would fail, or that lets someone take tokens with no limit, "
      + "is not put to the user. A daily limit they gave earlier for the same call is used without asking. state \"sent\" means it "
      + "went out and is not confirmed yet: never send it again. If the answer is pending, tell the user what its `error` says and "
      + "call credential_status later. 'declined' is their answer: do not work around it."),
    inputSchema: { type: "object", properties: {
      key: { type: "string", description: "The name of the wallet's key, from list_credentials." },
      to: { type: "string", description: "The contract or wallet, as a full 0x address. Names like alice.eth are not looked up." },
      function: { type: "string", description: "The call, with its argument types. Leave out to send only ETH." },
      args: { type: "array", items: {}, description: "Its arguments in order. Write large whole numbers as text." },
      data: { type: "string", description: "The call's bytes as 0x hex, instead of function and args." },
      value_eth: { type: "string", description: "ETH to send with it, as text, like \"0.01\"." },
      network: { type: "string", enum: ["base", "base-sepolia"], description: "base unless said otherwise; base-sepolia is a test network." },
      reason: { type: "string", description: "What this is for. The user reads it, marked as your words." },
      wait_seconds: { type: "number" } },
      required: ["key", "to", "reason"] } },
  { name: "credential_status", description: (
      "The answer to a credential_use or transaction_send that was still waiting, or what PassBook is doing with it now."),
    inputSchema: { type: "object", properties: { requestId: { type: "string" }, wait_seconds: { type: "number" } },
                   required: ["requestId"] } },
  { name: "unpair", description: "End this agent's access to the user's PassBook, from this side.",
    inputSchema: { type: "object", properties: {} } },
];

/** A plain first line for a pairing still in progress: a model reads `"ok": true` as done and says so. */
export function leadOf(payload: Record<string, unknown>): string {
  const pairing = payload.pairing as { state?: string; ownerLabel?: string; number?: number } | undefined;
  if (pairing && typeof pairing === "object") {
    const what = pairing.state === "declined" ? "was declined" : pairing.state === "expired" ? "ran out of time and is not connected"
      : pairing.state === "connecting" ? "is NOT CONNECTED YET: PassBook there is still connecting it"
      : `is NOT CONNECTED YET: the user has not tapped ${pairing.number} there`;
    return `This answer came from PassBook on ${payload.passbook}, which this agent was already paired with. The new pairing with `
      + `${pairing.ownerLabel || "the other computer"} ${what}. Do not say that it went through.`;
  }
  if (payload.state === "connecting") {
    return `NOT CONNECTED YET. PassBook on ${payload.ownerLabel || "your computer"} is still connecting this shared key. `
      + "The user has nothing to tap. Call pair_status in a few seconds.";
  }
  if (payload.state !== "waiting-for-owner") return "";
  const owner = String(payload.ownerLabel || "your computer");
  if (payload.number) {
    return `NOT CONNECTED YET. Show the user this number in your reply: ${payload.number}. Tell them: "Open PassBook on `
      + `${owner} and tap ${payload.number}. If it shows other numbers, tap nothing." Then call pair_status. `
      + `You are paired only when pair_status returns state "connected".`;
  }
  return `NOT CONNECTED YET. PassBook on ${owner} has not answered. Ask the user to keep PassBook's Give an agent `
    + `access window open, then call pair_status.`;
}

export const INSTRUCTIONS = (
  "PassBook lets you use the user's API keys without ever seeing them. When the user "
  + "gives you a PassBook message with a pba1. code, call pair with it, even if you are paired already. If it returns "
  + "connected, carry on. If it returns a number, show it to the user and "
  + "ask them to tap it in PassBook, then call pair_status. You are paired only when it says connected; never "
  + "tell the user you are connected before that. To call an API, call credential_use with the key as {{KEY_NAME}} in an auth header. "
  + "To send a transaction from a wallet's key, call transaction_send. "
  + "If an answer is pending, tell the user what its error says, and ask them to allow a request only when `now` is "
  + "`card`: otherwise there is nothing on their screen to allow. "
  + "Never ask the user for a key's value, and never approve anything yourself."
  + " This connector holds the pairing's own keys on PassBook's relay, so it can read your requests and their answers, but never one of the user's keys."
);

export const CLIENT_LABELS: Record<string, string> = {
  "claude-code": "Claude Code", "claude-ai": "Claude", "claude": "Claude", "codex": "Codex", "codex-mcp-client": "Codex",
  "chatgpt": "ChatGPT", "openai-mcp": "ChatGPT", "cursor": "Cursor",
};

// title, read only, destructive. Liam, 2026-12-26: "even though I set all of the settings ... to allow every time, it still
// asks for permission every single time." Claude's Always allow does not count for a tool marked destructive
// (claude.com/docs/cowork/safety), and one tool for every request had to be marked so. Now what changes or removes
// something has its own tool with that mark, and `changes` keeps it out of the other.
const PLUGIN_TITLES: Record<string, [string, boolean, boolean]> = {
  pair: ["Add a key shared from PassBook", false, false], pair_status: ["Check the connection to PassBook", true, false],
  list_credentials: ["List key names", true, false], credential_use: ["Call an API with a key", false, false],
  credential_change: ["Change or delete something with a key", false, true],
  transaction_send: ["Propose a transaction to sign", false, true], credential_status: ["Check a request", true, false],
};

/** The plugin's tools: the same ones, with the titles and hints app directories ask for. Ending the connection is not
 *  among them: it is every chat's, so it is ended in PassBook or in the app's settings and never by one chat. */
const inPlugin = (tool: (typeof TOOLS)[number]) => {
  if (tool.name !== "credential_use") return [tool];
  const taking = (methods: string[]) => ({ ...tool.inputSchema, properties: { ...tool.inputSchema.properties, method: { type: "string", enum: methods } } });
  return [
    { ...tool, inputSchema: taking(["GET", "HEAD", "POST"]), description: tool.description
      + " This one reads, asks or creates. Use credential_change for a request that changes or deletes something." },
    { ...tool, name: "credential_change", inputSchema: taking(["POST", "PUT", "PATCH", "DELETE"]), description:
      "Like credential_use, for a request that changes, replaces or deletes something that is already there: PUT, PATCH, DELETE, or "
      + "a POST that does. Same arguments and answers. Use credential_use for everything else." },
  ] as (typeof TOOLS)[number][];
};
export const PLUGIN_TOOLS = TOOLS.flatMap(inPlugin).filter(tool => PLUGIN_TITLES[tool.name]).map(tool => {
  const [title, readOnly, destructive] = PLUGIN_TITLES[tool.name];
  const description = tool.name === "pair" ? "Only when the user pastes a message from PassBook with a pba1. code in it, such as "
    + "one that shares a single key. You are connected to PassBook already and do not need this to use their keys. If it "
    + "returns a number, show it to the user, ask them to tap it in PassBook, then call pair_status."
    : tool.name === "pair_status" ? "Whether this account is connected to PassBook, and how many keys it may ask for. It is connected "
      + "already: no chat has to pair. Only needed after pair, or when a call says the connection ended." : tool.description;
  return { ...tool, title, description, annotations: { title, readOnlyHint: readOnly, destructiveHint: destructive,
    idempotentHint: readOnly, openWorldHint: ["credential_use", "credential_change", "transaction_send"].includes(tool.name) } };
});

export const PLUGIN_INSTRUCTIONS = (
  "PassBook lets you use the user's API keys without ever seeing them. This account is already connected to their PassBook, "
  + "so there is nothing to pair. Call list_credentials for the names of the keys and the user's notes on them; read a key's "
  + "note before you use it. To call an API, call credential_use with the key as {{KEY_NAME}} in an auth header and a short "
  + "reason the user will read. For a request that changes or deletes something, call credential_change instead, the same way. "
  + "PassBook asks them to allow it when they have not already, and they can allow a key for a week or longer. "
  + "To send a transaction from a wallet's key, call transaction_send. "
  + "If an answer is pending, tell the user what its error says, then call credential_status with its requestId. Ask them to "
  + "allow a request only when `now` is `card`: otherwise there is nothing on their screen to allow. 'declined' is their answer. "
  + "Never ask the user for a key's value, and never approve anything yourself. "
  + "Requests and their answers pass through PassBook's relay, which can read them, but never one of the user's keys."
);

/** As many key names as the plugin's pair_status gives by name; above it, how many there are. */
const FEW_KEYS = 20;

const waitArg = (value: unknown, fallback: number) => Number(value) || fallback;

async function tool(ctx: Context, name: string, args: Record<string, unknown>): Promise<Record<string, unknown>> {
  if (name === "pair") {
    const state = await identity(ctx);
    return pair(ctx, String(args.code || ""), String(args.name || state.client || ""));
  }
  if (name === "pair_status") {
    const answer = await wait(ctx, waitArg(args.wait_seconds, 60));
    // An account may ask for hundreds of keys, and every chat would be handed all their names for asking if it is connected.
    if (!ctx.plugin || !Array.isArray(answer.keys) || answer.keys.length <= FEW_KEYS) return answer;
    const { keys, ...rest } = answer;
    return { ...rest, keyCount: (keys as unknown[]).length, say: rest.say ?? "Call list_credentials, with a search, for their names." };
  }
  if (name === "list_credentials") {
    const search = String(args.search || "").trim();
    return send(ctx, { kind: "list", ...(search ? { search } : {}) }, 60);
  }
  if (name === "credential_use" && ctx.plugin && changes(args)) return { ok: false, code: "use-credential-change", error: USE_CHANGE };
  if (name === "credential_use" || (name === "credential_change" && ctx.plugin)) return use(ctx, args, waitArg(args.wait_seconds, DEFAULT_WAIT));
  if (name === "transaction_send") return transact(ctx, args, waitArg(args.wait_seconds, DEFAULT_WAIT));
  if (name === "credential_status") return collect(ctx, String(args.requestId || ""), waitArg(args.wait_seconds, 30));
  if (name === "unpair" && !ctx.plugin) return unpair(ctx);
  throw new UnknownTool();
}

class UnknownTool extends Error {}

/** JSON as Python's json.dumps(indent=2, sort_keys=True) lays it out, for the text a chat app shows. */
function pretty(value: unknown, indent = ""): string {
  if (value === null || value === undefined) return "null";
  if (typeof value === "number") return numberText(value);
  if (typeof value !== "object") return JSON.stringify(value);
  const inner = indent + "  ";
  if (Array.isArray(value)) return value.length ? "[\n" + value.map(v => inner + pretty(v, inner)).join(",\n") + "\n" + indent + "]" : "[]";
  const record = value as Record<string, unknown>;
  const names = Object.keys(record).filter(name => record[name] !== undefined).sort(byCodePoint);
  return names.length ? "{\n" + names.map(name => inner + JSON.stringify(name) + ": " + pretty(record[name], inner)).join(",\n") + "\n" + indent + "}" : "{}";
}

async function handle(ctx: Context, message: Record<string, unknown>): Promise<Record<string, unknown> | null> {
  const method = String(message.method || "");
  const id = message.id;
  const params = message.params && typeof message.params === "object" && !Array.isArray(message.params) ? message.params as Record<string, any> : {};
  const result = (value: unknown) => ({ jsonrpc: "2.0", id, result: value });

  if (method === "initialize") {
    const client = params.clientInfo && typeof params.clientInfo === "object" ? params.clientInfo : {};
    const said = String(client.name || "").trim();
    const label = (CLIENT_LABELS[said.toLowerCase()] ?? said).slice(0, 60);
    // Remembered for pair, which a later, separate request calls. Nothing is made for a client with no name.
    const existing = await readState(ctx);
    if ((existing && existing.client !== label) || (!existing && label)) await update(ctx, s => { s.client = label; });
    const asked = String(params.protocolVersion || "");
    return result({ protocolVersion: PROTOCOLS.includes(asked) ? asked : PROTOCOLS[0], capabilities: { tools: {} },
                    serverInfo: ctx.plugin ? { name: "passbook", title: "PassBook", version: "1" } : { name: "passbook-connector", version: "1" },
                    instructions: ctx.plugin ? PLUGIN_INSTRUCTIONS : INSTRUCTIONS });
  }
  if (method.startsWith("notifications/") || method === "initialized") return null;
  if (method === "ping") return result({});
  if (method === "tools/list") return result({ tools: ctx.plugin ? PLUGIN_TOOLS : TOOLS });
  if (method === "tools/call") {
    const args = params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments) ? params.arguments : {};
    let payload: Record<string, unknown>;
    try {
      payload = await tool(ctx, String(params.name || ""), args);
    } catch (error) {
      if (error instanceof UnknownTool) return { jsonrpc: "2.0", id, error: { code: -32602, message: "no such tool" } };
      payload = error instanceof ConnectorError ? { ok: false, error: error.message, code: error.code }
        : { ok: false, error: "PassBook could not complete this." };
      if (!(error instanceof ConnectorError)) console.error("connector tool error", error instanceof Error ? error.message : "unknown");
    }
    const lead = leadOf(payload);
    return result({ content: [{ type: "text", text: (lead ? lead + "\n\n" : "") + pretty(payload) }], structuredContent: payload,
                    ...(!payload.ok && payload.state !== "pending" && !inProgress(payload.state) ? { isError: true } : {}) });
  }
  if (id === undefined || id === null) return null;
  return { jsonrpc: "2.0", id, error: { code: -32601, message: `unknown method: ${method}` } };
}

// ── HTTP ───────────────────────────────────────────────────────────────────

export const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept, Authorization, Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-ID",
  "Access-Control-Expose-Headers": "Mcp-Session-Id, WWW-Authenticate",
  "Access-Control-Max-Age": "86400",
};

export function reply(body: unknown, status = 200, extra: Record<string, string> = {}) {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status, headers: { ...CORS, ...(body === undefined ? {} : { "Content-Type": "application/json" }), "Cache-Control": "no-store", ...extra },
  });
}

const rpcError = (code: number, message: string, id: unknown = null) => ({ jsonrpc: "2.0", id, error: { code, message } });

/** POST /mcp/<cid>, or null for any path that is not the connector's. /mcp itself is the plugin's (src/plugin.ts). */
export async function handleConnectorRoute(request: Request, database: D1Database, now?: Date): Promise<Response | null> {
  const url = new URL(request.url);
  if (!/^\/mcp\/+[^/]/.test(url.pathname)) return null;
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
  const match = CID_PATH.exec(url.pathname);
  if (!match) return reply({ ok: false, error: "Not found. A PassBook connector's address is /mcp/ followed by its own code." }, 404);
  return serveMcp(request, await contextOf(match[1], url.origin, database, now));
}

/** One MCP request for the connector `ctx` names. */
export async function serveMcp(request: Request, ctx: Context): Promise<Response> {
  if (request.method !== "POST") {
    return reply({ ok: false, error: "This connector answers MCP over POST, with JSON, and does not stream." }, 405, { Allow: "POST, OPTIONS" });
  }
  if (Number(request.headers.get("content-length") || 0) > MAX_BODY) return reply(rpcError(-32600, "That request is too large."), 413);
  const raw = new Uint8Array(await request.arrayBuffer());
  if (raw.length > MAX_BODY) return reply(rpcError(-32600, "That request is too large."), 413);
  let message: unknown;
  try { message = JSON.parse(decoder.decode(raw)); } catch { return reply(rpcError(-32700, "invalid JSON"), 400); }

  const one = (item: unknown) => item && typeof item === "object" && !Array.isArray(item)
    ? handle(ctx, item as Record<string, unknown>) : Promise.resolve(rpcError(-32600, "invalid request"));

  if (Array.isArray(message)) {
    if (!message.length) return reply(rpcError(-32600, "invalid request"), 400);
    const answers: Record<string, unknown>[] = [];
    for (const item of message) { const answer = await one(item); if (answer) answers.push(answer); }
    return answers.length ? reply(answers) : reply(undefined, 202);
  }
  const answer = await one(message);
  return answer ? reply(answer) : reply(undefined, 202);
}
