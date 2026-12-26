// SPDX-License-Identifier: Apache-2.0
// The remote MCP connector (src/connector.ts), driven the way a chat app drives it, against an owner's
// PassBook written here independently with node:crypto. tests/test_passbook_agents_connector.py runs the
// same handshake against the real Python owner.
import assert from "node:assert/strict";
import {
  createCipheriv, createDecipheriv, createHash, createHmac, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync,
  randomBytes, sign as edSign, verify as edVerify, type KeyObject,
} from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";

import { INSTRUCTIONS, contextOf, handleConnectorRoute, leadOf, timing, update, waitingWords, changes } from "../src/connector.ts";
import { handleRelay } from "../src/index.ts";
import { publicKeyOf } from "../src/proof.ts";
import { Database, b64, fixture, machine, proof } from "./helpers.ts";

const X25519_SPKI = Buffer.from("302a300506032b656e032100", "hex");
const ED25519_SPKI = Buffer.from("302a300506032b6570032100", "hex");
timing.pollMs = 10;
timing.askMs = 300;
timing.pickupMs = 1500;  // `at` is kept to the second, so anything near one second could be used up already

/** Python's canonical() for the plain values these tests send: sorted keys, no spaces. */
const canon = (value: unknown): string => value === null || typeof value !== "object" ? JSON.stringify(value)
  : Array.isArray(value) ? "[" + value.map(canon).join(",") + "]"
  : "{" + Object.keys(value).sort().map(k => JSON.stringify(k) + ":" + canon((value as Record<string, unknown>)[k])).join(",") + "}";
const mac = (secret: Buffer, ...parts: string[]) => createHmac("sha256", secret).update(parts.join("\n")).digest("base64url");
const boxKey = (shared: Buffer, seal: string) => Buffer.from(hkdfSync("sha256", shared, Buffer.alloc(0), Buffer.from("passbook-agent-box:v1\n" + seal), 32));
const aad = (from: string, to: string, rid: string) => Buffer.from(["passbook-agent-box:v1", from, to, rid].join("\n"));

function numberOf(...fields: string[]) {
  const digest = createHash("sha256").update(["passbook-agent-number:v1", ...fields].join("\n")).digest();
  const number = 10 + digest.readUInt32BE(0) % 90;
  const decoys: number[] = [];
  for (let i = 9; decoys.length < 2; i += 2) {
    const candidate = 10 + digest.readUInt16BE(i) % 90;
    if (candidate !== number && !decoys.includes(candidate)) decoys.push(candidate);
  }
  decoys.splice(digest[8] % 3, 0, number);
  return { number, choices: decoys };
}

function ownerParty() {
  const m = machine();
  const seal = generateKeyPairSync("x25519");
  return { ...m, sealPrivate: seal.privateKey, seal: b64(seal.publicKey.export({ format: "der", type: "spki" }).subarray(-32)) };
}
type Owner = ReturnType<typeof ownerParty>;

function sealTo(payload: Record<string, unknown>, from: { did: string; key: KeyObject }, toDid: string, toSeal: string, rid: string) {
  const sig = b64(edSign(null, Buffer.from(canon({ from: from.did, to: toDid, rid, body: payload })), from.key));
  const ephemeral = generateKeyPairSync("x25519");
  const peer = createPublicKey({ key: Buffer.concat([X25519_SPKI, Buffer.from(toSeal, "base64url")]), format: "der", type: "spki" });
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", boxKey(diffieHellman({ privateKey: ephemeral.privateKey, publicKey: peer }), toSeal), nonce);
  cipher.setAAD(aad(from.did, toDid, rid));
  const c = Buffer.concat([cipher.update(canon({ ...payload, sig })), cipher.final(), cipher.getAuthTag()]);
  return "pbbox1." + b64(canon({ e: b64(ephemeral.publicKey.export({ format: "der", type: "spki" }).subarray(-32)), n: b64(nonce), c: b64(c) }));
}

function openFrom(box: string, me: Owner, fromDid: string, rid: string) {
  const outer = JSON.parse(Buffer.from(box.slice("pbbox1.".length), "base64url").toString());
  const peer = createPublicKey({ key: Buffer.concat([X25519_SPKI, Buffer.from(outer.e, "base64url")]), format: "der", type: "spki" });
  const sealed = Buffer.from(outer.c, "base64url");
  const decipher = createDecipheriv("aes-256-gcm", boxKey(diffieHellman({ privateKey: me.sealPrivate, publicKey: peer }), me.seal), Buffer.from(outer.n, "base64url"));
  decipher.setAAD(aad(fromDid, me.did, rid));
  decipher.setAuthTag(sealed.subarray(-16));
  const body = JSON.parse(Buffer.concat([decipher.update(sealed.subarray(0, -16)), decipher.final()]).toString());
  const sig = Buffer.from(body.sig, "base64url");
  delete body.sig;
  const signer = createPublicKey({ key: Buffer.concat([ED25519_SPKI, Buffer.from(publicKeyOf(fromDid)!)]), format: "der", type: "spki" });
  assert.ok(edVerify(null, Buffer.from(canon({ from: fromDid, to: me.did, rid, body })), signer, sig), "signed inside by the agent");
  return body;
}

function world() {
  const database = new Database();
  database.db.exec(readFileSync(new URL("../schema.sql", import.meta.url), "utf8"));
  const db = database as unknown as D1Database;
  const cid = b64(randomBytes(32));
  const raw = async (method: string, path: string, body?: string, headers: Record<string, string> = {}) => {
    const response = await handleRelay(new Request(`https://relay.test${path}`, { method, body, headers }), db);
    assert.ok(response, `${method} ${path} is a relay route`);
    const text = await response.text();
    return { status: response.status, headers: response.headers, text, body: text ? JSON.parse(text) : null };
  };
  let next = 1;
  const rpc = (method: string, params?: unknown, at = cid) =>
    raw("POST", `/mcp/${at}`, JSON.stringify({ jsonrpc: "2.0", id: next++, method, params }),
        { "content-type": "application/json", accept: "application/json, text/event-stream" });
  const tool = async (name: string, args: Record<string, unknown> = {}, at = cid) => {
    const answer = await rpc("tools/call", { name, arguments: args }, at);
    assert.equal(answer.status, 200);
    const result = answer.body.result;
    let text: string = result.content[0].text;
    if (result.structuredContent.state === "waiting-for-owner") {
      // A model reads `"ok": true` as done; the first thing it reads says it is not, with the number to show.
      const [lead] = text.split("\n\n", 1);
      assert.ok(lead.startsWith("NOT CONNECTED YET."), lead);
      if (result.structuredContent.number) assert.ok(lead.includes(`tap ${result.structuredContent.number}`), lead);
      text = text.slice(lead.length + 2);
    } else if (result.structuredContent.pairing) {
      const [lead] = text.split("\n\n", 1);
      assert.equal(lead, leadOf(result.structuredContent));
      text = text.slice(lead.length + 2);
    }
    assert.deepEqual(JSON.parse(text), result.structuredContent, "the text is the same answer");
    return { ...result.structuredContent, isError: !!result.isError } as Record<string, any>;
  };
  const as = (who: Owner) => async (method: string, path: string, body?: unknown) => {
    const text = body === undefined ? "" : JSON.stringify(body);
    return raw(method, path, body === undefined ? undefined : text, { "content-type": "application/json", "x-passbook-proof": proof(who, method, path, text) });
  };
  return { database, cid, raw, rpc, tool, as };
}

async function until<T>(read: () => Promise<T | undefined>, what: string): Promise<T> {
  for (let i = 0; i < 500; i++) {
    const seen = await read();
    if (seen !== undefined) return seen;
    await new Promise(resolve => setTimeout(resolve, 5));
  }
  throw new Error("never reached: " + what);
}

/** Pair the connector at `w.cid` with a new owner, the owner's half played here. */
async function paired(w: ReturnType<typeof world>, keys = ["OPENAI_API_KEY"], label = "Liam's Mac", tapped = true) {
  const owner = ownerParty();
  const call = w.as(owner);
  const inviteId = (await call("POST", "/api/passbook/agent-invites", { label })).body.inviteId as string;
  const secret = randomBytes(16);
  const code = `pba1.${inviteId}.${b64(secret)}`;
  const pairing = w.tool("pair", { code });

  const joined = await until(async () => {
    const seen = (await call("GET", `/api/passbook/agent-invites/${inviteId}`)).body;
    return seen.status === "joined" ? seen : undefined;
  }, "joined");
  assert.equal(joined.mac, mac(secret, "passbook-agent-join:v1", inviteId, joined.agentDid, joined.agentSeal, joined.commit), "the connector read the message");
  const ownerNonce = b64(randomBytes(32));
  assert.equal((await call("POST", `/api/passbook/agent-invites/${inviteId}/reveal`, { seal: owner.seal, nonce: ownerNonce,
    mac: mac(secret, "passbook-agent-reveal:v1", inviteId, owner.did, owner.seal, ownerNonce, joined.agentDid, joined.agentSeal, joined.commit) })).status, 200);

  const said = await pairing;
  assert.equal(said.state, "waiting-for-owner");
  assert.equal(said.isError, false);
  const matching = (await call("GET", `/api/passbook/agent-invites/${inviteId}`)).body;
  assert.equal(matching.status, "matching");
  const { number, choices } = numberOf(inviteId, joined.agentDid, joined.agentSeal, owner.did, owner.seal, matching.agentNonce, ownerNonce);
  assert.equal(said.number, number, "both sides derive one number");
  assert.ok(choices.includes(said.number));
  assert.match(said.say, new RegExp(`tap ${number}\\b`));

  const acceptance = sealTo({ kind: "paired", owner: owner.did, ownerLabel: label, scope: keys, keys, at: new Date().toISOString() },
    owner, joined.agentDid, joined.agentSeal, inviteId);
  if (tapped) assert.equal((await call("POST", `/api/passbook/agent-invites/${inviteId}/answer`, { answer: acceptance })).status, 200);
  return { number, inviteId, owner, call, agentDid: joined.agentDid as string, agentSeal: joined.agentSeal as string, agentName: joined.agentName as string, secret };
}

test("a chat app initializes the connector, lists its tools, and is answered in JSON with CORS", async () => {
  const w = world();
  const init = await w.rpc("initialize", { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "claude-ai", version: "1" } });
  assert.equal(init.status, 200);
  assert.match(init.headers.get("content-type") || "", /^application\/json/);
  assert.equal(init.headers.get("access-control-allow-origin"), "*");
  assert.equal(init.body.result.protocolVersion, "2025-03-26");
  assert.deepEqual(init.body.result.serverInfo, { name: "passbook-connector", version: "1" });
  assert.deepEqual(init.body.result.capabilities, { tools: {} });
  assert.equal(init.body.result.instructions, INSTRUCTIONS);
  assert.ok(INSTRUCTIONS.startsWith("PassBook lets you use the user's API keys without ever seeing them."));
  assert.equal((await w.rpc("initialize", { protocolVersion: "1999-01-01" })).body.result.protocolVersion, "2025-06-18");

  const notified = await w.raw("POST", `/mcp/${w.cid}`, JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }));
  assert.deepEqual([notified.status, notified.text], [202, ""]);
  assert.deepEqual((await w.rpc("ping")).body.result, {});
  const tools = (await w.rpc("tools/list")).body.result.tools as { name: string }[];
  assert.deepEqual(tools.map(t => t.name), ["pair", "pair_status", "list_credentials", "credential_use", "transaction_send", "credential_status", "unpair"]);
  assert.equal((await w.rpc("resources/list")).body.error.code, -32601);
  assert.equal((await w.rpc("tools/call", { name: "nothing" })).body.error.code, -32602);

  const batch = await w.raw("POST", `/mcp/${w.cid}`, JSON.stringify([{ jsonrpc: "2.0", id: "a", method: "ping" }, { jsonrpc: "2.0", method: "notifications/x" }]));
  assert.deepEqual(batch.body, [{ jsonrpc: "2.0", id: "a", result: {} }]);
  assert.equal((await w.raw("POST", `/mcp/${w.cid}`, "{not json")).body.error.code, -32700);
  assert.equal((await w.raw("GET", `/mcp/${w.cid}`)).status, 405);
  const preflight = await w.raw("OPTIONS", `/mcp/${w.cid}`);
  assert.deepEqual([preflight.status, preflight.headers.get("access-control-allow-origin")], [204, "*"]);
  assert.match(preflight.headers.get("access-control-allow-headers") || "", /Mcp-Protocol-Version/);
  assert.equal((await w.raw("POST", "/mcp/short", "{}")).status, 404);
  assert.equal((await w.raw("POST", `/mcp/${w.cid}`, " ".repeat(256 * 1024 + 1))).status, 413);
  assert.equal(await handleRelay(new Request("https://relay.test/mcpx"), {} as D1Database), null, "only /mcp is the connector's");
});

test("a code that is not a pairing code, or names another relay, or was never opened, is refused", async () => {
  const w = world();
  const bad = await w.tool("pair", { code: "pbj1.nope" });
  assert.deepEqual([bad.ok, bad.code, bad.isError], [false, "bad-code", true]);
  const elsewhere = `pba1.${b64(randomBytes(16))}.${b64(randomBytes(16))}.${b64(Buffer.from("https://relay.example.com"))}`;
  const other = await w.tool("pair", { code: elsewhere });
  assert.equal(other.code, "other-relay");
  assert.match(other.error, /relay\.example\.com/);
  const unknown = await w.tool("pair", { code: `pba1.${b64(randomBytes(16))}.${b64(randomBytes(16))}` });
  assert.equal(unknown.ok, false);
  assert.match(unknown.error, /expired or was already used/);
  const status = await w.tool("pair_status", { wait_seconds: 1 });
  assert.deepEqual([status.state, status.isError], ["not-paired", true]);
  const used = await w.tool("credential_use", { url: "https://api.openai.com/v1/models", reason: "x" });
  assert.equal(used.code, "not-paired");
});

test("the connector pairs, names its app, and a request goes sealed to the owner and back", async () => {
  const w = world();
  await w.rpc("initialize", { protocolVersion: "2025-06-18", clientInfo: { name: "claude-ai" } });
  const { owner, call, agentDid, agentSeal, agentName } = await paired(w);
  assert.equal(agentName, "Claude", "named from the app's clientInfo");
  const connected = await w.tool("pair_status", { wait_seconds: 5 });
  assert.deepEqual([connected.ok, connected.state, connected.ownerLabel, connected.keys], [true, "connected", "Liam's Mac", ["OPENAI_API_KEY"]]);

  const using = w.tool("credential_use", { method: "post", url: "https://api.openai.com/v1/chat/completions",
    headers: { Authorization: "Bearer {{OPENAI_API_KEY}}" }, body: { model: "gpt", n: 2 }, reason: "summarise the notes" });
  const waiting = await until(async () => {
    const found = (await call("GET", "/api/passbook/agents/requests")).body.requests;
    return found.length ? found[0] : undefined;
  }, "a request");
  assert.equal(waiting.agentDid, agentDid);
  assert.ok(!waiting.box.includes("OPENAI") && !waiting.box.includes("openai.com"), "the relay sees a box, not the request");
  const asked = openFrom(waiting.box, owner, agentDid, waiting.id);
  assert.equal(asked.kind, "use");
  assert.equal(asked.rid, waiting.id);
  assert.equal(asked.method, "POST");
  assert.deepEqual(asked.keys, ["OPENAI_API_KEY"]);
  assert.deepEqual(asked.headers, { Authorization: "Bearer {{OPENAI_API_KEY}}" });
  assert.deepEqual(asked.body, { model: "gpt", n: 2 });
  assert.equal(asked.wait, 170);
  assert.match(asked.at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);

  const result = sealTo({ kind: "result", rid: waiting.id, ok: true, result: { status: 200, body: '{"id":"chatcmpl-1"}' } }, owner, agentDid, agentSeal, waiting.id);
  assert.equal((await call("POST", `/api/passbook/agents/${agentDid}/requests/${waiting.id}/answer`, { answer: result })).status, 200);
  const answer = await using;
  assert.deepEqual(answer, { ok: true, result: { status: 200, body: '{"id":"chatcmpl-1"}' }, isError: false });
});

test("a request still waiting after the cap is pending, and credential_status reads it later", async () => {
  const w = world();
  const { owner, call, agentDid, agentSeal } = await paired(w);
  await w.tool("pair_status", { wait_seconds: 5 });
  const cap = timing.capMs;
  timing.capMs = 500;
  try {
    const pending = await w.tool("credential_use", { url: "https://api.openai.com/v1/models", headers: { Authorization: "Bearer {{OPENAI_API_KEY}}" }, reason: "list models" });
    assert.deepEqual([pending.ok, pending.state, pending.isError], [false, "pending", false]);
    assert.match(pending.error, /credential_status/);
    // Nobody has taken it, so nothing is on any screen, and the agent is not told to ask for a yes.
    assert.equal(pending.now, "not-picked-up");
    assert.match(pending.error, /do not ask them to allow anything/);
    const [waiting] = (await call("GET", "/api/passbook/agents/requests")).body.requests;
    assert.equal(waiting.id, pending.requestId);
    const asked = openFrom(waiting.box, owner, agentDid, waiting.id);
    assert.equal(asked.method, "GET");
    const checking = w.tool("credential_status", { requestId: pending.requestId, wait_seconds: 0.1 });
    // Taken, and no answer: the connector asks PassBook where it is, and repeats what PassBook says.
    const question = await until(async () => (await call("GET", "/api/passbook/agents/requests")).body.requests[0], "the question");
    const about = openFrom(question.box, owner, agentDid, question.id);
    assert.deepEqual([about.kind, about.of], ["status", pending.requestId]);
    const word = sealTo({ kind: "result", rid: question.id, ok: true, about: { id: pending.requestId, now: "card" } }, owner, agentDid, agentSeal, question.id);
    assert.equal((await call("POST", `/api/passbook/agents/${agentDid}/requests/${question.id}/answer`, { answer: word })).status, 200);
    const still = await checking;
    assert.deepEqual([still.state, still.now], ["pending", "card"]);
    assert.equal(still.error, waitingWords("card", "PassBook on Liam's Mac", pending.requestId));
    const silent = await w.tool("credential_status", { requestId: pending.requestId, wait_seconds: 0.1 });
    assert.deepEqual([silent.state, silent.now], ["pending", "no-word"]);
    const sealed = sealTo({ kind: "result", rid: waiting.id, ok: false, state: "declined", error: "Declined in PassBook." }, owner, agentDid, agentSeal, waiting.id);
    assert.equal((await call("POST", `/api/passbook/agents/${agentDid}/requests/${waiting.id}/answer`, { answer: sealed })).status, 200);
    const answered = await w.tool("credential_status", { requestId: pending.requestId, wait_seconds: 5 });
    assert.deepEqual(answered, { ok: false, state: "declined", error: "Declined in PassBook.", isError: true });
    const again = await w.tool("credential_status", { requestId: pending.requestId });
    assert.match(again.error, /already read/);
  } finally {
    timing.capMs = cap;
  }
});

test("the stored state is sealed with the URL: no keys, no owner, and another cid cannot open it", async () => {
  const w = world();
  await w.rpc("initialize", { clientInfo: { name: "chatgpt" } });
  const { owner, secret } = await paired(w);
  await w.tool("pair_status", { wait_seconds: 5 });
  const rows = w.database.db.prepare("SELECT * FROM passbook_agent_connectors").all() as Record<string, string>[];
  assert.equal(rows.length, 1);
  const [row] = rows;
  assert.equal(row.id_hash, createHash("sha256").update(w.cid).digest("hex"));
  const stored = JSON.stringify(row);
  for (const plain of [w.cid, owner.did, owner.seal, b64(secret), "pkcs8", "links", "Liam's Mac", "ChatGPT", "MC4CAQAw"]) {
    assert.ok(!stored.includes(plain), `the stored row does not hold ${plain}`);
  }
  assert.match(row.state, /^pbcs1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]+$/);
  // Its key comes from the cid: the right cid opens it, any other does not.
  const [, nonce, sealed] = row.state.split(".");
  const open = (cid: string) => {
    const key = Buffer.from(hkdfSync("sha256", Buffer.from(cid), Buffer.alloc(0), Buffer.from("passbook-connector-state:v1"), 32));
    const raw = Buffer.from(sealed, "base64url");
    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(nonce, "base64url"));
    decipher.setAAD(Buffer.from("passbook-connector-state:v1\n" + row.id_hash));
    decipher.setAuthTag(raw.subarray(-16));
    return JSON.parse(Buffer.concat([decipher.update(raw.subarray(0, -16)), decipher.final()]).toString());
  };
  assert.equal(open(w.cid).links[owner.did].ownerLabel, "Liam's Mac");
  assert.throws(() => open(b64(randomBytes(32))));
  // Another URL is another agent, which knows nothing of this pairing.
  const stranger = await w.tool("pair_status", {}, b64(randomBytes(32)));
  assert.equal(stranger.state, "not-paired");
});

test("unpair ends the link on the relay, and the owner sees it ended", async () => {
  const w = world();
  const { call, agentDid } = await paired(w);
  await w.tool("pair_status", { wait_seconds: 5 });
  const ended = await w.tool("unpair");
  assert.deepEqual([ended.ok, ended.ended], [true, ["Liam's Mac"]]);
  assert.ok((await call("GET", "/api/passbook/agents")).body.agents.find((a: { did: string; endedAt: string }) => a.did === agentDid).endedAt);
  assert.equal((await w.tool("pair_status", { wait_seconds: 1 })).state, "not-paired");
});

test("a new connector clears out connectors left unused for 90 days", async () => {
  const { database } = fixture(() => Promise.resolve(null));
  const old = new Date(Date.now() - 91 * 86_400_000).toISOString();
  const recent = new Date(Date.now() - 5 * 86_400_000).toISOString();
  database.db.prepare("INSERT INTO passbook_agent_connectors (id_hash, state, created_at, used_at) VALUES (?, 'x', ?, ?)").run("old", old, old);
  database.db.prepare("INSERT INTO passbook_agent_connectors (id_hash, state, created_at, used_at) VALUES (?, 'x', ?, ?)").run("recent", recent, recent);
  const cid = "C".repeat(43);
  const response = await handleConnectorRoute(new Request(`https://relay.test/mcp/${cid}`, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "pair_status", arguments: { wait_seconds: 0.01 } } }),
  }), database as unknown as D1Database);
  assert.ok(response);
  const left = (database.db.prepare("SELECT id_hash FROM passbook_agent_connectors ORDER BY id_hash").all() as { id_hash: string }[]).map(r => r.id_hash);
  assert.ok(!left.includes("old"), "the unused one is gone");
  assert.ok(left.includes("recent"), "a recently used one stays");
  assert.equal(left.length, 2, "and the new connector has its row");
});


test("a pairing in progress is never worded as connected", () => {
  // Seen 2026-12-14: Claude got number 78 back from pair and told the user "Connected to PassBook.".
  const waiting = leadOf({ ok: true, state: "waiting-for-owner", number: 78, ownerLabel: "Liam's Mac" });
  assert.ok(waiting.startsWith("NOT CONNECTED YET.") && waiting.includes("tap 78") && waiting.includes("Liam's Mac"));
  assert.ok(leadOf({ ok: true, state: "waiting-for-owner" }).startsWith("NOT CONNECTED YET."));
  assert.equal(leadOf({ ok: true, state: "connected" }), "");
  assert.ok(INSTRUCTIONS.includes("never tell the user you are connected"));
});

test("an answer from the first computer is not taken for a tap on the second", async () => {
  // Seen 2026-12-22: paired with one Mac and asked to pair with another, an agent read the first one's keys and said the tap went through.
  const w = world();
  const { owner, call, agentDid, agentSeal } = await paired(w);
  await w.tool("pair_status", { wait_seconds: 5 });
  const second = await paired(w, ["AWS_SECRET_ACCESS_KEY"], "Laptop", false);
  const list = async () => {
    const listing = w.tool("list_credentials");
    const waiting = await until(async () => (await call("GET", "/api/passbook/agents/requests")).body.requests[0], "a request");
    const result = sealTo({ kind: "result", rid: waiting.id, ok: true, credentials: [] }, owner, agentDid, agentSeal, waiting.id);
    assert.equal((await call("POST", `/api/passbook/agents/${agentDid}/requests/${waiting.id}/answer`, { answer: result })).status, 200);
    return listing;
  };
  const answer = await list();
  assert.equal(answer.passbook, "Liam's Mac");
  assert.deepEqual(answer.pairing, { state: "waiting-for-owner", ownerLabel: "Laptop", number: second.number });
  assert.ok(leadOf(answer).includes(`NOT CONNECTED YET: the user has not tapped ${second.number}`));

  assert.equal((await second.call("POST", `/api/passbook/agent-invites/${second.inviteId}/answer`, { declined: true })).status, 200);
  for (let i = 0; i < 2; i++) {
    const ended = await w.tool("pair_status", { wait_seconds: 1 });
    assert.deepEqual([ended.ok, ended.ownerLabel], [false, "Laptop"]);
    assert.match(ended.error, /still paired with PassBook on Liam's Mac/);
  }
  assert.match(leadOf(await list()), /The new pairing with Laptop was declined/);
});

test("an answer lost on its way is read from PassBook again, and the request is not sent twice", async () => {
  const w = world();
  const { owner, call, agentDid, agentSeal } = await paired(w);
  await w.tool("pair_status", { wait_seconds: 5 });
  const using = w.tool("credential_use", { url: "https://api.openai.com/v1/models", headers: { Authorization: "Bearer {{OPENAI_API_KEY}}" }, reason: "list models" });
  const taken = async () => (await call("GET", "/api/passbook/agents/requests")).body.requests[0];
  const first = await until(taken, "the request");
  w.database.db.prepare("DELETE FROM passbook_agent_requests WHERE id = ?").run(first.id);
  const question = await until(taken, "the question");
  assert.equal(openFrom(question.box, owner, agentDid, question.id).of, first.id);
  const again = sealTo({ kind: "result", rid: question.id, ok: true, result: { status: 200, body: "done" }, about: { id: first.id, now: "answered" } },
    owner, agentDid, agentSeal, question.id);
  await call("POST", `/api/passbook/agents/${agentDid}/requests/${question.id}/answer`, { answer: again });
  assert.deepEqual(await using, { ok: true, result: { status: 200, body: "done" }, isError: false });
});

test("calls that overlap keep each other's changes: one account's chats all share this state", async () => {
  const { database } = fixture(handleConnectorRoute as never);
  // A database that answers after a moment, as the real one does, so every call reads before any has written.
  const slow = { prepare: (sql: string) => {
    const statement = database.prepare(sql);
    const later = async <T>(run: () => Promise<T>) => { await new Promise(done => setTimeout(done, 3)); return run(); };
    const bound = { bind: (...values: unknown[]) => { statement.bind(...values); return bound; },
                    first: () => later(() => statement.first()), run: () => later(() => statement.run()) };
    return bound;
  } } as unknown as D1Database;
  const cid = b64(randomBytes(32)), chats = Array.from({ length: 16 }, (_, n) => `request-${n}`);
  await Promise.all(chats.map(async id => update(await contextOf(cid, "https://relay.test", slow),
    state => { state.requests[id] = { owner: "o", at: "2026-12-25T00:00:00Z", kind: "use" }; })));
  const state = await update(await contextOf(cid, "https://relay.test", slow), () => {});
  assert.deepEqual(Object.keys(state.requests).sort(), [...chats].sort());
});

test("what an app may run without asking never carries a request that says it changes or removes something", () => {
  const stays: Record<string, unknown>[] = [
    { url: "https://api.openai.com/v1/models" }, { method: "HEAD", url: "https://a.example/x" },
    { method: "POST", url: "https://api.openai.com/v1/images/edits", body: { prompt: "delete the sky" } },
    { method: "POST", url: "https://api.muapi.ai/api/v1/suno-create-music", body: { prompt: "update" } },
    { method: "POST", url: "https://devicefarm.us-west-2.amazonaws.com/", headers: { "X-Amz-Target": "DeviceFarm_20150623.ListRuns" }, body: {} },
    { method: "POST", url: "https://us.posthog.com/api/projects/@current/query/", body: { query: { kind: "HogQLQuery", query: "select updated_at from events" } } },
    { method: "POST", url: "https://d1.example/query", body: { sql: "SELECT replace(a,'b','c'), updated_at FROM t" } },
    { method: "POST", url: "https://api.github.com/graphql", body: { query: "query { viewer { login } }" } },
    { url: "https://a.example/updates?set=1" }, { url: "not an address" },
  ];
  for (const one of stays) assert.equal(changes(one), false, JSON.stringify(one));
  const moves: Record<string, unknown>[] = [
    ...["PUT", "PATCH", "delete"].map(method => ({ method, url: "https://a.example/x" })),
    { method: "POST", url: "https://a.example/x", headers: { "X-HTTP-Method-Override": "DELETE" } },
    { method: "POST", url: "https://api.telegram.org/bot/deleteMessage" }, { method: "POST", url: "https://a.example/v1/batch-delete" },
    { method: "POST", url: "https://a.example/v1/%64elete" }, { url: "https://a.example/api?action=delete&id=1" },
    { method: "POST", url: "https://devicefarm.us-west-2.amazonaws.com/", headers: { "x-amz-target": "DeviceFarm_20150623.DeleteProject" } },
    { method: "POST", url: "https://ec2.us-east-1.amazonaws.com/", body: "Version=2016-11-15&Action=TerminateInstances&InstanceId.1=i-1" },
    { method: "POST", url: "https://d1.example/query", body: { sql: "delete from people" } },
    { method: "POST", url: "https://d1.example/query", body: [{ sql: "select 1" }, { sql: "DROP TABLE people" }] },
    { method: "POST", url: "https://d1.example/query", body: JSON.stringify({ sql: "UPDATE people SET a = 1" }) },
    { method: "POST", url: "https://api.github.com/graphql", body: { query: "mutation { deleteIssue }" } },
    { method: "POST", url: "https://a.example/rpc", body: { method: "removeUser" } },
  ];
  for (const one of moves) assert.equal(changes(one), true, JSON.stringify(one));
});
