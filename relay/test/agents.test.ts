// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import test from "node:test";

import { handleAgentRoute } from "../src/agents.ts";
import { handleRelay } from "../src/index.ts";
import { MAC, b64, fixture as base, machine, proof, type Machine } from "./helpers.ts";

const box = () => "pbbox1." + b64(randomBytes(36));
const key32 = () => b64(randomBytes(32));
const commitTo = (nonce: string) =>
  createHash("sha256").update(Buffer.concat([Buffer.from("passbook-agent-commit:v1\n"), Buffer.from(nonce, "base64url")])).digest("base64url");
const requestId = () => b64(randomBytes(16));

/** A relay whose clock the test moves; every proof is signed at that clock, so it stays fresh. */
function fixture(entry: "agents" | "relay" = "agents") {
  const clock = { now: new Date() };
  const { call, database } = base((request, db) => entry === "relay" ? handleRelay(request, db, undefined, clock.now) : handleAgentRoute(request, db, clock.now));
  const as = (who: Machine) => (method: string, path: string, body?: unknown) =>
    call(method, path, { body, header: proof(who, method, path, body === undefined ? "" : JSON.stringify(body), Math.floor(clock.now.getTime() / 1000)) });
  const later = (ms: number) => { clock.now = new Date(clock.now.getTime() + ms); };
  return { call, database, as, later };
}

type Party = ReturnType<ReturnType<typeof fixture>["as"]>;

/** Steps 1–6 of a pairing: the invite is left at 'matching', waiting on the owner's answer. */
async function toMatching(owner: Party, agent: Party) {
  const id = (await owner("POST", "/api/passbook/agent-invites", { label: "Liam's Mac" })).body.inviteId as string;
  const nonce = key32();
  assert.equal((await agent("POST", `/api/passbook/agent-invites/${id}/join`, { seal: key32(), name: "Claude", commit: commitTo(nonce), mac: MAC })).status, 200);
  assert.equal((await owner("POST", `/api/passbook/agent-invites/${id}/reveal`, { seal: key32(), nonce: key32(), mac: MAC })).status, 200);
  assert.equal((await agent("POST", `/api/passbook/agent-invites/${id}/nonce`, { nonce })).status, 200);
  return id;
}

async function linked(owner: Party, agent: Party) {
  const id = await toMatching(owner, agent);
  assert.equal((await owner("POST", `/api/passbook/agent-invites/${id}/answer`, { answer: box() })).status, 200);
}

test("an unsigned call is refused, and unknown paths under the prefixes are not found", async () => {
  const { call, as } = fixture();
  const owner = as(machine());
  assert.equal((await call("POST", "/api/passbook/agent-invites", { body: { label: "x" } })).status, 401);
  assert.equal((await call("GET", "/api/passbook/agents")).status, 401);
  assert.equal((await owner("GET", "/api/passbook/agents/nothing-here")).status, 404);
  assert.equal((await owner("POST", "/api/passbook/agent-invites/abc/elsewhere", {})).status, 404);
  assert.equal(await handleAgentRoute(new Request("https://relay.test/api/passbook/machines"), {} as D1Database), null);
});

test("an agent pairs through the whole handshake, and each side reads only its own view", async () => {
  const { as } = fixture();
  const ownerM = machine(), agentM = machine();
  const owner = as(ownerM), agent = as(agentM), stranger = as(machine());

  const opened = await owner("POST", "/api/passbook/agent-invites", { label: "Liam's Mac" });
  assert.equal(opened.status, 200);
  assert.equal(opened.body.relay, "https://relay.test");
  const id = opened.body.inviteId as string;
  assert.match(id, /^[A-Za-z0-9_-]{22}$/);

  const agentSeal = key32(), nonce = key32(), commit = commitTo(nonce);
  assert.equal((await owner("POST", `/api/passbook/agent-invites/${id}/join`, { seal: agentSeal, name: "x", commit, mac: MAC })).status, 404, "not your own invite");
  assert.equal((await agent("POST", `/api/passbook/agent-invites/${id}/join`, { seal: "short", name: "Claude", commit, mac: MAC })).status, 400);
  const joined = await agent("POST", `/api/passbook/agent-invites/${id}/join`, { seal: agentSeal, name: "Claude", commit, mac: MAC });
  assert.deepEqual(joined.body, { ok: true, status: "joined", ownerLabel: "Liam's Mac" });
  const again = await stranger("POST", `/api/passbook/agent-invites/${id}/join`, { seal: key32(), name: "Other", commit, mac: MAC });
  assert.equal(again.status, 404, "an invite is joined once");
  assert.match(again.body.error, /expired or was already used/);

  // Only the owner reads who joined; only the agent reads the owner's half.
  assert.equal((await agent("GET", `/api/passbook/agent-invites/${id}`)).status, 404);
  assert.equal((await stranger("GET", `/api/passbook/agent-invites/${id}`)).status, 404);
  const seen = await owner("GET", `/api/passbook/agent-invites/${id}`);
  assert.deepEqual([seen.body.status, seen.body.agentDid, seen.body.agentSeal, seen.body.agentName, seen.body.commit, seen.body.mac, seen.body.agentNonce],
                   ["joined", agentM.did, agentSeal, "Claude", commit, MAC, null]);
  assert.equal((await owner("GET", `/api/passbook/agent-invites/${id}/result`)).status, 404);
  assert.equal((await stranger("GET", `/api/passbook/agent-invites/${id}/result`)).status, 404);

  // The agent cannot open its commitment before the owner reveals.
  assert.equal((await agent("POST", `/api/passbook/agent-invites/${id}/nonce`, { nonce })).status, 409);
  assert.equal((await agent("POST", `/api/passbook/agent-invites/${id}/reveal`, { seal: key32(), nonce: key32(), mac: MAC })).status, 404, "only the owner reveals");
  const ownerSeal = key32(), ownerNonce = key32(), revealMac = b64(Buffer.alloc(32, 9));
  assert.deepEqual((await owner("POST", `/api/passbook/agent-invites/${id}/reveal`, { seal: ownerSeal, nonce: ownerNonce, mac: revealMac })).body, { ok: true, status: "revealed" });
  assert.equal((await owner("POST", `/api/passbook/agent-invites/${id}/reveal`, { seal: ownerSeal, nonce: ownerNonce, mac: revealMac })).status, 409, "revealed once");

  const result = await agent("GET", `/api/passbook/agent-invites/${id}/result`);
  assert.deepEqual([result.body.status, result.body.ownerDid, result.body.ownerLabel, result.body.ownerSeal, result.body.ownerNonce, result.body.revealMac, result.body.answer],
                   ["revealed", ownerM.did, "Liam's Mac", ownerSeal, ownerNonce, revealMac, null]);

  // An answer is refused until the agent has opened its commitment.
  assert.equal((await owner("POST", `/api/passbook/agent-invites/${id}/answer`, { answer: box() })).status, 409);

  assert.equal((await stranger("POST", `/api/passbook/agent-invites/${id}/nonce`, { nonce })).status, 404, "only the agent that joined");
  const wrong = await agent("POST", `/api/passbook/agent-invites/${id}/nonce`, { nonce: key32() });
  assert.equal(wrong.status, 400, "a nonce that does not open the commitment is refused");
  assert.match(wrong.body.error, /does not match/);
  assert.deepEqual((await agent("POST", `/api/passbook/agent-invites/${id}/nonce`, { nonce })).body, { ok: true, status: "matching" });
  assert.equal((await owner("GET", `/api/passbook/agent-invites/${id}`)).body.agentNonce, nonce);

  assert.equal((await stranger("POST", `/api/passbook/agent-invites/${id}/answer`, { answer: box() })).status, 404);
  assert.equal((await owner("POST", `/api/passbook/agent-invites/${id}/answer`, { answer: "not a box" })).status, 400);
  const sealed = box();
  assert.deepEqual((await owner("POST", `/api/passbook/agent-invites/${id}/answer`, { answer: sealed })).body, { ok: true, status: "answered" });
  assert.equal((await owner("POST", `/api/passbook/agent-invites/${id}/answer`, { answer: box() })).status, 409, "answered once");
  const done = await agent("GET", `/api/passbook/agent-invites/${id}/result`);
  assert.deepEqual([done.body.status, done.body.answer], ["answered", sealed]);

  const agents = (await owner("GET", "/api/passbook/agents")).body.agents;
  assert.equal(agents.length, 1);
  assert.deepEqual([agents[0].did, agents[0].name, agents[0].lastUsedAt, agents[0].endedAt], [agentM.did, "Claude", null, null]);
  assert.deepEqual((await agent("GET", `/api/passbook/agents/${agentM.did}?owner=${ownerM.did}`)).body, { ok: true, linked: true, ended: false });
});

test("the owner can decline at any step before answering, and nothing is linked", async () => {
  const { as } = fixture();
  const ownerM = machine(), agentM = machine();
  const owner = as(ownerM), agent = as(agentM);
  const open = (await owner("POST", "/api/passbook/agent-invites", {})).body.inviteId;
  assert.equal((await owner("POST", `/api/passbook/agent-invites/${open}/answer`, { declined: true })).status, 409, "nobody has joined yet");

  const id = await toMatching(owner, agent);
  assert.deepEqual((await owner("POST", `/api/passbook/agent-invites/${id}/answer`, { declined: true })).body, { ok: true, status: "declined" });
  assert.equal((await owner("POST", `/api/passbook/agent-invites/${id}/answer`, { answer: box() })).status, 409);
  const result = await agent("GET", `/api/passbook/agent-invites/${id}/result`);
  assert.deepEqual([result.body.status, result.body.answer], ["declined", null]);
  assert.deepEqual((await owner("GET", "/api/passbook/agents")).body.agents, []);
  assert.deepEqual((await agent("GET", `/api/passbook/agents/${agentM.did}?owner=${ownerM.did}`)).body, { ok: true, linked: false, ended: false });
});

test("an invite expires after fifteen minutes, and an owner holds at most ten", async () => {
  const { as, later } = fixture();
  const owner = as(machine()), agent = as(machine());
  const id = (await owner("POST", "/api/passbook/agent-invites", {})).body.inviteId;
  const nonce = key32();
  await agent("POST", `/api/passbook/agent-invites/${id}/join`, { seal: key32(), name: "Claude", commit: commitTo(nonce), mac: MAC });

  later(16 * 60_000);
  assert.equal((await owner("GET", `/api/passbook/agent-invites/${id}`)).body.status, "expired");
  assert.equal((await agent("GET", `/api/passbook/agent-invites/${id}/result`)).body.status, "expired");
  assert.equal((await owner("POST", `/api/passbook/agent-invites/${id}/reveal`, { seal: key32(), nonce: key32(), mac: MAC })).status, 404);
  assert.equal((await owner("POST", `/api/passbook/agent-invites/${id}/answer`, { declined: true })).status, 404);
  const late = (await owner("POST", "/api/passbook/agent-invites", {})).body.inviteId;
  later(16 * 60_000);
  assert.equal((await agent("POST", `/api/passbook/agent-invites/${late}/join`, { seal: key32(), name: "x", commit: commitTo(nonce), mac: MAC })).status, 404);

  for (let n = 0; n < 10; n++) assert.equal((await owner("POST", "/api/passbook/agent-invites", {})).status, 200);
  assert.equal((await owner("POST", "/api/passbook/agent-invites", {})).status, 429);
  later(16 * 60_000);
  assert.equal((await owner("POST", "/api/passbook/agent-invites", {})).status, 200, "expired invites stop counting");
});

test("a linked agent's request is taken by its owner, answered, and read once", async () => {
  const { as, later } = fixture();
  const ownerM = machine(), agentM = machine(), otherM = machine();
  const owner = as(ownerM), agent = as(agentM), other = as(otherM);
  await linked(owner, agent);

  const asks = `/api/passbook/agents/${agentM.did}/requests?owner=${ownerM.did}`;
  const rid = requestId(), sealed = box();
  assert.equal((await owner("POST", asks, { id: rid, box: sealed })).status, 403, "only the agent sends its requests");
  assert.equal((await agent("POST", `/api/passbook/agents/${agentM.did}/requests`, { id: rid, box: sealed })).status, 400, "the owner must be named");
  assert.equal((await agent("POST", asks, { id: "short", box: sealed })).status, 400);
  assert.equal((await agent("POST", asks, { id: rid, box: "pbbox1.short" })).status, 400);
  assert.deepEqual((await agent("POST", asks, { id: rid, box: sealed })).body, { ok: true, id: rid });
  assert.equal((await agent("POST", asks, { id: rid, box: box() })).status, 409, "an id is used once");
  assert.ok((await owner("GET", "/api/passbook/agents")).body.agents[0].lastUsedAt, "the link records its use");

  const read = `/api/passbook/agents/${agentM.did}/requests/${rid}?owner=${ownerM.did}`;
  assert.deepEqual((await agent("GET", read)).body, { ok: true, status: "pending", answer: null });

  // Another owner sees nothing and can answer nothing.
  assert.deepEqual((await other("GET", "/api/passbook/agents/requests")).body.requests, []);
  assert.equal((await other("POST", `/api/passbook/agents/${agentM.did}/requests/${rid}/answer`, { answer: box() })).status, 404);

  const fetched = (await owner("GET", "/api/passbook/agents/requests")).body.requests;
  assert.equal(fetched.length, 1);
  assert.deepEqual([fetched[0].agentDid, fetched[0].id, fetched[0].box], [agentM.did, rid, sealed]);
  assert.equal((await agent("GET", read)).body.status, "taken");
  assert.deepEqual((await owner("GET", "/api/passbook/agents/requests")).body.requests, [], "a taken request is not handed out again at once");
  later(121_000);
  assert.equal((await owner("GET", "/api/passbook/agents/requests")).body.requests.length, 1, "…but is after two minutes unanswered");

  const reply = box();
  assert.equal((await owner("POST", `/api/passbook/agents/${agentM.did}/requests/${rid}/answer`, { answer: "nope" })).status, 400);
  assert.deepEqual((await owner("POST", `/api/passbook/agents/${agentM.did}/requests/${rid}/answer`, { answer: reply })).body, { ok: true });
  assert.equal((await owner("POST", `/api/passbook/agents/${agentM.did}/requests/${rid}/answer`, { answer: box() })).status, 409);
  assert.deepEqual((await owner("GET", "/api/passbook/agents/requests")).body.requests, [], "an answered request is not handed out");

  assert.equal((await other("GET", `/api/passbook/agents/${agentM.did}/requests/${rid}?owner=${ownerM.did}`)).status, 403, "only the agent reads its answer");
  assert.deepEqual((await agent("GET", read)).body, { ok: true, status: "answered", answer: reply });
  assert.equal((await agent("GET", read)).status, 404, "an answer is read once");
});

test("an answer may be as long as PassBook makes one, a request may not, and unread long answers are limited", async () => {
  const { as } = fixture();
  const ownerM = machine(), agentM = machine();
  const owner = as(ownerM), agent = as(agentM);
  await linked(owner, agent);
  const long = (length: number) => "pbbox1." + "A".repeat(length - 7);
  const ask = async (box = long(100)) => {
    const id = requestId();
    const sent = await agent("POST", `/api/passbook/agents/${agentM.did}/requests?owner=${ownerM.did}`, { id, box });
    return { id, status: sent.status };
  };
  const answer = (id: string, box: string) => owner("POST", `/api/passbook/agents/${agentM.did}/requests/${id}/answer`, { answer: box });
  const read = (id: string) => agent("GET", `/api/passbook/agents/${agentM.did}/requests/${id}?owner=${ownerM.did}`);

  assert.equal((await ask(long(65_536))).status, 200);
  assert.equal((await ask(long(65_537))).status, 400);
  assert.equal((await ask(long(80_000))).status, 413);

  const first = await ask();
  assert.equal((await answer(first.id, long(1_500_001))).status, 400);
  assert.equal((await answer(first.id, long(1_600_000))).status, 413);
  assert.equal((await answer(first.id, long(1_500_000))).status, 200);
  assert.equal(((await read(first.id)).body.answer as string).length, 1_500_000);

  const unread: string[] = [];
  for (let n = 0; n < 20; n++) {
    const { id } = await ask();
    unread.push(id);
    assert.equal((await answer(id, long(70_000))).status, 200);
  }
  const next = await ask();
  assert.equal((await answer(next.id, long(70_000))).status, 413);
  assert.equal((await answer(next.id, long(65_536))).status, 200);
  await read(unread[0]);
  assert.equal((await answer((await ask()).id, long(70_000))).status, 200);
});

test("requests older than an hour are dropped", async () => {
  const { as, later } = fixture();
  const ownerM = machine(), agentM = machine();
  const owner = as(ownerM), agent = as(agentM);
  await linked(owner, agent);
  const rid = requestId();
  await agent("POST", `/api/passbook/agents/${agentM.did}/requests?owner=${ownerM.did}`, { id: rid, box: box() });
  later(61 * 60_000);
  assert.deepEqual((await owner("GET", "/api/passbook/agents/requests")).body.requests, []);
  assert.equal((await agent("GET", `/api/passbook/agents/${agentM.did}/requests/${rid}?owner=${ownerM.did}`)).status, 404);
});

test("an agent that was never linked is refused, and an agent holds at most fifty waiting requests", async () => {
  const { as } = fixture();
  const ownerM = machine(), agentM = machine(), loneM = machine();
  const owner = as(ownerM), agent = as(agentM), lone = as(loneM);
  const refused = await lone("POST", `/api/passbook/agents/${loneM.did}/requests?owner=${ownerM.did}`, { id: requestId(), box: box() });
  assert.deepEqual([refused.status, refused.body.ended], [410, true]);

  await linked(owner, agent);
  const asks = `/api/passbook/agents/${agentM.did}/requests?owner=${ownerM.did}`;
  for (let n = 0; n < 50; n++) assert.equal((await agent("POST", asks, { id: requestId(), box: box() })).status, 200);
  assert.equal((await agent("POST", asks, { id: requestId(), box: box() })).status, 429);
  const fetched = (await owner("GET", "/api/passbook/agents/requests")).body.requests;
  assert.equal(fetched.length, 20, "the owner takes twenty at a time");
  assert.equal((await agent("POST", asks, { id: requestId(), box: box() })).status, 429, "taken requests still count as waiting");
  await owner("POST", `/api/passbook/agents/${agentM.did}/requests/${fetched[0].id}/answer`, { answer: box() });
  assert.equal((await agent("POST", asks, { id: requestId(), box: box() })).status, 200, "an answered one frees a place");
});

test("either side ends the link, its requests go, and the agent learns it was ended", async () => {
  const { as } = fixture();
  const ownerM = machine(), agentM = machine();
  const owner = as(ownerM), agent = as(agentM);
  await linked(owner, agent);
  const asks = `/api/passbook/agents/${agentM.did}/requests?owner=${ownerM.did}`;
  const rid = requestId();
  await agent("POST", asks, { id: rid, box: box() });

  assert.equal((await owner("DELETE", `/api/passbook/agents/${agentM.did}`)).status, 200);
  assert.deepEqual((await agent("GET", `/api/passbook/agents/${agentM.did}?owner=${ownerM.did}`)).body, { ok: true, linked: false, ended: true });
  assert.deepEqual((await owner("GET", "/api/passbook/agents/requests")).body.requests, []);
  const read = await agent("GET", `/api/passbook/agents/${agentM.did}/requests/${rid}?owner=${ownerM.did}`);
  assert.deepEqual([read.status, read.body.ended], [410, true], "a waiting agent learns it was ended");
  const after = await agent("POST", asks, { id: requestId(), box: box() });
  assert.deepEqual([after.status, after.body.ended, after.body.error], [410, true, "PassBook ended this agent's access."]);
  assert.ok((await owner("GET", "/api/passbook/agents")).body.agents[0].endedAt);

  // Pairing again links it again; then the agent ends it from its own side.
  await linked(owner, agent);
  assert.deepEqual((await agent("GET", `/api/passbook/agents/${agentM.did}?owner=${ownerM.did}`)).body, { ok: true, linked: true, ended: false });
  assert.equal((await agent("DELETE", `/api/passbook/agents/${agentM.did}`)).status, 400, "the agent names which PassBook");
  assert.equal((await agent("DELETE", `/api/passbook/agents/${agentM.did}?owner=${ownerM.did}`)).status, 200);
  assert.equal((await agent("POST", asks, { id: requestId(), box: box() })).status, 410);
});

test("the agent routes are reachable through the relay's one entry point", async () => {
  const { as } = fixture("relay");
  const ownerM = machine(), agentM = machine();
  const owner = as(ownerM), agent = as(agentM);
  await linked(owner, agent);
  assert.equal((await owner("GET", "/api/passbook/agents")).body.agents.length, 1);
  assert.equal((await agent("POST", `/api/passbook/agents/${agentM.did}/requests?owner=${ownerM.did}`, { id: requestId(), box: box() })).status, 200);
});
