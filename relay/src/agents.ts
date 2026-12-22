// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rizzma, Inc.
//
// PassBook agent pairing: how an AI agent is linked to a person's PassBook, then asks it for things.
//
// An agent makes its own Ed25519 key, so it is a `did:key` like a machine, and signs every call here
// the same way (X-PassBook-Proof, see proof.ts). The owner's PassBook signs its calls too. The flow:
//
//   1. the owner's PassBook opens an invite                      POST /api/passbook/agent-invites
//   2. the agent joins it with a commitment and an HMAC           POST /api/passbook/agent-invites/:id/join
//   3. the owner's PassBook reads who joined                      GET  /api/passbook/agent-invites/:id
//   4. …and reveals its own seal key, nonce and HMAC              POST /api/passbook/agent-invites/:id/reveal
//   5. the agent reads that                                       GET  /api/passbook/agent-invites/:id/result
//   6. …and opens its commitment by sending its nonce             POST /api/passbook/agent-invites/:id/nonce
//   7. the owner matches the code both sides show, and answers    POST /api/passbook/agent-invites/:id/answer
//   8. a linked agent leaves a sealed request                     POST /api/passbook/agents/:did/requests?owner=
//   9. …and reads the answer once                                 GET  /api/passbook/agents/:did/requests/:rid?owner=
//  10. the owner's PassBook collects waiting requests             GET  /api/passbook/agents/requests
//  11. …and answers each                                          POST /api/passbook/agents/:did/requests/:rid/answer
//  12. the owner lists its agents                                 GET  /api/passbook/agents
//  13. either end ends the link, and the agent can ask if it was  DELETE, GET /api/passbook/agents/:did?owner=
//
// What the relay never has: the invite's secret (it stays in the message the person pastes to the
// agent; the HMACs that prove it are checked by the two parties, not here), or anything inside a
// request or an answer (both are `pbbox1.` boxes sealed between the two parties). The one check the
// relay makes is that the agent's nonce opens the commitment it joined with, so an agent cannot pick
// its nonce after seeing the owner's.

import { json, readSigned, DID_SHAPE, DID_IN_PATH, ID_SHAPE, b64, unb64, randomId, label } from "./proof.ts";

const INVITE_TTL_MS = 15 * 60 * 1000;
const MAX_OPEN_INVITES = 10;
const MAX_BOX = 65_536;
// The answer to an agent's request, and only that, may be longer: everything PassBook reads from a service, sealed. The
// database keeps at most 2,000,000 bytes in a row, and this row also holds the request.
const MAX_ANSWER = 1_500_000;
const MAX_LONG_ANSWERS = 20;  // over MAX_BOX and not read yet, for one PassBook; the next is asked for shorter
const MAX_PENDING = 50;
const REQUEST_TTL_MS = 60 * 60 * 1000;
const TAKEN_RETRY_MS = 120 * 1000;
const FETCH_LIMIT = 20;
const COMMIT_PREFIX = "passbook-agent-commit:v1\n";
const B64_32 = /^[A-Za-z0-9_-]{43}$/;
const BOX_SHAPE = /^pbbox1\.[A-Za-z0-9_-]{40,}$/;

const isBox = (value: unknown, longest = MAX_BOX): value is string => typeof value === "string" && value.length <= longest && BOX_SHAPE.test(value);
const ANSWER_PATH = /^\/api\/passbook\/agents\/[^/]+\/requests\/[^/]+\/answer\/*$/;
const is32 = (value: unknown): value is string => typeof value === "string" && B64_32.test(value);

/** base64url(SHA-256("passbook-agent-commit:v1\n" || nonce)), the commitment an agent joins with. */
export async function agentCommitment(nonce: string) {
  const prefix = new TextEncoder().encode(COMMIT_PREFIX);
  const raw = unb64(nonce);
  const joined = new Uint8Array(prefix.length + raw.length);
  joined.set(prefix, 0);
  joined.set(raw, prefix.length);
  return b64(new Uint8Array(await crypto.subtle.digest("SHA-256", joined)));
}

type InviteRow = {
  id: string; owner_did: string; owner_label: string; status: string; agent_did: string | null; agent_seal: string | null;
  agent_name: string | null; commit_hash: string | null; join_mac: string | null; owner_seal: string | null; owner_nonce: string | null;
  reveal_mac: string | null; agent_nonce: string | null; answer: string | null; expires_at: string;
};
type LinkRow = { agent_did: string; owner_did: string; name: string; linked_at: string; last_used_at: string | null; revoked_at: string | null };
type RequestRow = { id: string; agent_did: string; owner_did: string; status: string; box: string; answer: string | null; created_at: string; taken_at: string | null };

const changes = (result: { meta?: { changes?: number } }) => Number(result.meta?.changes ?? 0);
const ended = () => json({ ok: false, ended: true, error: "PassBook ended this agent's access." }, 410);

export async function handleAgentRoute(request: Request, database: D1Database, now = new Date()): Promise<Response | null> {
  const longest = ANSWER_PATH.test(new URL(request.url).pathname) ? MAX_ANSWER : MAX_BOX;
  const read = await readSigned(request, ["/api/passbook/agent-invites", "/api/passbook/agents"], longest + 4096, now);
  if (!read || read instanceof Response) return read;
  const { signer, path, url, body, nowIso } = read;
  const notFound = json({ ok: false, error: "Not found." }, 404);

  if (path === "/api/passbook/agent-invites" && request.method === "POST") {
    await database.prepare("DELETE FROM passbook_agent_invites WHERE expires_at <= ?1").bind(nowIso).run();
    const open = await database.prepare("SELECT COUNT(*) AS n FROM passbook_agent_invites WHERE owner_did = ?1").bind(signer).first<{ n: number }>();
    if (Number(open?.n ?? 0) >= MAX_OPEN_INVITES) return json({ ok: false, error: "This PassBook has too many open pairing codes. Let one expire or finish first." }, 429);
    const id = randomId();
    const expiresAt = new Date(now.getTime() + INVITE_TTL_MS).toISOString();
    await database.prepare(
      `INSERT INTO passbook_agent_invites (id, owner_did, owner_label, status, created_at, expires_at) VALUES (?1, ?2, ?3, 'open', ?4, ?5)`,
    ).bind(id, signer, label(body.label, "PassBook"), nowIso, expiresAt).run();
    return json({ ok: true, inviteId: id, expiresAt, relay: url.origin });
  }

  const inviteMatch = path.match(/^\/api\/passbook\/agent-invites\/([A-Za-z0-9_-]+)(?:\/(join|reveal|result|nonce|answer))?$/);
  if (inviteMatch) {
    const [, id, action] = inviteMatch;
    const missing = json({ ok: false, error: "That pairing code was not found." }, 404);
    const gone = json({ ok: false, error: "This pairing code has expired or was already used. Ask for a new one in PassBook." }, 404);
    const unreadable = json({ ok: false, error: "That request could not be read." }, 400);
    if (!ID_SHAPE.test(id)) return action === "join" ? gone : missing;
    const row = await database.prepare("SELECT * FROM passbook_agent_invites WHERE id = ?1 LIMIT 1").bind(id).first<InviteRow>();
    const live = !!row && row.expires_at > nowIso;
    const shownStatus = (r: InviteRow) => (r.expires_at > nowIso || r.status === "answered" || r.status === "declined") ? r.status : "expired";
    const wrongStep = (what: string) => json({ ok: false, error: `This pairing is not at the step where ${what}.` }, 409);
    // Move the invite on only from the step it is at, and only while it is live: two calls racing get one winner.
    const advance = async (from: string[], sets: string, values: unknown[]) => changes(await database.prepare(
      `UPDATE passbook_agent_invites SET ${sets} WHERE id = ?1 AND expires_at > ?2 AND status IN (${from.map(s => `'${s}'`).join(", ")})`,
    ).bind(id, nowIso, ...values).run());

    if (action === "join" && request.method === "POST") {
      if (!row || !live || row.status !== "open" || signer === row.owner_did) return gone;
      if (!is32(body.seal) || !is32(body.commit) || !is32(body.mac)) return unreadable;
      const moved = await advance(["open"], "status = 'joined', agent_did = ?3, agent_seal = ?4, agent_name = ?5, commit_hash = ?6, join_mac = ?7",
        [signer, body.seal, label(body.name, "An agent"), body.commit, body.mac]);
      if (!moved) return gone;
      return json({ ok: true, status: "joined", ownerLabel: row.owner_label });
    }
    if (!action && request.method === "GET") {
      if (!row || signer !== row.owner_did) return missing;
      return json({ ok: true, status: shownStatus(row), agentDid: row.agent_did, agentSeal: row.agent_seal, agentName: row.agent_name,
                    commit: row.commit_hash, mac: row.join_mac, agentNonce: row.agent_nonce, expiresAt: row.expires_at });
    }
    if (action === "reveal" && request.method === "POST") {
      if (!row || signer !== row.owner_did) return missing;
      if (!live) return gone;
      if (row.status !== "joined") return wrongStep("PassBook shows its half");
      if (!is32(body.seal) || !is32(body.nonce) || !is32(body.mac)) return unreadable;
      const moved = await advance(["joined"], "status = 'revealed', owner_seal = ?3, owner_nonce = ?4, reveal_mac = ?5", [body.seal, body.nonce, body.mac]);
      return moved ? json({ ok: true, status: "revealed" }) : wrongStep("PassBook shows its half");
    }
    if (action === "result" && request.method === "GET") {
      if (!row || !row.agent_did || signer !== row.agent_did) return missing;
      const status = shownStatus(row);
      return json({ ok: true, status, ownerDid: row.owner_did, ownerLabel: row.owner_label, ownerSeal: row.owner_seal,
                    ownerNonce: row.owner_nonce, revealMac: row.reveal_mac, answer: status === "answered" ? row.answer : null });
    }
    if (action === "nonce" && request.method === "POST") {
      if (!row || !row.agent_did || signer !== row.agent_did) return missing;
      if (!live) return gone;
      if (row.status !== "revealed") return wrongStep("the agent sends its nonce");
      if (!is32(body.nonce)) return unreadable;
      if (await agentCommitment(body.nonce) !== row.commit_hash) {
        return json({ ok: false, error: "That nonce does not match what this agent committed to when it joined." }, 400);
      }
      const moved = await advance(["revealed"], "status = 'matching', agent_nonce = ?3", [body.nonce]);
      return moved ? json({ ok: true, status: "matching" }) : wrongStep("the agent sends its nonce");
    }
    if (action === "answer" && request.method === "POST") {
      if (!row || signer !== row.owner_did) return missing;
      if (!live) return gone;
      if (body.declined === true) {
        const moved = await advance(["joined", "revealed", "matching"], "status = 'declined', answered_at = ?3", [nowIso]);
        return moved ? json({ ok: true, status: "declined" }) : wrongStep("it can be declined");
      }
      if (row.status !== "matching" || !row.agent_did) return wrongStep("PassBook can answer");
      if (!isBox(body.answer)) return unreadable;
      const [moved] = await database.batch([
        database.prepare(
          `UPDATE passbook_agent_invites SET status = 'answered', answer = ?3, answered_at = ?2 WHERE id = ?1 AND status = 'matching' AND expires_at > ?2`,
        ).bind(id, nowIso, body.answer),
        // Linked only if the invite really moved: the insert reads the row the update just wrote.
        database.prepare(
          `INSERT INTO passbook_agent_links (agent_did, owner_did, name, linked_at, last_used_at, revoked_at)
            SELECT agent_did, owner_did, COALESCE(agent_name, 'An agent'), ?2, NULL, NULL FROM passbook_agent_invites
             WHERE id = ?1 AND status = 'answered' AND answered_at = ?2
            ON CONFLICT(agent_did, owner_did) DO UPDATE SET name = excluded.name, linked_at = excluded.linked_at,
              last_used_at = NULL, revoked_at = NULL`,
        ).bind(id, nowIso),
      ]);
      return changes(moved) ? json({ ok: true, status: "answered" }) : wrongStep("PassBook can answer");
    }
    return notFound;
  }

  if (path === "/api/passbook/agents" && request.method === "GET") {
    const rows = await database.prepare(
      "SELECT agent_did, name, linked_at, last_used_at, revoked_at FROM passbook_agent_links WHERE owner_did = ?1 ORDER BY linked_at",
    ).bind(signer).all<LinkRow>();
    return json({ ok: true, agents: (rows.results ?? []).map(r => ({
      did: r.agent_did, name: r.name, linkedAt: r.linked_at, lastUsedAt: r.last_used_at, endedAt: r.revoked_at })) });
  }

  const expireRequests = () => database.prepare("DELETE FROM passbook_agent_requests WHERE created_at <= ?1")
    .bind(new Date(now.getTime() - REQUEST_TTL_MS).toISOString()).run();

  if (path === "/api/passbook/agents/requests" && request.method === "GET") {
    await expireRequests();
    const retryBefore = new Date(now.getTime() - TAKEN_RETRY_MS).toISOString();
    const rows = await database.prepare(
      `SELECT r.agent_did, r.id, r.box, r.created_at, r.status, r.taken_at FROM passbook_agent_requests r
         JOIN passbook_agent_links l ON l.agent_did = r.agent_did AND l.owner_did = r.owner_did AND l.revoked_at IS NULL
        WHERE r.owner_did = ?1 AND (r.status = 'pending' OR (r.status = 'taken' AND r.taken_at <= ?2))
        ORDER BY r.created_at, r.id LIMIT ${FETCH_LIMIT}`,
    ).bind(signer, retryBefore).all<RequestRow>();
    const found = rows.results ?? [];
    if (!found.length) return json({ ok: true, requests: [] });
    // Each row is taken only if it is still as it was read, so two fetches never both hand one out.
    const taken = await database.batch(found.map(r => database.prepare(
      `UPDATE passbook_agent_requests SET status = 'taken', taken_at = ?4
        WHERE agent_did = ?1 AND id = ?2 AND owner_did = ?3 AND (status = 'pending' OR (status = 'taken' AND taken_at <= ?5))`,
    ).bind(r.agent_did, r.id, signer, nowIso, retryBefore)));
    return json({ ok: true, requests: found.filter((_, n) => changes(taken[n])).map(r => ({
      agentDid: r.agent_did, id: r.id, box: r.box, createdAt: r.created_at })) });
  }

  const agentMatch = path.match(new RegExp(`^/api/passbook/agents/(${DID_IN_PATH})(?:/requests(?:/([A-Za-z0-9_-]+)(?:/(answer))?)?)?$`));
  if (agentMatch) {
    const [whole, agentDid, rid, answer] = agentMatch;
    const onRequests = whole.endsWith("/requests") || rid !== undefined;
    // The owner is the signer when the owner calls, and named in the query when the agent does.
    const owner = signer === agentDid ? String(url.searchParams.get("owner") || "") : signer;
    if (!DID_SHAPE.test(owner)) return json({ ok: false, error: "Which PassBook is this for?" }, 400);
    const link = () => database.prepare("SELECT * FROM passbook_agent_links WHERE agent_did = ?1 AND owner_did = ?2 LIMIT 1")
      .bind(agentDid, owner).first<LinkRow>();

    if (!onRequests && request.method === "GET") {
      const row = await link();
      return json({ ok: true, linked: !!row && !row.revoked_at, ended: !!row?.revoked_at });
    }
    if (!onRequests && request.method === "DELETE") {
      await database.batch([
        database.prepare("UPDATE passbook_agent_links SET revoked_at = ?3 WHERE agent_did = ?1 AND owner_did = ?2 AND revoked_at IS NULL").bind(agentDid, owner, nowIso),
        database.prepare("DELETE FROM passbook_agent_requests WHERE agent_did = ?1 AND owner_did = ?2").bind(agentDid, owner),
      ]);
      return json({ ok: true });
    }
    if (!onRequests) return notFound;
    await expireRequests();

    if (rid === undefined && request.method === "POST") {
      if (signer !== agentDid) return json({ ok: false, error: "Only that agent can ask for it." }, 403);
      const row = await link();
      if (!row || row.revoked_at) return ended();
      if (typeof body.id !== "string" || !ID_SHAPE.test(body.id) || !isBox(body.box)) return json({ ok: false, error: "That request could not be read." }, 400);
      const waiting = await database.prepare(
        "SELECT COUNT(*) AS n FROM passbook_agent_requests WHERE agent_did = ?1 AND owner_did = ?2 AND status IN ('pending', 'taken')",
      ).bind(agentDid, owner).first<{ n: number }>();
      if (Number(waiting?.n ?? 0) >= MAX_PENDING) {
        return json({ ok: false, error: `This agent already has ${MAX_PENDING} requests waiting on PassBook. Wait for some to be answered.` }, 429);
      }
      const added = await database.prepare(
        `INSERT INTO passbook_agent_requests (id, agent_did, owner_did, status, box, created_at) VALUES (?1, ?2, ?3, 'pending', ?4, ?5)
          ON CONFLICT(agent_did, id) DO NOTHING`,
      ).bind(body.id, agentDid, owner, body.box, nowIso).run();
      if (!changes(added)) return json({ ok: false, error: "A request with that id was already sent." }, 409);
      await database.prepare("UPDATE passbook_agent_links SET last_used_at = ?3 WHERE agent_did = ?1 AND owner_did = ?2").bind(agentDid, owner, nowIso).run();
      return json({ ok: true, id: body.id });
    }

    if (rid === undefined || !ID_SHAPE.test(rid)) return notFound;
    const unknown = json({ ok: false, error: "That request was not found." }, 404);

    if (!answer && request.method === "GET") {
      if (signer !== agentDid) return json({ ok: false, error: "Only that agent can read its answer." }, 403);
      const row = await database.prepare("SELECT * FROM passbook_agent_requests WHERE agent_did = ?1 AND id = ?2 AND owner_did = ?3 LIMIT 1")
        .bind(agentDid, rid, owner).first<RequestRow>();
      if (!row) {
        const linked = await link();
        return linked?.revoked_at ? ended() : unknown;
      }
      if (row.status !== "answered") return json({ ok: true, status: row.status, answer: null });
      // An answer is read once: the agent has it, so the relay need not keep it.
      await database.prepare("DELETE FROM passbook_agent_requests WHERE agent_did = ?1 AND id = ?2 AND status = 'answered'").bind(agentDid, rid).run();
      return json({ ok: true, status: "answered", answer: row.answer });
    }
    if (answer && request.method === "POST") {
      const row = await database.prepare("SELECT * FROM passbook_agent_requests WHERE agent_did = ?1 AND id = ?2 LIMIT 1")
        .bind(agentDid, rid).first<RequestRow>();
      if (!row || row.owner_did !== signer) return unknown;
      if (!isBox(body.answer, MAX_ANSWER)) return json({ ok: false, error: "That answer could not be read." }, 400);
      if (body.answer.length > MAX_BOX) {
        const long = await database.prepare(
          "SELECT COUNT(*) AS n FROM passbook_agent_requests WHERE owner_did = ?1 AND status = 'answered' AND LENGTH(answer) > ?2",
        ).bind(signer, MAX_BOX).first<{ n: number }>();
        if (Number(long?.n ?? 0) >= MAX_LONG_ANSWERS) return json({ ok: false, error: "Too many long answers are waiting to be read. Send a shorter one." }, 413);
      }
      const moved = await database.prepare(
        "UPDATE passbook_agent_requests SET status = 'answered', answer = ?4, answered_at = ?5 WHERE agent_did = ?1 AND id = ?2 AND owner_did = ?3 AND status != 'answered'",
      ).bind(agentDid, rid, signer, body.answer, nowIso).run();
      return changes(moved) ? json({ ok: true }) : json({ ok: false, error: "That request was already answered." }, 409);
    }
  }
  return notFound;
}
